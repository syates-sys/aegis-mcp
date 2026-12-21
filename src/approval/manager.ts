import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { withFileLock } from "../audit/file-lock.js";
import type { FirewallProtocol } from "../policy/types.js";
import { redactTextSecrets } from "../security/redactor.js";

export type ApprovalStatus = "PENDING" | "APPROVED" | "REJECTED" | "CONSUMED" | "EXPIRED";

export interface ApprovalTicket {
  id: string;
  createdAt: string;
  expiresAt: string;
  actor: string;
  env: string;
  protocol: FirewallProtocol;
  statement: string;
  statementHash: string;
  ruleId: string;
  reason: string;
  status: ApprovalStatus;
  decidedBy?: string;
  decidedAt?: string;
}

export function hashApprovalBinding(env: string, protocol: string, statement: string): string {
  return crypto
    .createHash("sha256")
    .update(`${env.trim().toLowerCase()}|${protocol.trim().toLowerCase()}|${statement.trim()}`)
    .digest("hex");
}

/**
 * Single-use, statement-bound approval store with optional Lark/Feishu, Slack, and generic webhook notifications.
 * An approved ticket is cryptographically bound to (env, protocol, exact statement) and can only be consumed once.
 */
export class ApprovalManager {
  constructor(private readonly storePath: string) {}

  private loadAll(): ApprovalTicket[] {
    if (!fs.existsSync(this.storePath)) return [];
    try {
      const parsed = JSON.parse(fs.readFileSync(this.storePath, "utf8"));
      return Array.isArray(parsed) ? (parsed as ApprovalTicket[]) : [];
    } catch {
      return [];
    }
  }

  private saveAll(tickets: ApprovalTicket[]): void {
    fs.mkdirSync(path.dirname(this.storePath), { recursive: true });
    const tmp = `${this.storePath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(tickets, null, 2), "utf8");
    fs.renameSync(tmp, this.storePath);
  }

  createTicket(input: {
    actor: string;
    env: string;
    protocol: FirewallProtocol;
    statement: string;
    ruleId: string;
    reason: string;
    ttlSeconds?: number;
  }): ApprovalTicket {
    const now = Date.now();
    const ttlMs = Math.max(30, input.ttlSeconds ?? 300) * 1000;
    const ticket: ApprovalTicket = {
      id: `apv_${crypto.randomBytes(6).toString("hex")}`,
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + ttlMs).toISOString(),
      actor: input.actor || "ai-agent",
      env: input.env,
      protocol: input.protocol,
      statement: redactTextSecrets(input.statement),
      statementHash: hashApprovalBinding(input.env, input.protocol, input.statement),
      ruleId: input.ruleId,
      reason: input.reason,
      status: "PENDING",
    };
    withFileLock(this.storePath, () => {
      const tickets = this.loadAll();
      for (const t of tickets) {
        if ((t.status === "PENDING" || t.status === "APPROVED") && now > Date.parse(t.expiresAt)) {
          t.status = "EXPIRED";
        }
      }
      tickets.push(ticket);
      if (tickets.length > 500) {
        const active = tickets.filter((t) => t.status === "APPROVED" || t.status === "PENDING");
        const terminal = tickets.filter((t) => t.status !== "APPROVED" && t.status !== "PENDING");
        const kept = [...terminal.slice(-Math.max(0, 500 - active.length)), ...active].slice(-500);
        this.saveAll(kept);
      } else {
        this.saveAll(tickets);
      }
    });
    void this.notifyWebhooks(ticket);
    return ticket;
  }

  decide(id: string, status: "APPROVED" | "REJECTED", decidedBy = "admin"): ApprovalTicket {
    return withFileLock(this.storePath, () => {
      const tickets = this.loadAll();
      const ticket = tickets.find((t) => t.id === id);
      if (!ticket) throw new Error(`Approval ticket "${id}" not found`);
      if (ticket.status !== "PENDING") {
        throw new Error(`Approval ticket "${id}" is already ${ticket.status}`);
      }
      if (Date.now() > Date.parse(ticket.expiresAt)) {
        ticket.status = "EXPIRED";
        this.saveAll(tickets);
        throw new Error(`Approval ticket "${id}" has expired`);
      }
      ticket.status = status;
      ticket.decidedBy = decidedBy;
      ticket.decidedAt = new Date().toISOString();
      this.saveAll(tickets);
      return ticket;
    });
  }

  /**
   * Atomically verify and consume an APPROVED ticket for the exact (env, protocol, statement).
   * Prevents replay attacks and prevents swapping the statement after approval.
   */
  verifyAndConsume(
    id: string,
    binding: { env: string; protocol: FirewallProtocol; statement: string },
  ): { ok: true; ticket: ApprovalTicket } | { ok: false; reason: string } {
    return withFileLock(this.storePath, () => {
      const tickets = this.loadAll();
      const ticket = tickets.find((t) => t.id === id);
      if (!ticket) return { ok: false, reason: `Approval ticket "${id}" not found` };
      if (Date.now() > Date.parse(ticket.expiresAt)) {
        ticket.status = "EXPIRED";
        this.saveAll(tickets);
        return { ok: false, reason: `Approval ticket "${id}" has expired` };
      }
      if (ticket.status !== "APPROVED") {
        return { ok: false, reason: `Approval ticket "${id}" is ${ticket.status} (expected APPROVED)` };
      }
      const expectedHash = hashApprovalBinding(binding.env, binding.protocol, binding.statement);
      if (ticket.statementHash !== expectedHash) {
        return {
          ok: false,
          reason: `Approval ticket "${id}" binding mismatch: statement/env/protocol differs from approved ticket`,
        };
      }
      ticket.status = "CONSUMED";
      this.saveAll(tickets);
      return { ok: true, ticket };
    });
  }

  /**
   * Asynchronously wait for a PENDING ticket to be APPROVED or REJECTED (Hold-and-Resume mode).
   * Non-blocking on the event loop; atomically consumes the ticket upon approval.
   */
  async waitForDecision(
    id: string,
    binding: { env: string; protocol: FirewallProtocol; statement: string },
    timeoutMs = 60_000,
    pollIntervalMs = 200,
  ): Promise<{ approved: true; ticket: ApprovalTicket } | { approved: false; reason: string }> {
    const deadline = Date.now() + Math.max(500, timeoutMs);
    while (Date.now() < deadline) {
      const tickets = this.loadAll();
      const ticket = tickets.find((t) => t.id === id);
      if (!ticket) {
        return { approved: false, reason: `Approval ticket "${id}" disappeared` };
      }
      if (Date.now() > Date.parse(ticket.expiresAt)) {
        return { approved: false, reason: `Approval ticket "${id}" expired` };
      }
      if (ticket.status === "REJECTED") {
        return { approved: false, reason: `Approval ticket "${id}" was rejected by ${ticket.decidedBy || "approver"}` };
      }
      if (ticket.status === "APPROVED") {
        const consumed = this.verifyAndConsume(id, binding);
        if (consumed.ok) {
          return { approved: true, ticket: consumed.ticket };
        }
        return { approved: false, reason: consumed.reason };
      }
      if (ticket.status !== "PENDING") {
        return { approved: false, reason: `Approval ticket "${id}" entered terminal state ${ticket.status}` };
      }
      await new Promise<void>((resolve) => {
        const t = setTimeout(resolve, pollIntervalMs);
        t.unref?.();
      });
    }
    return { approved: false, reason: `Timed out waiting for approval on ticket "${id}"` };
  }

  list(limit = 20): ApprovalTicket[] {
    const now = Date.now();
    const tickets = this.loadAll();
    let dirty = false;
    for (const t of tickets) {
      if (t.status === "PENDING" && now > Date.parse(t.expiresAt)) {
        t.status = "EXPIRED";
        dirty = true;
      }
    }
    if (dirty) this.saveAll(tickets);
    return tickets.slice(-Math.max(1, limit));
  }

  private async notifyWebhooks(ticket: ApprovalTicket): Promise<void> {
    const larkUrl = process.env.AEGIS_LARK_WEBHOOK || process.env.AEGIS_FEISHU_WEBHOOK;
    const larkSecret = process.env.AEGIS_LARK_SIGN_SECRET || process.env.AEGIS_FEISHU_SIGN_SECRET;
    const webhookUrl = process.env.AEGIS_WEBHOOK_URL;
    const slackUrl = process.env.AEGIS_SLACK_WEBHOOK;
    if (!larkUrl && !webhookUrl && !slackUrl) return;

    if (larkUrl) {
      const cardPayload: Record<string, unknown> = {
        msg_type: "interactive",
        card: {
          header: {
            title: { tag: "plain_text", content: `[AegisMCP] Approval Required (${ticket.env.toUpperCase()})` },
            template: "orange",
          },
          elements: [
            {
              tag: "markdown",
              content: [
                `**Ticket ID**: \`${ticket.id}\``,
                `**Actor**: \`${ticket.actor}\` | **Env**: \`${ticket.env}\` | **Protocol**: \`${ticket.protocol}\``,
                `**Rule**: \`${ticket.ruleId}\` (${ticket.reason})`,
                `**Statement**:\n\`\`\`\n${ticket.statement}\n\`\`\``,
                `**Approve Command**: \`aegis approve ${ticket.id} --by <approver>\``,
              ].join("\n"),
            },
          ],
        },
      };
      if (larkSecret) {
        const timestamp = String(Math.floor(Date.now() / 1000));
        const sign = crypto
          .createHmac("sha256", `${timestamp}\n${larkSecret}`)
          .update("")
          .digest("base64");
        cardPayload.timestamp = timestamp;
        cardPayload.sign = sign;
      }
      await fetch(larkUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(cardPayload),
        signal: AbortSignal.timeout(4000),
      }).catch(() => {});
    }

    if (webhookUrl) {
      const payload = {
        event: "aegis.approval.requested",
        ticketId: ticket.id,
        actor: ticket.actor,
        env: ticket.env,
        protocol: ticket.protocol,
        ruleId: ticket.ruleId,
        reason: ticket.reason,
        statement: ticket.statement,
        expiresAt: ticket.expiresAt,
        approveCommand: `aegis approve ${ticket.id} --by <approver>`,
      };
      await fetch(webhookUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(4000),
      }).catch(() => {});
    }

    if (slackUrl) {
      await fetch(slackUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: `[AegisMCP] Approval Required (${ticket.id}) env=${ticket.env} proto=${ticket.protocol}\nRule: ${ticket.ruleId}\nStatement: ${ticket.statement}\nRun: aegis approve ${ticket.id}`,
        }),
        signal: AbortSignal.timeout(4000),
      }).catch(() => {});
    }
  }
}
