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

export interface WebhookDeliveryResult {
  channel: "lark" | "slack" | "webhook";
  ok: boolean;
  status?: number;
  error?: string;
}

/**
 * Single-use, statement-bound approval store with guaranteed-flush Lark/Feishu, Slack, and generic webhook notifications.
 * An approved ticket is cryptographically bound to (env, protocol, exact statement) and can only be consumed once.
 */
export class ApprovalManager {
  private readonly pendingWebhooks = new Set<Promise<void>>();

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
    fs.mkdirSync(path.dirname(this.storePath), { recursive: true, mode: 0o700 });
    const tmp = `${this.storePath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(tickets, null, 2), { encoding: "utf8", mode: 0o600 });
    if (process.platform !== "win32") {
      try {
        fs.chmodSync(tmp, 0o600);
      } catch {
        // ignore
      }
    }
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
    this.enqueueWebhookNotification(ticket);
    return ticket;
  }

  /**
   * Wait for all in-flight webhook deliveries to settle so short-lived CLI / stdio proxy processes
   * never truncate outbound HTTPS notifications via `process.exit()`.
   */
  async flushWebhooks(): Promise<void> {
    while (this.pendingWebhooks.size > 0) {
      await Promise.allSettled([...this.pendingWebhooks]);
    }
  }

  private enqueueWebhookNotification(ticket: ApprovalTicket): void {
    const task = this.notifyWebhooks(ticket)
      .then((results) => {
        for (const r of results) {
          if (!r.ok) {
            process.stderr.write(`[aegis-webhook] ${r.channel} notification failed for ${ticket.id}: ${r.error || `HTTP ${r.status}`}\n`);
          }
        }
      })
      .catch((err) => {
        process.stderr.write(`[aegis-webhook] Unexpected webhook error: ${err instanceof Error ? err.message : String(err)}\n`);
      });
    this.pendingWebhooks.add(task);
    void task.finally(() => {
      this.pendingWebhooks.delete(task);
    });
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

  /**
   * Send a live connectivity test notification to all configured webhook channels and return per-channel diagnostics.
   */
  async sendTestNotification(actor = "cli-self-test"): Promise<WebhookDeliveryResult[]> {
    const now = Date.now();
    const dummyTicket: ApprovalTicket = {
      id: "apv_selftest0000",
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + 300_000).toISOString(),
      actor,
      env: "test",
      protocol: "sql",
      statement: "SELECT 'AegisMCP webhook connectivity check'",
      statementHash: hashApprovalBinding("test", "sql", "SELECT 'AegisMCP webhook connectivity check'"),
      ruleId: "WEBHOOK_SELF_TEST",
      reason: "Manual connectivity verification via aegis test-webhook",
      status: "PENDING",
    };
    return this.notifyWebhooks(dummyTicket);
  }

  private async postJsonWithRetry(
    url: string,
    payload: unknown,
    validateBody?: (parsed: Record<string, unknown>) => string | null,
  ): Promise<{ ok: boolean; status?: number; error?: string }> {
    let lastError = "Unknown error";
    let lastStatus: number | undefined;

    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const res = await fetch(url, {
          method: "POST",
          headers: { "Content-Type": "application/json; charset=utf-8" },
          body: JSON.stringify(payload),
          signal: AbortSignal.timeout(4500),
        });
        lastStatus = res.status;
        const rawText = await res.text();

        if (!res.ok) {
          lastError = `HTTP ${res.status}: ${rawText.slice(0, 200)}`;
          if (res.status >= 500 || res.status === 429) {
            if (attempt === 0) await new Promise((r) => setTimeout(r, 250));
            continue;
          }
          return { ok: false, status: res.status, error: lastError };
        }

        if (validateBody && rawText.trim()) {
          try {
            const parsed = JSON.parse(rawText) as Record<string, unknown>;
            const bodyErr = validateBody(parsed);
            if (bodyErr) {
              return { ok: false, status: res.status, error: bodyErr };
            }
          } catch {
            // Non-JSON 2xx response accepted if no body error
          }
        }
        return { ok: true, status: res.status };
      } catch (err) {
        lastError = err instanceof Error ? err.message : String(err);
        if (attempt === 0) {
          await new Promise((r) => setTimeout(r, 250));
        }
      }
    }
    return { ok: false, status: lastStatus, error: lastError };
  }

  async notifyWebhooks(ticket: ApprovalTicket): Promise<WebhookDeliveryResult[]> {
    const larkUrl = process.env.AEGIS_LARK_WEBHOOK || process.env.AEGIS_FEISHU_WEBHOOK;
    const larkSecret = process.env.AEGIS_LARK_SIGN_SECRET || process.env.AEGIS_FEISHU_SIGN_SECRET;
    const larkKeyword = process.env.AEGIS_LARK_KEYWORD || process.env.AEGIS_FEISHU_KEYWORD;
    const webhookUrl = process.env.AEGIS_WEBHOOK_URL;
    const slackUrl = process.env.AEGIS_SLACK_WEBHOOK;

    const tasks: Array<Promise<WebhookDeliveryResult>> = [];

    if (larkUrl) {
      const safeStmt = ticket.statement.replace(/`/g, "'").replace(/\r?\n/g, " ");
      const titlePrefix = larkKeyword ? `[${larkKeyword}] ` : "";
      const cardPayload: Record<string, unknown> = {
        msg_type: "interactive",
        card: {
          config: { wide_screen_mode: true },
          header: {
            title: {
              tag: "plain_text",
              content: `${titlePrefix}[AegisMCP] Approval Required (${ticket.env.toUpperCase()})`,
            },
            template: "orange",
          },
          elements: [
            {
              tag: "div",
              text: {
                tag: "lark_md",
                content: [
                  `**Ticket ID**: \`${ticket.id}\``,
                  `**Actor**: \`${ticket.actor}\` | **Env**: \`${ticket.env}\` | **Protocol**: \`${ticket.protocol}\``,
                  `**Rule**: \`${ticket.ruleId}\` (${ticket.reason})`,
                  `**Statement**: \`${safeStmt}\``,
                  `**Approve Command**: \`aegis approve ${ticket.id} --by <approver>\``,
                ].join("\n"),
              },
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
      tasks.push(
        this.postJsonWithRetry(larkUrl, cardPayload, (body) => {
          // Feishu/Lark returns HTTP 200 even on auth/keyword/rate-limit errors with non-zero `code` or `StatusCode`!
          if (typeof body.code === "number" && body.code !== 0) {
            return `Lark/Feishu API code=${body.code} msg=${String(body.msg ?? "error")}`;
          }
          if (typeof body.StatusCode === "number" && body.StatusCode !== 0) {
            return `Lark/Feishu API StatusCode=${body.StatusCode} StatusMessage=${String(body.StatusMessage ?? "error")}`;
          }
          return null;
        }).then((r) => ({ channel: "lark" as const, ...r })),
      );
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
      tasks.push(this.postJsonWithRetry(webhookUrl, payload).then((r) => ({ channel: "webhook" as const, ...r })));
    }

    if (slackUrl) {
      const payload = {
        text: `[AegisMCP] Approval Required (${ticket.id}) env=${ticket.env} proto=${ticket.protocol}\nRule: ${ticket.ruleId}\nStatement: ${ticket.statement}\nRun: aegis approve ${ticket.id}`,
      };
      tasks.push(this.postJsonWithRetry(slackUrl, payload).then((r) => ({ channel: "slack" as const, ...r })));
    }

    return Promise.all(tasks);
  }
}
