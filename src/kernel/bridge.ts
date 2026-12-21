import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { EvaluationDecision, EvaluationRequest, FirewallPolicy } from "../policy/types.js";
import { evaluateStatement } from "./evaluator.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
// dist/src/kernel/bridge.js -> package root is 3 levels up
const PKG_ROOT = path.resolve(__dirname, "..", "..", "..");

interface NativeKernelOutput {
  decision: "ALLOW" | "DENY";
  ruleId: string;
  reason: string;
  isMutation: boolean;
  kernel: string;
}

export function resolveKernelBinary(explicitPath?: string): string | null {
  const candidates = [
    explicitPath,
    process.env.AEGIS_KERNEL_BIN,
    path.resolve(PKG_ROOT, "kernel-rs", "target", "release", "aegis-kernel"),
    path.resolve(PKG_ROOT, "kernel-rs", "target", "debug", "aegis-kernel"),
    path.resolve(process.cwd(), "kernel-rs", "target", "release", "aegis-kernel"),
    path.resolve(process.cwd(), "kernel-rs", "target", "debug", "aegis-kernel"),
  ].filter((p): p is string => Boolean(p));

  for (const bin of candidates) {
    if (fs.existsSync(bin)) return bin;
  }
  return null;
}

/**
 * Defense-in-depth evaluation:
 * 1. If a native kernel binary (Rust today; Rattle/Verus verified binary via AEGIS_KERNEL_BIN tomorrow)
 *    is available, invoke it first. Any DENY or crash fails CLOSED immediately.
 * 2. Overlay full Policy-as-Code rules (blockedTables, requireApprovalPatterns, sessionReadOnly, etc.).
 */
export function evaluateWithKernel(
  req: EvaluationRequest,
  policy: FirewallPolicy,
  kernelBinPath?: string,
): EvaluationDecision & { kernel: string } {
  const envKey = String(req.env || "").trim().toLowerCase();
  const envCfg = policy.environments[envKey];
  const bin = resolveKernelBinary(kernelBinPath);

  if (!bin || !envCfg) {
    const tsDecision = evaluateStatement(req, policy);
    return { ...tsDecision, kernel: "ts-fallback" };
  }

  // Run native Rust/verified kernel FIRST so kernel-denied attacks never consume rate-limit quota
  const payload = JSON.stringify({
    env: envKey,
    mode: envCfg.mode,
    protocol: req.protocol,
    statement: req.statement,
  });

  const proc = spawnSync(bin, [], {
    input: payload,
    encoding: "utf8",
    timeout: 3000,
    maxBuffer: 256 * 1024,
  });

  if (proc.error || proc.status !== 0 || !proc.stdout.trim()) {
    return {
      decision: "DENY",
      ruleId: "KERNEL_EXEC_ERROR",
      reason: `Native policy kernel failed (fail-closed): ${proc.error?.message || proc.stderr || `exit ${proc.status}`}`,
      env: req.env,
      protocol: req.protocol,
      isMutation: false,
      requireReadAfterWrite: false,
      sessionReadOnly: true,
      kernel: "native-error",
    };
  }

  let nativeRes: NativeKernelOutput;
  try {
    nativeRes = JSON.parse(proc.stdout.trim()) as NativeKernelOutput;
  } catch {
    return {
      decision: "DENY",
      ruleId: "KERNEL_PARSE_ERROR",
      reason: "Native policy kernel returned invalid JSON (fail-closed)",
      env: req.env,
      protocol: req.protocol,
      isMutation: false,
      requireReadAfterWrite: false,
      sessionReadOnly: true,
      kernel: "native-error",
    };
  }

  if (nativeRes.decision !== "ALLOW") {
    return {
      decision: "DENY",
      ruleId: nativeRes.ruleId || "KERNEL_NON_ALLOW",
      reason: nativeRes.reason || `Native kernel returned non-ALLOW decision: ${String(nativeRes.decision)}`,
      env: envKey,
      protocol: req.protocol,
      isMutation: false,
      requireReadAfterWrite: false,
      sessionReadOnly: envCfg.sessionReadOnly ?? true,
      kernel: nativeRes.kernel || "rust-native",
    };
  }

  const tsDecision = evaluateStatement(req, policy);
  return {
    ...tsDecision,
    kernel: nativeRes.kernel || "rust-native",
  };
}
