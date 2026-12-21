import { type ChildProcessWithoutNullStreams, execFile, spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { EnvironmentPolicy, EvaluationDecision, EvaluationRequest, FirewallPolicy } from "../policy/types.js";
import { evaluateStatement } from "./evaluator.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PKG_ROOT = path.resolve(__dirname, "..", "..", "..");

interface NativeKernelOutput {
  decision: "ALLOW" | "DENY";
  ruleId: string;
  reason: string;
  isMutation: boolean;
  kernel: string;
}

export function getPlatformKernelFilename(platform = process.platform, arch = process.arch): string {
  const ext = platform === "win32" ? ".exe" : "";
  return `aegis-kernel-${platform}-${arch}${ext}`;
}

function isBinaryCompatibleWithHost(filePath: string, platform = process.platform): boolean {
  let fd: number | null = null;
  try {
    fd = fs.openSync(filePath, "r");
    const hdr = Buffer.alloc(4);
    const n = fs.readSync(fd, hdr, 0, 4, 0);
    if (n < 4) return false;
    if (platform === "linux") {
      return hdr[0] === 0x7f && hdr[1] === 0x45 && hdr[2] === 0x4c && hdr[3] === 0x46; // \x7ELF
    }
    if (platform === "darwin") {
      const magic = hdr.readUInt32BE(0);
      return magic === 0xcffaedfe || magic === 0xfeedfacf || magic === 0xcafebabe || magic === 0xbebafeca;
    }
    if (platform === "win32") {
      return hdr[0] === 0x4d && hdr[1] === 0x5a; // MZ
    }
    return true;
  } catch {
    return false;
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
  }
}

function ensureExecutableBit(filePath: string): void {
  if (process.platform === "win32") return;
  try {
    fs.accessSync(filePath, fs.constants.X_OK);
  } catch {
    try {
      fs.chmodSync(filePath, 0o755);
    } catch {
      // ignore read-only fs
    }
  }
}

export function resolveKernelBinary(explicitPath?: string): string | null {
  const custom = explicitPath || process.env.AEGIS_KERNEL_BIN;
  if (custom) {
    return fs.existsSync(custom) ? custom : null;
  }

  const ext = process.platform === "win32" ? ".exe" : "";
  const prebuiltName = getPlatformKernelFilename();
  const candidates = [
    path.resolve(PKG_ROOT, "prebuilds", prebuiltName),
    path.resolve(PKG_ROOT, "kernel-rs", "target", "release", `aegis-kernel${ext}`),
    path.resolve(PKG_ROOT, "kernel-rs", "target", "debug", `aegis-kernel${ext}`),
    path.resolve(process.cwd(), "prebuilds", prebuiltName),
    path.resolve(process.cwd(), "kernel-rs", "target", "release", `aegis-kernel${ext}`),
    path.resolve(process.cwd(), "kernel-rs", "target", "debug", `aegis-kernel${ext}`),
  ];

  for (const bin of candidates) {
    if (fs.existsSync(bin) && isBinaryCompatibleWithHost(bin)) {
      ensureExecutableBit(bin);
      return bin;
    }
  }
  return null;
}

function mergeNativeAndTsDecision(
  req: EvaluationRequest,
  envKey: string,
  envCfg: EnvironmentPolicy,
  policy: FirewallPolicy,
  nativeRes: NativeKernelOutput,
): EvaluationDecision & { kernel: string } {
  if (nativeRes.decision !== "ALLOW") {
    // Respect explicit non-prod policy opt-outs in aegis.yaml (never permitted in strict_read_only!)
    const optedOutInGuardedCrud =
      envCfg.mode === "guarded_crud" &&
      ((nativeRes.ruleId === "SQL_MISSING_WHERE" && envCfg.requireWhereOnSqlMutation === false) ||
        (nativeRes.ruleId === "SQL_TAUTOLOGY_WHERE" && envCfg.blockTautologyWhere === false) ||
        ((nativeRes.ruleId === "SQL_DDL_BLOCKED" || nativeRes.ruleId === "SQL_FORBIDDEN_LEAD") && envCfg.blockDdl === false) ||
        (nativeRes.ruleId === "MONGO_EMPTY_MANY_FILTER" && envCfg.requireNonEmptyFilterOnMongoMany === false) ||
        (nativeRes.ruleId === "MONGO_FORBIDDEN_METHOD" && envCfg.blockMongoDrop === false) ||
        (nativeRes.ruleId === "REDIS_BLOCKED_CMD" && Array.isArray(envCfg.blockedRedisCommands)));

    if (!optedOutInGuardedCrud) {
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
  }
  const tsDecision = evaluateStatement(req, policy);
  return {
    ...tsDecision,
    kernel: nativeRes.kernel || "rust-native",
  };
}

/**
 * Persistent non-blocking Rust `--daemon` co-process client.
 * Eliminates `spawnSync` main-thread event-loop stalls and fork/exec overhead under concurrent HTTP Gateway / Proxy load.
 * Automatically `unref()`s when idle so short-lived CLI processes exit cleanly, and fails closed + respawns on crash.
 */
class KernelDaemonClient {
  private child: ChildProcessWithoutNullStreams | null = null;
  private buf = "";
  private readonly queue: Array<{
    resolve: (res: NativeKernelOutput | { error: string }) => void;
    timer: NodeJS.Timeout;
  }> = [];

  constructor(private readonly binPath: string) {}

  private updateRefState(): void {
    if (!this.child) return;
    const handles = [
      this.child,
      this.child.stdin as unknown as { ref?: () => void; unref?: () => void },
      this.child.stdout as unknown as { ref?: () => void; unref?: () => void },
      this.child.stderr as unknown as { ref?: () => void; unref?: () => void },
    ];
    if (this.queue.length > 0) {
      for (const h of handles) h?.ref?.();
    } else {
      for (const h of handles) h?.unref?.();
    }
  }

  private ensureSpawned(): ChildProcessWithoutNullStreams {
    if (this.child && this.child.exitCode === null && !this.child.killed) {
      return this.child;
    }
    this.buf = "";
    const proc = spawn(this.binPath, ["--daemon"], {
      stdio: ["pipe", "pipe", "pipe"],
    });
    proc.stderr.resume();
    this.child = proc;

    proc.stdout.setEncoding("utf8");
    proc.stdout.on("data", (chunk: string) => {
      this.buf += chunk;
      let nl = this.buf.indexOf("\n");
      while (nl !== -1) {
        const line = this.buf.slice(0, nl).trim();
        this.buf = this.buf.slice(nl + 1);
        nl = this.buf.indexOf("\n");
        if (!line) continue;
        const item = this.queue.shift();
        if (!item) continue;
        clearTimeout(item.timer);
        try {
          item.resolve(JSON.parse(line) as NativeKernelOutput);
        } catch {
          item.resolve({ error: "Invalid JSON from kernel daemon" });
        }
      }
      this.updateRefState();
    });

    const failAll = (reason: string) => {
      if (this.child === proc) {
        this.child = null;
      }
      while (this.queue.length > 0) {
        const item = this.queue.shift()!;
        clearTimeout(item.timer);
        item.resolve({ error: reason });
      }
    };

    proc.on("error", (err) => failAll(err.message));
    proc.on("close", (code) => failAll(`Kernel daemon exited (${code ?? "signal"})`));
    this.updateRefState();
    return proc;
  }

  evaluateLine(jsonLine: string, timeoutMs = 2500): Promise<NativeKernelOutput | { error: string }> {
    return new Promise((resolve) => {
      let proc: ChildProcessWithoutNullStreams;
      try {
        proc = this.ensureSpawned();
      } catch (err) {
        resolve({ error: err instanceof Error ? err.message : String(err) });
        return;
      }
      const timer = setTimeout(() => {
        const idx = this.queue.findIndex((q) => q.timer === timer);
        if (idx !== -1) this.queue.splice(idx, 1);
        try {
          proc.kill("SIGKILL");
        } catch {
          // ignore
        }
        if (this.child === proc) this.child = null;
        resolve({ error: "Native policy kernel daemon timed out (fail-closed)" });
      }, timeoutMs);
      timer.unref?.();

      this.queue.push({ resolve, timer });
      this.updateRefState();
      try {
        proc.stdin.write(`${jsonLine}\n`);
      } catch (err) {
        const idx = this.queue.findIndex((q) => q.timer === timer);
        if (idx !== -1) this.queue.splice(idx, 1);
        clearTimeout(timer);
        this.updateRefState();
        resolve({ error: err instanceof Error ? err.message : String(err) });
      }
    });
  }
}

const daemonPool = new Map<string, KernelDaemonClient>();

function evalOneShotAsync(bin: string, payload: string): Promise<NativeKernelOutput | { error: string }> {
  return new Promise((resolve) => {
    const proc = execFile(bin, [], { timeout: 3000, maxBuffer: 256 * 1024 }, (err, stdout, stderr) => {
      if (err || !stdout.trim()) {
        resolve({ error: err?.message || stderr || "Empty kernel output" });
        return;
      }
      try {
        resolve(JSON.parse(stdout.trim()) as NativeKernelOutput);
      } catch {
        resolve({ error: "Invalid JSON from native kernel" });
      }
    });
    proc.stdin?.end(payload);
  });
}

/**
 * Non-blocking async kernel evaluation for high-concurrency MCP Proxy and Streamable HTTP Gateway.
 * Uses the persistent `--daemon` Rust co-process (~0.02ms/op, zero main-thread stalls); falls back cleanly
 * to async one-shot execution if an external `AEGIS_KERNEL_BIN` binary does not implement `--daemon`.
 */
export async function evaluateWithKernelAsync(
  req: EvaluationRequest,
  policy: FirewallPolicy,
  kernelBinPath?: string,
): Promise<EvaluationDecision & { kernel: string }> {
  const envKey = String(req.env || "").trim().toLowerCase();
  const envCfg = policy.environments[envKey];
  const bin = resolveKernelBinary(kernelBinPath);

  if (!bin || !envCfg) {
    const tsDecision = evaluateStatement(req, policy);
    return { ...tsDecision, kernel: "ts-fallback" };
  }

  const payload = JSON.stringify({
    env: envKey,
    mode: envCfg.mode,
    protocol: req.protocol,
    statement: req.statement,
  });

  const isBundledDaemonCapable = path.basename(bin).startsWith("aegis-kernel");
  let nativeOut: NativeKernelOutput | { error: string };

  if (isBundledDaemonCapable) {
    let client = daemonPool.get(bin);
    if (!client) {
      client = new KernelDaemonClient(bin);
      daemonPool.set(bin, client);
    }
    nativeOut = await client.evaluateLine(payload);
  } else {
    nativeOut = await evalOneShotAsync(bin, payload);
  }

  if ("error" in nativeOut) {
    return {
      decision: "DENY",
      ruleId: "KERNEL_EXEC_ERROR",
      reason: `Native policy kernel failed (fail-closed): ${nativeOut.error}`,
      env: req.env,
      protocol: req.protocol,
      isMutation: false,
      requireReadAfterWrite: false,
      sessionReadOnly: true,
      kernel: "native-error",
    };
  }

  return mergeNativeAndTsDecision(req, envKey, envCfg, policy, nativeOut);
}

/**
 * Synchronous defense-in-depth evaluation (kept for synchronous CLI & unit test callers).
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

  return mergeNativeAndTsDecision(req, envKey, envCfg, policy, nativeRes);
}
