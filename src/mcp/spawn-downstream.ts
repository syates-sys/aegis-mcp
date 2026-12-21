import { type ChildProcessByStdio, spawn } from "node:child_process";
import path from "node:path";
import type { Readable, Writable } from "node:stream";

const WIN32_CMD_SHIMS = new Set(["npx", "npm", "pnpm", "yarn", "corepack"]);

function escapeWin32CmdToken(arg: string): string {
  const crtQuoted = `"${arg.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\*)$/, "$1$1")}"`;
  return crtQuoted.replace(/[()%!^"<>&|]/g, "^$&");
}

/**
 * Build a CVE-2024-27980-safe Windows `cmd.exe /d /s /c` invocation for `.cmd`/`.bat` shims (`npx`, `npm`, `pnpm`, `yarn`).
 * Escapes `cmd.exe` metacharacters (`&`, `|`, `%`, `>`, `<`, `^`, `!`, `(`, `)`) so connection strings like
 * `postgresql://u:p@host/db?sslmode=require&connect_timeout=5` cannot inject shell commands or fail with `ENOENT`/`EINVAL`.
 */
export function buildWin32CmdInvocation(
  cmd: string,
  args: string[],
  comSpec = process.env.ComSpec || "cmd.exe",
): { file: string; args: string[]; windowsVerbatimArguments: boolean } | null {
  const base = path.basename(cmd).toLowerCase();
  const isBatchExt = base.endsWith(".cmd") || base.endsWith(".bat");
  const isKnownShim = WIN32_CMD_SHIMS.has(base);
  if (!isBatchExt && !isKnownShim) {
    return null;
  }
  const resolvedCmd = isKnownShim && !isBatchExt ? `${cmd}.cmd` : cmd;
  const joined = [escapeWin32CmdToken(resolvedCmd), ...args.map(escapeWin32CmdToken)].join(" ");
  return {
    file: comSpec,
    args: ["/d", "/s", "/c", `"${joined}"`],
    windowsVerbatimArguments: true,
  };
}

/**
 * Cross-platform downstream stdio MCP spawner.
 * - POSIX (`darwin`/`linux`): direct `spawn(cmd, args)` with zero shell involvement.
 * - Windows (`win32`): automatically wraps `npx`/`npm`/`*.cmd` shims safely without `EINVAL`/`ENOENT`.
 */
export function spawnDownstreamMcp(
  cmd: string,
  args: string[],
  env: NodeJS.ProcessEnv = process.env,
): ChildProcessByStdio<Writable, Readable, null> {
  if (process.platform === "win32") {
    const winSpec = buildWin32CmdInvocation(cmd, args);
    if (winSpec) {
      return spawn(winSpec.file, winSpec.args, {
        stdio: ["pipe", "pipe", "inherit"],
        env,
        windowsVerbatimArguments: winSpec.windowsVerbatimArguments,
      });
    }
  }
  return spawn(cmd, args, {
    stdio: ["pipe", "pipe", "inherit"],
    env,
  });
}
