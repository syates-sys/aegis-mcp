import fs from "node:fs";

/**
 * Synchronous cross-process advisory file lock using atomic `O_CREAT | O_EXCL` (`"wx"`).
 * Automatically breaks stale locks older than `staleMs` (default 10s).
 */
export function withFileLock<T>(targetPath: string, fn: () => T, staleMs = 10_000): T {
  const lockPath = `${targetPath}.lock`;
  const deadline = Date.now() + 2500;
  let acquired = false;

  while (Date.now() < deadline) {
    try {
      const fd = fs.openSync(lockPath, "wx", 0o600);
      fs.writeSync(fd, String(process.pid));
      fs.closeSync(fd);
      acquired = true;
      break;
    } catch {
      try {
        const st = fs.statSync(lockPath);
        if (Date.now() - st.mtimeMs > staleMs) {
          fs.unlinkSync(lockPath);
          continue;
        }
      } catch {
        continue;
      }
      const sab = new SharedArrayBuffer(4);
      Atomics.wait(new Int32Array(sab), 0, 0, 2);
    }
  }

  try {
    return fn();
  } finally {
    if (acquired) {
      try {
        fs.unlinkSync(lockPath);
      } catch {
        // ignore
      }
    }
  }
}
