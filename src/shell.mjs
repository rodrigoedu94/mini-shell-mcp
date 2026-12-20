import { spawn } from 'node:child_process';

const KILL_GRACE_MS = 2000;
const HEAD_SHARE = 0.6;
const SCRUBBED_ENV_PREFIXES = ['MCP_', 'CF_ACCESS_', 'OIDC_'];

function isContinuation(byte) {
  return (byte & 0xc0) === 0x80;
}

function utf8Width(lead) {
  if (lead >= 0xf0) return 4;
  if (lead >= 0xe0) return 3;
  if (lead >= 0xc0) return 2;
  return 1;
}

function lastNonContinuationIndex(buffer) {
  let index = buffer.length - 1;
  while (index >= 0) {
    if (!isContinuation(buffer[index])) return index;
    index -= 1;
  }
  return -1;
}

function trimUtf8HeadEnd(buffer) {
  const leadIndex = lastNonContinuationIndex(buffer);
  if (leadIndex < 0) return buffer.subarray(0, 0);
  const width = utf8Width(buffer[leadIndex]);
  return leadIndex + width > buffer.length ? buffer.subarray(0, leadIndex) : buffer;
}

function trimUtf8TailStart(buffer) {
  let start = 0;
  while (start < buffer.length) {
    if (!isContinuation(buffer[start])) return buffer.subarray(start);
    start += 1;
  }
  return buffer.subarray(buffer.length);
}

class OutputCollector {
  constructor(maxBytes) {
    this.headLimit = Math.ceil(maxBytes * HEAD_SHARE);
    this.tailLimit = maxBytes - this.headLimit;
    this.head = [];
    this.headBytes = 0;
    this.tail = Buffer.alloc(0);
    this.total = 0;
  }

  push(chunk) {
    this.total += chunk.length;
    let rest = chunk;
    if (this.headBytes < this.headLimit) {
      const take = Math.min(this.headLimit - this.headBytes, rest.length);
      this.head.push(rest.subarray(0, take));
      this.headBytes += take;
      rest = rest.subarray(take);
    }
    if (rest.length > 0) {
      const combined = Buffer.concat([this.tail, rest]);
      this.tail = combined.subarray(Math.max(0, combined.length - this.tailLimit));
    }
  }

  toResult() {
    const rawDropped = this.total - this.headBytes - this.tail.length;
    if (rawDropped <= 0) {
      const text = Buffer.concat([...this.head, this.tail]).toString('utf8');
      return { text, truncated: false, total_bytes: this.total };
    }
    const headBuffer = trimUtf8HeadEnd(Buffer.concat(this.head));
    const tailBuffer = trimUtf8TailStart(this.tail);
    const dropped = this.total - headBuffer.length - tailBuffer.length;
    const head = headBuffer.toString('utf8');
    const tail = tailBuffer.toString('utf8');
    const marker = `\n[... ${dropped} bytes truncated ...]\n`;
    return { text: head + marker + tail, truncated: true, total_bytes: this.total };
  }
}

export function shellInvocation(platform, command, shellBin) {
  if (platform === 'win32') return { bin: shellBin ?? 'pwsh', args: ['-NoProfile', '-NonInteractive', '-Command', command] };
  return { bin: shellBin ?? 'bash', args: ['-lc', command] };
}

function scrubbedEnv(env) {
  return Object.fromEntries(
    Object.entries(env).filter(([name]) => !SCRUBBED_ENV_PREFIXES.some((prefix) => name.startsWith(prefix))),
  );
}

function killTree(child, platform) {
  if (child.pid === undefined) return;
  if (platform === 'win32') {
    if (child.exitCode !== null || child.signalCode !== null) return;
    const killer = spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
    killer.on('error', () => child.kill('SIGKILL'));
    killer.on('exit', (code) => {
      if (code !== 0) child.kill('SIGKILL');
    });
    return;
  }
  try {
    process.kill(-child.pid, 'SIGKILL');
  } catch {
    child.kill('SIGKILL');
  }
}

export function runShell({ command, cwd, timeoutS, maxOutputBytes, shellBin = null, platform = process.platform, env = process.env }) {
  const { bin, args } = shellInvocation(platform, command, shellBin);
  const started = Date.now();
  const stdout = new OutputCollector(maxOutputBytes);
  const stderr = new OutputCollector(maxOutputBytes);

  return new Promise((resolve) => {
    let timedOut = false;
    let settled = false;
    let timer;
    let graceTimer;

    const child = spawn(bin, args, {
      cwd,
      env: scrubbedEnv(env),
      detached: platform !== 'win32',
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });

    const finish = (exitCode, signal, spawnError) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearTimeout(graceTimer);
      child.stdout?.destroy();
      child.stderr?.destroy();
      const out = stdout.toResult();
      const err = stderr.toResult();
      resolve({
        exit_code: exitCode,
        signal,
        timed_out: timedOut,
        duration_ms: Date.now() - started,
        stdout: out.text,
        stderr: spawnError ? `${err.text}${spawnError}` : err.text,
        stdout_truncated: out.truncated,
        stderr_truncated: err.truncated,
        stdout_total_bytes: out.total_bytes,
        stderr_total_bytes: err.total_bytes,
      });
    };

    child.stdout.on('data', (chunk) => stdout.push(chunk));
    child.stderr.on('data', (chunk) => stderr.push(chunk));
    child.on('error', (error) => finish(null, null, `spawn failed: ${error.code ?? error.message}`));
    child.on('close', (code, signal) => finish(code, signal));
    child.on('exit', (code, signal) => {
      graceTimer = setTimeout(() => {
        if (platform !== 'win32') killTree(child, platform);
        finish(code, signal);
      }, KILL_GRACE_MS);
    });

    timer = setTimeout(() => {
      timedOut = true;
      killTree(child, platform);
    }, timeoutS * 1000);
  });
}
