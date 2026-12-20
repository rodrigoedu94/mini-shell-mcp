import fs from 'node:fs';
import path from 'node:path';
import { ToolInputError } from './errors.mjs';
import { openInsideRoots, openWriteInsideRoots, resolveExisting } from './paths.mjs';
import { runShell } from './shell.mjs';

const DEFAULT_READ_BYTES = 65536;
const MAX_COMMAND_CHARS = 100_000;

export const TOOL_DEFINITIONS = Object.freeze([
  {
    name: 'run_shell',
    description: 'Run a command on this machine (bash -lc on Linux, pwsh -NoProfile -NonInteractive -Command on Windows). Runs with the service user\'s full privileges. Output is truncated (head and tail kept) and the call is killed at timeout_s (hard ceiling enforced by the server).',
    inputSchema: {
      type: 'object',
      properties: {
        command: { type: 'string', description: 'Command line to execute.' },
        cwd: { type: 'string', description: 'Working directory (default: first allowed root).' },
        timeout_s: { type: 'integer', minimum: 1, description: 'Timeout in seconds; capped at the server maximum.' },
      },
      required: ['command'],
      additionalProperties: false,
    },
  },
  {
    name: 'read_file',
    description: 'Read a UTF-8 text file inside the allowed roots. Symlinks that escape the roots are rejected. Fails closed on platforms without O_NOFOLLOW and /proc/self/fd.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Absolute path, or relative to the first allowed root.' },
        max_bytes: { type: 'integer', minimum: 1, description: `Maximum bytes to read (default ${DEFAULT_READ_BYTES}).` },
      },
      required: ['path'],
      additionalProperties: false,
    },
  },
  {
    name: 'write_file',
    description: 'Write (create or overwrite) a UTF-8 text file inside the allowed roots, creating parent directories. Symlinks are rejected. Fails closed on platforms without O_NOFOLLOW and /proc/self/fd.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Absolute path, or relative to the first allowed root.' },
        content: { type: 'string', description: 'Full file content.' },
      },
      required: ['path', 'content'],
      additionalProperties: false,
    },
  },
]);

function requireString(args, name) {
  if (typeof args[name] !== 'string') throw new ToolInputError(`${name} must be a string`);
  return args[name];
}

function optionalPositiveInt(args, name) {
  if (args[name] === undefined || args[name] === null) return undefined;
  if (!Number.isInteger(args[name]) || args[name] < 1) throw new ToolInputError(`${name} must be a positive integer`);
  return args[name];
}

function requireDirectory(cwd) {
  if (!fs.statSync(cwd, { throwIfNoEntry: false })?.isDirectory()) throw new ToolInputError('cwd is not an existing directory');
  return cwd;
}

function textResult(text, structured, isError = false) {
  return { content: [{ type: 'text', text }], structuredContent: structured, ...(isError ? { isError } : {}) };
}

function formatShell(result) {
  const header = `exit_code: ${result.exit_code}\nsignal: ${result.signal}\ntimed_out: ${result.timed_out}\nduration_ms: ${result.duration_ms}`;
  return `${header}\n--- stdout ---\n${result.stdout}\n--- stderr ---\n${result.stderr}`;
}

export function createTools({ config, audit }) {
  const roots = config.allowedRoots;

  async function runShellTool(args) {
    const command = requireString(args, 'command');
    if (command.trim() === '' || command.length > MAX_COMMAND_CHARS) throw new ToolInputError(`command must be 1..${MAX_COMMAND_CHARS} characters`);
    const requested = optionalPositiveInt(args, 'timeout_s') ?? config.defaultTimeoutS;
    const timeoutS = Math.min(requested, config.maxTimeoutS);
    const cwd = requireDirectory(args.cwd === undefined ? roots[0] : path.resolve(roots[0], requireString(args, 'cwd')));

    audit.log('tool.run_shell', { cwd, timeout_s: timeoutS, ...audit.describeCommand(command) });
    const result = await runShell({ command, cwd, timeoutS, maxOutputBytes: config.maxOutputBytes, shellBin: config.shellBin });
    audit.log('tool.run_shell.done', {
      exit_code: result.exit_code,
      timed_out: result.timed_out,
      duration_ms: result.duration_ms,
      stdout_bytes: result.stdout_total_bytes,
      stderr_bytes: result.stderr_total_bytes,
    });
    return textResult(formatShell(result), { ...result, timeout_s: timeoutS }, result.exit_code !== 0 || result.timed_out);
  }

  async function readFileTool(args) {
    const target = resolveExisting(roots, requireString(args, 'path'));
    const limit = Math.min(optionalPositiveInt(args, 'max_bytes') ?? DEFAULT_READ_BYTES, config.maxReadBytes);
    const fd = openInsideRoots(roots, target, { flags: fs.constants.O_RDONLY });
    try {
      const stat = fs.fstatSync(fd);
      const length = Math.min(stat.size, limit);
      const buffer = Buffer.alloc(length);
      const bytesRead = length === 0 ? 0 : fs.readSync(fd, buffer, 0, length, 0);
      const data = buffer.subarray(0, bytesRead);
      audit.log('tool.read_file', { path: target, bytes: bytesRead, size: stat.size });
      const truncated = stat.size > bytesRead;
      const note = truncated ? `\n[truncated: read ${bytesRead} of ${stat.size} bytes]` : '';
      return textResult(data.toString('utf8') + note, { path: target, bytes_read: bytesRead, size: stat.size, truncated });
    } finally {
      fs.closeSync(fd);
    }
  }

  async function writeFileTool(args) {
    const rawPath = requireString(args, 'path');
    const content = requireString(args, 'content');
    const bytes = Buffer.byteLength(content, 'utf8');
    if (bytes > config.maxWriteBytes) throw new ToolInputError(`content exceeds ${config.maxWriteBytes} bytes`);
    const { fd, target } = openWriteInsideRoots(roots, rawPath);
    try {
      fs.ftruncateSync(fd, 0);
      fs.writeSync(fd, content);
    } finally {
      fs.closeSync(fd);
    }
    audit.log('tool.write_file', { path: target, bytes });
    return textResult(`wrote ${bytes} bytes to ${target}`, { path: target, bytes_written: bytes });
  }

  const handlers = { run_shell: runShellTool, read_file: readFileTool, write_file: writeFileTool };

  async function call(name, args) {
    const handler = handlers[name];
    if (!handler) return null;
    try {
      return await handler(args ?? {});
    } catch (error) {
      if (error instanceof ToolInputError) {
        audit.log('tool.rejected', { tool: name, reason: error.message });
        return { isError: true, content: [{ type: 'text', text: error.message }] };
      }
      const code = error?.code ?? 'EUNKNOWN';
      audit.log('tool.failed', { tool: name, code });
      return { isError: true, content: [{ type: 'text', text: `${name} failed (${code})` }] };
    }
  }

  return { definitions: TOOL_DEFINITIONS, call };
}
