import crypto from 'node:crypto';
import { createRedactor, redactDeep } from './redact.mjs';

const COMMAND_PREVIEW_CHARS = 200;

export function createAudit({ secrets = [], write = (line) => process.stderr.write(`${line}\n`) } = {}) {
  const redact = createRedactor(secrets);

  function log(event, fields = {}) {
    const entry = redactDeep(redact, { ts: new Date().toISOString(), event, ...fields });
    write(redact(JSON.stringify(entry)));
  }

  function describeCommand(command) {
    return {
      command_sha256: crypto.createHash('sha256').update(command).digest('hex').slice(0, 16),
      command_preview: redact(command.slice(0, COMMAND_PREVIEW_CHARS)),
    };
  }

  return { log, redact, describeCommand };
}
