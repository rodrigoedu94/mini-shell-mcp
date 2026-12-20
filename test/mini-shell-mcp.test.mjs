import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

const SRC = new URL('../src/', import.meta.url);
const load = (name) => import(new URL(name, SRC));
const { loadConfig, ConfigError } = await load('config.mjs');
const { createApp } = await load('server.mjs');
const { createAudit } = await load('audit.mjs');
const { createRedactor } = await load('redact.mjs');

const SIGNING_SECRET = crypto.randomBytes(48).toString('base64url');
const OWNER_PASSWORD = crypto.randomBytes(18).toString('base64url');
const fake = (...parts) => parts.join('');
const REDIRECT_URI = 'https://gemini.example/oauth/callback';

function freePort() {
  return new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const { port } = probe.address();
      probe.close(() => resolve(port));
    });
  });
}

async function startServer(overrides = {}) {
  const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), 'mini-shell-'));
  const root = path.join(sandbox, 'root');
  const outside = path.join(sandbox, 'outside');
  fs.mkdirSync(root);
  fs.mkdirSync(outside);
  fs.writeFileSync(path.join(outside, 'secret.txt'), 'top-secret-outside');
  const port = await freePort();
  const config = loadConfig({
    MCP_PUBLIC_URL: `http://127.0.0.1:${port}`,
    MCP_PORT: String(port),
    MCP_SIGNING_SECRET: SIGNING_SECRET,
    MCP_OWNER_PASSWORD: OWNER_PASSWORD,
    MCP_ALLOWED_ROOTS: root,
    MCP_MAX_TIMEOUT_S: '5',
    MCP_MAX_OUTPUT_BYTES: '1000',
    ...overrides,
  });
  const logs = [];
  const audit = createAudit({ secrets: [SIGNING_SECRET, OWNER_PASSWORD], write: (line) => logs.push(line) });
  const server = createApp(config, { audit });
  await new Promise((resolve) => server.listen(port, '127.0.0.1', resolve));
  return {
    base: `http://127.0.0.1:${port}`,
    root: config.allowedRoots[0],
    outside,
    logs,
    async close() {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
      fs.rmSync(sandbox, { recursive: true, force: true });
    },
  };
}

const pkcePair = () => {
  const verifier = crypto.randomBytes(48).toString('base64url');
  return { verifier, challenge: crypto.createHash('sha256').update(verifier).digest('base64url') };
};

async function registerClient(base) {
  const response = await fetch(`${base}/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ client_name: 'Gemini Web', redirect_uris: [REDIRECT_URI] }),
  });
  assert.equal(response.status, 201);
  return response.json();
}

function authorizeParams(clientId, challenge, extra = {}) {
  return new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: REDIRECT_URI,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    state: 'state-123',
    ...extra,
  });
}

async function obtainCode(base, clientId, challenge) {
  const params = authorizeParams(clientId, challenge);
  const response = await fetch(`${base}/authorize`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams([...params, ['owner_password', OWNER_PASSWORD]]),
  });
  assert.equal(response.status, 302);
  const location = new URL(response.headers.get('location'));
  assert.equal(location.origin + location.pathname, REDIRECT_URI);
  assert.equal(location.searchParams.get('state'), 'state-123');
  assert.equal(location.searchParams.get('iss'), base);
  return location.searchParams.get('code');
}

function exchange(base, form) {
  return fetch(`${base}/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(form),
  });
}

async function login(base) {
  const { client_id: clientId } = await registerClient(base);
  const { verifier, challenge } = pkcePair();
  const code = await obtainCode(base, clientId, challenge);
  const response = await exchange(base, {
    grant_type: 'authorization_code',
    code,
    client_id: clientId,
    redirect_uri: REDIRECT_URI,
    code_verifier: verifier,
  });
  assert.equal(response.status, 200);
  return { clientId, code, verifier, tokens: await response.json() };
}

let rpcId = 0;
async function rpc(base, accessToken, method, params) {
  const response = await fetch(`${base}/mcp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', Authorization: `Bearer ${accessToken}` },
    body: JSON.stringify({ jsonrpc: '2.0', id: ++rpcId, method, params }),
  });
  assert.equal(response.status, 200);
  return (await response.json());
}

const callTool = async (base, token, name, args) => (await rpc(base, token, 'tools/call', { name, arguments: args })).result;

test('config fails closed without secrets, roots or public URL', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mini-shell-cfg-'));
  const valid = {
    MCP_PUBLIC_URL: 'https://shell.example.com',
    MCP_SIGNING_SECRET: SIGNING_SECRET,
    MCP_OWNER_PASSWORD: OWNER_PASSWORD,
    MCP_ALLOWED_ROOTS: root,
  };
  assert.equal(loadConfig(valid).host, '127.0.0.1');
  for (const name of Object.keys(valid)) {
    const env = { ...valid };
    delete env[name];
    assert.throws(() => loadConfig(env), ConfigError, `${name} must be required`);
  }
  assert.throws(() => loadConfig({ ...valid, MCP_SIGNING_SECRET: 'short' }), ConfigError);
  assert.throws(() => loadConfig({ ...valid, MCP_OWNER_PASSWORD: 'short' }), ConfigError);
  assert.throws(() => loadConfig({ ...valid, MCP_PUBLIC_URL: 'http://shell.example.com' }), ConfigError);
  assert.throws(() => loadConfig({ ...valid, MCP_HOST: '0.0.0.0' }), ConfigError);
  assert.throws(() => loadConfig({ ...valid, MCP_ALLOWED_ROOTS: path.join(root, 'missing') }), ConfigError);
  const plainFile = path.join(root, 'plain.txt');
  fs.writeFileSync(plainFile, 'x');
  assert.throws(() => loadConfig({ ...valid, MCP_ALLOWED_ROOTS: plainFile }), /not a directory/);
  assert.equal(loadConfig({ ...valid, MCP_HOST: '0.0.0.0', MCP_ALLOW_NON_LOOPBACK: '1' }).host, '0.0.0.0');
  fs.rmSync(root, { recursive: true, force: true });
});

test('rejects unauthenticated /mcp with 401 and serves OAuth metadata', async () => {
  const app = await startServer();
  try {
    const anonymous = await fetch(`${app.base}/mcp`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    assert.equal(anonymous.status, 401);
    const challenge = anonymous.headers.get('www-authenticate');
    assert.match(challenge, /^Bearer resource_metadata="[^"]+\/\.well-known\/oauth-protected-resource"/);
    assert.doesNotMatch(challenge, /error=/);

    const forged = await fetch(`${app.base}/mcp`, { method: 'POST', headers: { Authorization: 'Bearer not.a.token' }, body: '{}' });
    assert.equal(forged.status, 401);
    assert.match(forged.headers.get('www-authenticate'), /error="invalid_token"/);

    const resourceUrl = challenge.match(/resource_metadata="([^"]+)"/)[1];
    const resource = await (await fetch(resourceUrl)).json();
    assert.equal(resource.resource, `${app.base}/mcp`);
    assert.deepEqual(resource.authorization_servers, [app.base]);

    const server = await (await fetch(`${app.base}/.well-known/oauth-authorization-server`)).json();
    assert.equal(server.issuer, app.base);
    assert.deepEqual(server.code_challenge_methods_supported, ['S256']);
    assert.deepEqual(server.grant_types_supported, ['authorization_code']);
    assert.deepEqual((await registerClient(app.base)).grant_types, ['authorization_code']);
    assert.equal(server.registration_endpoint, `${app.base}/register`);
    assert.equal(server.token_endpoint, `${app.base}/token`);
    assert.equal((await fetch(`${app.base}/health`)).status, 200);
  } finally {
    await app.close();
  }
});

test('OAuth DCR + PKCE flow yields a token that drives tools/list and tools/call', async () => {
  const app = await startServer();
  try {
    const { tokens } = await login(app.base);
    assert.equal(tokens.token_type, 'Bearer');
    assert.equal(Object.hasOwn(tokens, 'refresh_token'), false);

    const init = await rpc(app.base, tokens.access_token, 'initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '0' } });
    assert.equal(init.result.serverInfo.name, 'mini-shell-mcp');

    const list = await rpc(app.base, tokens.access_token, 'tools/list');
    assert.deepEqual(list.result.tools.map((tool) => tool.name).sort(), ['read_file', 'run_shell', 'write_file']);

    const echoed = await callTool(app.base, tokens.access_token, 'run_shell', { command: 'echo hello-mcp' });
    assert.equal(echoed.structuredContent.exit_code, 0);
    assert.match(echoed.structuredContent.stdout, /hello-mcp/);

    assert.equal((await rpc(app.base, tokens.access_token, 'tools/call', { name: 'nope' })).error.code, -32602);
    assert.equal((await rpc(app.base, tokens.access_token, 'resources/list')).error.code, -32601);

    const notification = await fetch(`${app.base}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokens.access_token}` },
      body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
    });
    assert.equal(notification.status, 202);

    const refresh = await exchange(app.base, { grant_type: 'refresh_token', refresh_token: 'retired' });
    assert.equal(refresh.status, 400);
    assert.equal((await refresh.json()).error, 'unsupported_grant_type');
  } finally {
    await app.close();
  }
});

test('OAuth enforces PKCE, single-use codes, redirect URIs and the owner password', async () => {
  const app = await startServer();
  try {
    const { clientId, code, verifier } = await login(app.base);

    const replay = await exchange(app.base, { grant_type: 'authorization_code', code, client_id: clientId, redirect_uri: REDIRECT_URI, code_verifier: verifier });
    assert.equal(replay.status, 400);
    assert.equal((await replay.json()).error, 'invalid_grant');

    const pair = pkcePair();
    const freshCode = await obtainCode(app.base, clientId, pair.challenge);
    const wrongVerifier = await exchange(app.base, { grant_type: 'authorization_code', code: freshCode, client_id: clientId, redirect_uri: REDIRECT_URI, code_verifier: pkcePair().verifier });
    assert.equal(wrongVerifier.status, 400);

    const plain = await fetch(`${app.base}/authorize?${authorizeParams(clientId, pair.challenge, { code_challenge_method: 'plain' })}`, { redirect: 'manual' });
    assert.equal(plain.status, 302);
    assert.equal(new URL(plain.headers.get('location')).searchParams.get('error'), 'invalid_request');

    const badChallenge = await fetch(`${app.base}/authorize?${authorizeParams(clientId, `${pair.challenge}a`)}`, { redirect: 'manual' });
    assert.equal(badChallenge.status, 302);
    assert.equal(new URL(badChallenge.headers.get('location')).searchParams.get('error'), 'invalid_request');

    const nonCanonical = await fetch(`${app.base}/authorize?${authorizeParams(clientId, `${pair.challenge.slice(0, 42)}B`)}`, { redirect: 'manual' });
    assert.equal(nonCanonical.status, 302);
    assert.equal(new URL(nonCanonical.headers.get('location')).searchParams.get('error'), 'invalid_request');

    const badRedirect = await fetch(`${app.base}/authorize?${authorizeParams(clientId, pair.challenge, { redirect_uri: 'https://evil.example/cb' })}`, { redirect: 'manual' });
    assert.equal(badRedirect.status, 400);

    const insecure = await fetch(`${app.base}/register`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ redirect_uris: ['http://evil.example/cb'] }) });
    assert.equal(insecure.status, 400);

    const page = await fetch(`${app.base}/authorize?${authorizeParams(clientId, pair.challenge)}`);
    assert.equal(page.status, 200);
    assert.match(await page.text(), /name="owner_password"/);

    const wrongPassword = await fetch(`${app.base}/authorize`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams([...authorizeParams(clientId, pair.challenge), ['owner_password', 'definitely-wrong-password']]),
    });
    assert.equal(wrongPassword.status, 401);
  } finally {
    await app.close();
  }
});

test('OAuth locks out password guessing after repeated failures', async () => {
  const app = await startServer();
  try {
    const { client_id: clientId } = await registerClient(app.base);
    const { challenge } = pkcePair();
    const attempt = (password) => fetch(`${app.base}/authorize`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams([...authorizeParams(clientId, challenge), ['owner_password', password]]),
    });
    for (let index = 0; index < 5; index += 1) assert.equal((await attempt(`wrong-password-${index}`)).status, 401);
    assert.equal((await attempt(OWNER_PASSWORD)).status, 429);
  } finally {
    await app.close();
  }
});

test('OAuth endpoints answer oversized bodies with 413 OAuth errors', async () => {
  const app = await startServer();
  try {
    const body = `x=${'a'.repeat(70 * 1024)}`;
    const headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
    const tokenRes = await fetch(`${app.base}/token`, { method: 'POST', headers, body });
    assert.equal(tokenRes.status, 413);
    assert.equal((await tokenRes.json()).error, 'invalid_request');
    const authorizeRes = await fetch(`${app.base}/authorize`, { method: 'POST', headers, body });
    assert.equal(authorizeRes.status, 413);
    assert.equal((await authorizeRes.json()).error, 'invalid_request');
  } finally {
    await app.close();
  }
});

test('OAuth 413 reaches a client streaming a slow partial body', async () => {
  const app = await startServer();
  try {
    const port = new URL(app.base).port;
    const raw = await new Promise((resolve, reject) => {
      const socket = net.connect(Number(port), '127.0.0.1');
      let data = '';
      const timer = setTimeout(() => {
        socket.destroy();
        reject(new Error('timed out waiting for 413 response'));
      }, 5000);
      socket.setEncoding('utf8');
      socket.on('connect', () => {
        socket.write(`POST /token HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: ${1024 * 1024}\r\n\r\n`);
        socket.write(`x=${'a'.repeat(70 * 1024)}`);
      });
      socket.on('data', (chunk) => {
        data += chunk;
        if (data.includes('\r\n\r\n') && data.includes('}')) {
          clearTimeout(timer);
          socket.destroy();
          resolve(data);
        }
      });
      socket.on('error', (error) => {
        clearTimeout(timer);
        reject(error);
      });
      socket.on('close', () => {
        if (!data) {
          clearTimeout(timer);
          reject(new Error('connection closed before the 413 response'));
        }
      });
    });
    assert.match(raw, /^HTTP\/1\.1 413 /);
    assert.match(raw, /"error":"invalid_request"/);
    assert.match(raw, /"error_description":"request body too large"/);
  } finally {
    await app.close();
  }
});

test('openInsideRoots verifies the opened fd and fails closed without O_NOFOLLOW', async () => {
  const { openInsideRoots, openWriteInsideRoots, resolveForWrite, PathError } = await load('paths.mjs');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mini-shell-open-'));
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'mini-shell-open-out-'));
  try {
    fs.writeFileSync(path.join(root, 'inside.txt'), 'ok');
    fs.writeFileSync(path.join(outside, 'outside.txt'), 'no');
    const roots = [fs.realpathSync(root)];
    const inside = path.join(roots[0], 'inside.txt');
    const escaped = path.join(fs.realpathSync(outside), 'outside.txt');
    assert.throws(() => openInsideRoots(roots, escaped, { flags: fs.constants.O_RDONLY }), PathError);
    assert.throws(() => openInsideRoots(roots, inside, { flags: fs.constants.O_RDONLY, platform: 'win32' }), PathError);
    assert.throws(() => resolveForWrite(roots, 'missing/note.txt', 'win32'), PathError);
    assert.throws(() => openWriteInsideRoots(roots, 'missing/note.txt', { platform: 'win32' }), PathError);
    assert.equal(fs.existsSync(path.join(roots[0], 'missing')), false);
    const created = path.join(roots[0], 'created.txt');
    assert.throws(() => openInsideRoots(roots, created, { flags: fs.constants.O_WRONLY | fs.constants.O_CREAT }), PathError);
    assert.equal(fs.existsSync(created), false);
    if (process.platform !== 'win32') {
      const fd = openInsideRoots(roots, inside, { flags: fs.constants.O_RDONLY });
      fs.closeSync(fd);
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test('read_file and write_file reject FIFOs without blocking', { skip: process.platform === 'win32' }, async (t) => {
  const app = await startServer();
  try {
    const fifo = path.join(app.root, 'pipe');
    if (spawnSync('mkfifo', [fifo]).status !== 0) return t.skip('mkfifo unavailable');
    const { tokens } = await login(app.base);
    const token = tokens.access_token;
    const withTimeout = async (promise, label) => {
      let timer;
      try {
        return await Promise.race([
          promise,
          new Promise((_, reject) => {
            timer = setTimeout(() => reject(new Error(`${label} blocked on a FIFO`)), 2000);
          }),
        ]);
      } finally {
        clearTimeout(timer);
      }
    };
    const read = await withTimeout(callTool(app.base, token, 'read_file', { path: fifo }), 'read_file');
    assert.equal(read.isError, true);
    const write = await withTimeout(callTool(app.base, token, 'write_file', { path: fifo, content: 'x' }), 'write_file');
    assert.equal(write.isError, true);
    assert.equal(fs.lstatSync(fifo).isFIFO(), true);
  } finally {
    await app.close();
  }
});

test('run_shell truncation keeps UTF-8 sequences intact', { skip: process.platform === 'win32' }, async () => {
  const { runShell } = await load('shell.mjs');
  const command = 'node -e "process.stdout.write(\'\\u00e9\'.repeat(200))"';
  const truncated = await runShell({ command, cwd: os.tmpdir(), timeoutS: 10, maxOutputBytes: 64 });
  assert.equal(truncated.exit_code, 0);
  assert.equal(truncated.stdout_truncated, true);
  assert.doesNotMatch(truncated.stdout, /\uFFFD/);
  assert.match(truncated.stdout, /\[\.\.\. 338 bytes truncated \.\.\.\]/);
  const splitCommand = 'node -e "process.stdout.write(\'\\u00e9\'.repeat(201))"';
  const intact = await runShell({ command: splitCommand, cwd: os.tmpdir(), timeoutS: 10, maxOutputBytes: 501 });
  assert.equal(intact.stdout_truncated, false);
  assert.equal(Buffer.byteLength(intact.stdout, 'utf8'), 402);
  assert.doesNotMatch(intact.stdout, /\uFFFD/);
});

test('run_shell kills descendants when an exited command leaves stdout open', { skip: process.platform === 'win32' }, async () => {
  const { runShell } = await load('shell.mjs');
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'mini-shell-grace-'));
  try {
    const started = Date.now();
    const result = await runShell({ command: '(sleep 5; touch marker) & echo $! > bgpid; echo done', cwd, timeoutS: 10, maxOutputBytes: 1000 });
    assert.equal(result.exit_code, 0);
    assert.equal(result.timed_out, false);
    assert.match(result.stdout, /done/);
    assert.ok(Date.now() - started < 4500);
    const bgpid = Number(fs.readFileSync(path.join(cwd, 'bgpid'), 'utf8').trim());
    let alive = true;
    for (let attempt = 0; attempt < 20 && alive; attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 50));
      try {
        process.kill(bgpid, 0);
      } catch {
        alive = false;
      }
    }
    assert.equal(alive, false, 'background descendant must be killed before the grace resolve');
    assert.ok(!fs.existsSync(path.join(cwd, 'marker')));
  } finally {
    fs.rmSync(cwd, { recursive: true, force: true });
  }
});

test('read_file and write_file stay inside MCP_ALLOWED_ROOTS', async () => {
  const app = await startServer();
  try {
    const { tokens } = await login(app.base);
    const token = tokens.access_token;

    const written = await callTool(app.base, token, 'write_file', { path: 'nested/dir/note.txt', content: 'inside' });
    if (process.platform === 'win32') {
      assert.equal(written.isError, true);
      assert.equal(fs.existsSync(path.join(app.root, 'nested')), false);
      fs.writeFileSync(path.join(app.root, 'existing.txt'), 'inside');
      const refused = await callTool(app.base, token, 'read_file', { path: 'existing.txt' });
      assert.equal(refused.isError, true);
      return;
    }
    assert.ok(!written.isError);
    assert.equal(fs.readFileSync(path.join(app.root, 'nested/dir/note.txt'), 'utf8'), 'inside');
    const read = await callTool(app.base, token, 'read_file', { path: path.join(app.root, 'nested/dir/note.txt') });
    assert.equal(read.content[0].text, 'inside');
    const partial = await callTool(app.base, token, 'read_file', { path: 'nested/dir/note.txt', max_bytes: 3 });
    assert.match(partial.content[0].text, /^ins\n\[truncated/);

    const escapes = [
      path.join(app.outside, 'secret.txt'),
      '../outside/secret.txt',
      'nested/../../outside/secret.txt',
    ];
    for (const target of escapes) {
      const result = await callTool(app.base, token, 'read_file', { path: target });
      assert.equal(result.isError, true, `read ${target} must be rejected`);
      assert.doesNotMatch(result.content[0].text, /top-secret-outside/);
    }
    const escapedWrite = await callTool(app.base, token, 'write_file', { path: '../outside/pwned.txt', content: 'x' });
    assert.equal(escapedWrite.isError, true);
    assert.ok(!fs.existsSync(path.join(app.outside, 'pwned.txt')));

    if (process.platform !== 'win32') {
      fs.symlinkSync(path.join(app.outside, 'secret.txt'), path.join(app.root, 'link-file'));
      fs.symlinkSync(app.outside, path.join(app.root, 'link-dir'));
      for (const target of ['link-file', 'link-dir/secret.txt']) {
        const result = await callTool(app.base, token, 'read_file', { path: target });
        assert.equal(result.isError, true, `read through ${target} must be rejected`);
        assert.doesNotMatch(result.content[0].text, /top-secret-outside/);
      }
      for (const target of ['link-file', 'link-dir/new.txt', 'link-dir/sub/new.txt']) {
        const result = await callTool(app.base, token, 'write_file', { path: target, content: 'pwned' });
        assert.equal(result.isError, true, `write through ${target} must be rejected`);
      }
      assert.equal(fs.readFileSync(path.join(app.outside, 'secret.txt'), 'utf8'), 'top-secret-outside');
      assert.deepEqual(fs.readdirSync(app.outside), ['secret.txt']);
    }
  } finally {
    await app.close();
  }
});

test('run_shell enforces the timeout ceiling, kills the process tree and truncates output', { skip: process.platform === 'win32' }, async () => {
  const app = await startServer();
  try {
    const { tokens } = await login(app.base);
    const token = tokens.access_token;
    const marker = path.join(app.root, 'child-survived');

    const started = Date.now();
    const timedOut = await callTool(app.base, token, 'run_shell', { command: `(sleep 3; touch ${marker}) & sleep 30`, timeout_s: 1 });
    assert.equal(timedOut.structuredContent.timed_out, true);
    assert.equal(timedOut.isError, true);
    assert.ok(Date.now() - started < 6000, 'must return near the 1s timeout, not after sleep 30');
    await new Promise((resolve) => setTimeout(resolve, 3500));
    assert.ok(!fs.existsSync(marker), 'background child must be killed with the process group');

    const clamped = await callTool(app.base, token, 'run_shell', { command: 'echo ok', timeout_s: 99999 });
    assert.equal(clamped.structuredContent.timeout_s, 5, 'timeout_s is capped at MCP_MAX_TIMEOUT_S');

    const big = await callTool(app.base, token, 'run_shell', { command: "head -c 100000 /dev/zero | tr '\\0' 'a'; echo END >&2" });
    assert.equal(big.structuredContent.stdout_truncated, true);
    assert.equal(big.structuredContent.stdout_total_bytes, 100000);
    assert.ok(big.structuredContent.stdout.length < 1200);
    assert.match(big.structuredContent.stdout, /bytes truncated/);
    assert.match(big.structuredContent.stderr, /END/);

    const failing = await callTool(app.base, token, 'run_shell', { command: 'exit 3' });
    assert.equal(failing.structuredContent.exit_code, 3);
    assert.equal(failing.isError, true);

    const inRoot = await callTool(app.base, token, 'run_shell', { command: 'pwd' });
    assert.equal(inRoot.structuredContent.stdout.trim(), app.root);

    const leak = await callTool(app.base, token, 'run_shell', { command: 'printenv | grep -c "^MCP_" || true' });
    assert.equal(leak.structuredContent.stdout.trim(), '0', 'MCP_* variables must not reach child processes');
  } finally {
    await app.close();
  }
});

test('shell invocation uses bash -lc on Linux and pwsh -NoProfile -Command on Windows', async (t) => {
  const { shellInvocation, runShell } = await load('shell.mjs');
  assert.deepEqual(shellInvocation('linux', 'echo hi', null), { bin: 'bash', args: ['-lc', 'echo hi'] });
  assert.deepEqual(shellInvocation('win32', 'Get-Date', null), { bin: 'pwsh', args: ['-NoProfile', '-NonInteractive', '-Command', 'Get-Date'] });
  const hasPwsh = spawnSync('pwsh', ['-NoProfile', '-Command', '1'], { stdio: 'ignore' }).status === 0;
  if (!hasPwsh) return t.skip('pwsh not installed');
  const result = await runShell({ command: 'Write-Output "from-pwsh"', cwd: os.tmpdir(), timeoutS: 30, maxOutputBytes: 1000, platform: 'win32', shellBin: 'pwsh' });
  assert.equal(result.exit_code, 0);
  assert.match(result.stdout, /from-pwsh/);
});

test('redactor masks credentials and configured literals', () => {
  const redact = createRedactor(['literal-secret-value']);
  const bearer = fake('abcdef', '1234567890');
  const skKey = fake('sk', '-abcdefghijklmnopqrstuvwxyz');
  const jwtHead = fake('eyJhbGci', 'OiJIUzI1NiJ9');
  const ghToken = fake('gh', 'p_abcdefghijklmnopqrstuvwxyz0123456789');
  const samples = [
    fake('curl -H "Authorization: ', 'Bearer ', bearer, '" https://x'),
    fake('export API_', 'KEY=', skKey),
    'password=hunter2hunter2',
    'tool --password hunter2hunter2 --token=abcd1234abcd',
    'git clone https://user:pa55w0rd@github.com/a/b.git',
    fake('token ', jwtHead, '.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk'),
    ghToken,
    fake('{"client_', 'secret": "zzzzzzzzzzzz"}'),
    fake('-----BEGIN PRIV', 'ATE KEY-----\nMIIEvQIBADANBgkq\n-----END PRIV', 'ATE KEY-----'),
    'contains literal-secret-value inline',
  ];
  const leaks = [bearer, skKey, 'hunter2hunter2', 'abcd1234abcd', 'pa55w0rd', jwtHead, ghToken, 'zzzzzzzzzzzz', 'MIIEvQIBADANBgkq', 'literal-secret-value'];
  const output = samples.map(redact).join('\n');
  for (const leak of leaks) assert.ok(!output.includes(leak), `${leak} must be redacted`);
  assert.match(output, /\[REDACTED\]/);
  assert.equal(redact('echo hello world'), 'echo hello world');
});

test('audit logs never contain commands secrets, tokens, signing secret or owner password', async () => {
  const app = await startServer();
  try {
    const { tokens } = await login(app.base);
    await callTool(app.base, tokens.access_token, 'run_shell', {
      command: fake('echo run --password hunter2hunter2 && curl -H "Authorization: ', 'Bearer abcdef', '1234567890" -u us', 'er:pw https://api.example/x?api_', 'key=sk', '-abcdefghijklmnopqrstuvwxyz'),
    });
    await callTool(app.base, tokens.access_token, 'read_file', { path: '../outside/secret.txt' });
    await fetch(`${app.base}/mcp`, { method: 'POST', headers: { Authorization: fake('Bearer ', 'forged.token.value-1234567890') }, body: '{}' });

    const joined = app.logs.join('\n');
    assert.ok(app.logs.length > 5);
    for (const secret of [SIGNING_SECRET, OWNER_PASSWORD, tokens.access_token, 'hunter2hunter2', 'abcdef1234567890', 'sk-abcdefghijklmnopqrstuvwxyz', 'forged.token.value']) {
      assert.ok(!joined.includes(secret), `log leaked ${secret.slice(0, 8)}…`);
    }
    assert.match(joined, /"event":"tool.run_shell"/);
    assert.match(joined, /\[REDACTED\]/);
    for (const line of app.logs) JSON.parse(line);
  } finally {
    await app.close();
  }
});
