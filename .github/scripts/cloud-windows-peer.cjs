'use strict';

const { spawn } = require('node:child_process');
const { createHash, randomBytes, randomUUID } = require('node:crypto');
const fs = require('node:fs/promises');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const readline = require('node:readline');
const { setTimeout: delay } = require('node:timers/promises');

const nodeId = /^knp1[0-9a-f]{40}$/;
const runNumber = /^[1-9][0-9]{0,19}$/;
const token = /^[a-f0-9]{64}$/;
const lifetime = 240_000;
const schema = 'kononexus/cloud-windows-udp/v1';

class ProbeError extends Error {
  constructor(code, status = 'FAIL') { super(code); this.status = status; }
}

function requireValue(condition, code) {
  if (!condition) throw new ProbeError(code);
}

function publicIpv4(ip) {
  if (net.isIP(ip) !== 4) return false;
  const [a, b, c] = ip.split('.').map(Number);
  return a > 0 && a < 224 && a !== 10 && a !== 127 &&
    !(a === 100 && b >= 64 && b < 128) && !(a === 169 && b === 254) &&
    !(a === 172 && b >= 16 && b < 32) &&
    !(a === 192 && (b === 168 || (b === 0 && (c === 0 || c === 2)) || (b === 88 && c === 99))) &&
    !(a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) &&
    !(a === 203 && b === 0 && c === 113);
}

async function atomicJson(dir, name, data) {
  const pending = path.join(dir, name + '.' + randomUUID() + '.tmp');
  await fs.writeFile(pending, JSON.stringify(data) + '\n', { flag: 'wx' });
  await fs.rename(pending, path.join(dir, name));
}

function outcome(error) {
  // SDK diagnostics and OS errors may contain a private network address or local path.
  return error instanceof ProbeError
    ? { status: error.status, reason: error.message }
    : { status: 'FAIL', reason: 'local-process-or-file-error' };
}

function openHost(exe, state, identity, bind, expectedPeer) {
  const child = spawn(path.resolve(exe), [
    '--identity', identity, '--routing-cache', path.join(state, 'routes.json'), '--bind', bind + ':0',
  ], { cwd: state, windowsHide: true, stdio: 'pipe', env: { ...process.env, TOKIO_WORKER_THREADS: '2' } });
  const host = { child, peer: expectedPeer, events: [], responses: new Map() };
  function failed() { host.error ??= new ProbeError('sdk-host-io-error'); }
  child.on('error', failed);
  child.stdin.on('error', failed);
  child.stdout.on('error', failed);
  child.stderr.on('error', failed);
  child.once('close', () => {
    host.closed = true;
    if (!host.stopping) failed();
  });
  readline.createInterface({ input: child.stderr }).on('line', line => {
    const match = /^KONONEXUS_SDK_HOST_READY node_id=(knp1[0-9a-f]{40}) local_addr=([0-9.]+):(\d+)$/.exec(line);
    if (match && match[2] === bind && Number(match[3]) > 0 && Number(match[3]) <= 65535) {
      host.id = match[1];
      host.port = Number(match[3]);
    }
  });
  readline.createInterface({ input: child.stdout }).on('line', line => {
    try {
      // Node 22+ preserves the original decimal text of Rust u64 message IDs.
      const record = JSON.parse(line, (key, value, context) =>
        key === 'message_id' ? context.source : value);
      if (record.domain !== 'kononexus/sdk-bridge' || record.version !== 1) return failed();
      if (record.event && record.event.peer_node_id === expectedPeer) {
        if (host.events.length === 64) return failed();
        host.events.push(record.event);
      }
      if (host.responses.has(record.request_id)) host.responses.set(record.request_id, record.result);
    } catch { failed(); }
  });
  return host;
}

async function waitFor(host, deadline, read) {
  for (;;) {
    if (host.error) throw host.error;
    if (Date.now() >= deadline) throw new ProbeError('exchange-timeout', 'INCONCLUSIVE');
    const value = read();
    if (value) return value;
    await delay(25);
  }
}

async function withHost(exe, root, identity, bind, expectedPeer, run) {
  const tempRoot = await fs.realpath(root);
  const state = await fs.mkdtemp(path.join(tempRoot, 'kononexus-cloud-peer-'));
  let host;
  try {
    host = openHost(exe, state, identity || path.join(state, 'node.key'), bind, expectedPeer);
    await waitFor(host, Date.now() + 12_000, () => host.id).catch(error => {
      if (error.status === 'INCONCLUSIVE') throw new ProbeError('sdk-host-startup-timeout');
      throw error;
    });
    return await run(host);
  } finally {
    if (host && !host.closed) {
      host.stopping = true;
      host.child.stdin.end();
      const grace = Date.now() + 2000;
      while (!host.closed && Date.now() < grace) await delay(25);
      if (!host.closed) host.child.kill();
      const stop = Date.now() + 2000;
      while (!host.closed && Date.now() < stop) await delay(25);
      requireValue(host.closed, 'sdk-host-shutdown-timeout');
    }
    const owned = await fs.realpath(state);
    requireValue(path.dirname(owned) === tempRoot && path.basename(owned).startsWith('kononexus-cloud-peer-'),
      'unexpected-state-directory');
    await fs.rm(owned, { recursive: true, force: true });
  }
}

async function request(host, command, deadline) {
  const requestId = randomUUID();
  host.responses.set(requestId, null);
  host.child.stdin.write(JSON.stringify({
    domain: 'kononexus/sdk-bridge', version: 1, request_id: requestId, command,
  }) + '\n');
  try {
    return await waitFor(host, deadline, () => host.responses.get(requestId));
  } finally {
    host.responses.delete(requestId);
  }
}

function payload(run, kind, challenge) {
  return Buffer.from([schema, run.marker, kind, challenge].join('|'), 'ascii').toString('base64');
}

async function send(host, run, data) {
  const reply = await request(host, {
    type: 'send', peer_node_id: host.peer, data_base64: data,
  }, run.expires_at_ms);
  requireValue(reply.status === 'sent' && /^[0-9]+$/.test(reply.message_id), 'sdk-send-rejected');
  return reply.message_id;
}

async function receipt(host, run, id) {
  await waitFor(host, run.expires_at_ms, () => {
    const terminal = host.events.find(e => e.message_id === id && ['delivered', 'failed'].includes(e.type));
    if (terminal?.type === 'failed') throw new ProbeError('udp-delivery-unconfirmed', 'INCONCLUSIVE');
    return terminal;
  });
}

async function nextMessage(host, run) {
  return waitFor(host, run.expires_at_ms, () => {
    const index = host.events.findIndex(e => e.type === 'message');
    if (index >= 0) return host.events.splice(index, 1)[0];
  });
}

async function expectMessage(host, run, expected) {
  const received = await nextMessage(host, run);
  requireValue(received.data_base64 === expected, 'wrong-message-bytes');
}

function result(run, challenge) {
  return { status: 'PASS', run_id: run.run_id, run_attempt: run.run_attempt,
    exchange_sha256: createHash('sha256').update(run.marker + '/' + challenge).digest('hex') };
}

async function serverExchange(host, run) {
  const initial = await nextMessage(host, run);
  const challenge = Buffer.from(initial.data_base64, 'base64').toString('utf8').split('|').at(-1);
  requireValue(token.test(challenge) && initial.data_base64 === payload(run, 'request', challenge), 'wrong-challenge-bytes');
  const replyId = await send(host, run, payload(run, 'reply', challenge));
  await receipt(host, run, replyId);
  // The client sends finish only after checking our reply bytes and its own request receipt.
  await expectMessage(host, run, payload(run, 'finish', challenge));
  // Keep the SDK available briefly for a retry if the final receipt was lost.
  await delay(Math.max(0, Math.min(2000, run.expires_at_ms - Date.now())));
  return result(run, challenge);
}

async function clientExchange(host, run) {
  const accepted = await request(host, {
    type: 'connect', peer_node_id: host.peer, endpoints: [run.ipv4 + ':' + run.udp_port],
  }, run.expires_at_ms);
  requireValue(accepted.status === 'connected', 'sdk-connect-rejected');
  const challenge = randomBytes(32).toString('hex');
  const requestId = await send(host, run, payload(run, 'request', challenge));
  await receipt(host, run, requestId);
  await expectMessage(host, run, payload(run, 'reply', challenge));
  const finishId = await send(host, run, payload(run, 'finish', challenge));
  await receipt(host, run, finishId);
  return result(run, challenge);
}

async function main() {
  const [exe, out, ip, peer] = process.argv.slice(2);
  requireValue(process.argv.length === 6 && runNumber.test(process.env.GITHUB_RUN_ID) &&
    runNumber.test(process.env.GITHUB_RUN_ATTEMPT) && nodeId.test(peer) && publicIpv4(ip), 'invalid-server-configuration');
  let report;
  try {
    report = await withHost(exe, process.env.RUNNER_TEMP || os.tmpdir(), null, '0.0.0.0', peer, async host => {
      const issued = Date.now();
      const run = { schema, run_id: process.env.GITHUB_RUN_ID, run_attempt: process.env.GITHUB_RUN_ATTEMPT,
        issued_at_ms: issued, expires_at_ms: issued + lifetime, marker: randomBytes(32).toString('hex'),
        ipv4: ip, udp_port: host.port, server_node_id: host.id, client_node_id: peer };
      await atomicJson(out, 'ready.json', run);
      return serverExchange(host, run);
    });
  } catch (error) { report = outcome(error); }
  await atomicJson(out, 'result.json', report);
  if (report.status === 'FAIL') process.exitCode = 1;
}

module.exports = { clientExchange, lifetime, nodeId, outcome, ProbeError, publicIpv4, requireValue,
  runNumber, schema, serverExchange, token, withHost };

if (require.main === module) main().catch(error => {
  console.error(JSON.stringify(outcome(error)));
  process.exitCode = 1;
});
