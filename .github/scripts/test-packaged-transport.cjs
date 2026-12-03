'use strict';

const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { randomBytes, randomUUID } = require('node:crypto');
const dgram = require('node:dgram');
const { once } = require('node:events');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const readline = require('node:readline');
const { setTimeout: delay } = require('node:timers/promises');

const loopback = '127.0.0.1';
const hosts = [];
let failure;

async function until(label, check, timeoutMs = 60_000, checkFailure = true) {
  const deadline = Date.now() + timeoutMs;
  do {
    if (checkFailure && failure) throw failure;
    const result = check();
    if (result) return result;
    await delay(25);
  } while (Date.now() < deadline);
  throw new Error(`Timed out waiting for ${label}`);
}

async function startHost(exe, dir, name, bind = loopback + ':0') {
  const child = spawn(exe, ['--identity', name + '.key', '--routing-cache', name + '.json', '--bind', bind], {
    cwd: dir, windowsHide: true, stdio: 'pipe',
    env: { ...process.env, TOKIO_WORKER_THREADS: '2' },
  });
  const host = { name, child, inbox: [], stopping: false };
  hosts.push(host);
  const fail = error => { failure ??= error; };
  child.on('error', fail);
  child.stdin.on('error', fail);
  child.stdout.on('error', fail);
  child.stderr.on('error', fail);
  child.once('close', (code, signal) => {
    host.exit = { code, signal };
    if (!host.stopping) fail(new Error(`${name} exited (${signal || code}): ${host.diagnostic || ''}`));
  });
  readline.createInterface({ input: child.stderr }).on('line', line => {
    host.diagnostic = line;
    const ready = /^KONONEXUS_SDK_HOST_READY node_id=(knp1[0-9a-f]{40}) local_addr=(127\.0\.0\.1:(\d+))$/.exec(line);
    if (ready) {
      host.id = ready[1];
      host.address = ready[2];
      host.port = Number(ready[3]);
    }
  });
  readline.createInterface({ input: child.stdout }).on('line', line => {
    try {
      // The bridge emits u64 message IDs. Preserve the digits instead of rounding through a JS number.
      host.inbox.push(JSON.parse(line, (key, value, context) =>
        key === 'message_id' ? BigInt(context.source) : value));
    } catch (error) {
      fail(new Error(`${name} wrote invalid JSON`, { cause: error }));
    }
  });
  await until(name + ' readiness', () => host.port);
  return host;
}

async function stopHost(host) {
  host.stopping = true;
  host.child.stdin.end();
  const { code } = await until(host.name + ' shutdown', () => host.exit, 10_000);
  assert.equal(code, 0, host.name + ' should exit cleanly on EOF');
}

async function request(host, command) {
  const requestId = randomUUID();
  host.child.stdin.write(JSON.stringify({
    domain: 'kononexus/sdk-bridge', version: 1, request_id: requestId, command,
  }) + '\n');
  return until(host.name + ' ' + command.type, () => host.inbox.find(m => m.request_id === requestId)?.result);
}

async function connectBoth(a, b, via) {
  for (const [from, to] of [[a, b], [b, a]]) {
    const reply = await request(from, { type: 'connect', peer_node_id: to.id, endpoints: [via] });
    assert.equal(reply.status, 'connected', JSON.stringify(reply));
  }
}

async function queueMessage(from, to, bytes) {
  const outbound = from.inbox.length;
  const inbound = to.inbox.length;
  const data = bytes.toString('base64');
  const reply = await request(from, { type: 'send', peer_node_id: to.id, data_base64: data });
  assert.equal(reply.status, 'sent', reply.message);
  assert.equal(typeof reply.message_id, 'bigint');

  function progress() {
    function events(host, start, peer) {
      return host.inbox.slice(start).map(m => m.event)
        .filter(e => e?.message_id === reply.message_id && e.peer_node_id === peer.id);
    }
    const senderEvents = events(from, outbound, to);
    const failed = senderEvents.find(e => e.type === 'failed');
    assert.ok(!failed, `${from.name} -> ${to.name} failed: ${failed?.reason}`);
    const received = events(to, inbound, from).filter(e => e.type === 'message');
    assert.ok(received.length <= 1, 'Receiver emitted duplicate messages');
    if (received.length) assert.equal(received[0].data_base64, data, 'Payload changed in transit');
    return { received: received.length, delivered: senderEvents.some(e => e.type === 'delivered') };
  }
  return {
    progress,
    wait: () => until(`${from.name} -> ${to.name} payload and receipt`, () => {
      const { received, delivered } = progress();
      return received === 1 && delivered;
    }),
  };
}

async function exchange(from, to, bytes) {
  const message = await queueMessage(from, to, bytes);
  await message.wait();
}

async function main() {
  const limitUdp = process.argv[3] === '--limit-udp';
  assert.equal(process.argv.length, limitUdp ? 4 : 3, 'Usage: node test-packaged-transport.cjs <sdk-host> [--limit-udp]');
  const exe = path.resolve(process.argv[2]);
  const root = await fs.realpath(os.tmpdir());
  const dir = await fs.mkdtemp(path.join(root, 'kononexus-transport-'));
  let proxy;
  try {
    const a = await startHost(exe, dir, 'A');
    let b = await startHost(exe, dir, 'B');
    assert.notEqual(a.id, b.id);

    // Both hosts know only this loopback UDP socket. Pausing it interrupts both directions.
    proxy = dgram.createSocket('udp4');
    let blocked = false;
    let dropped = 0;
    let oversized = 0;
    proxy.on('error', error => { failure ??= error; });
    proxy.on('message', (packet, source) => {
      if (source.address !== loopback || (source.port !== a.port && source.port !== b.port)) return;
      if (limitUdp && packet.length > 1472) {
        oversized++;
        return;
      }
      if (blocked) {
        dropped++;
        return;
      }
      proxy.send(packet, source.port === a.port ? b.port : a.port, loopback);
    });
    const listening = once(proxy, 'listening', { signal: AbortSignal.timeout(10_000) });
    proxy.bind(0, loopback);
    await listening;
    const via = loopback + ':' + proxy.address().port;
    await connectBoth(a, b, via);
    await exchange(a, b, limitUdp ? randomBytes(230) : Buffer.from('KonoNexus ' + randomUUID()));
    await exchange(b, a, randomBytes(32 * 1024));

    blocked = true;
    const interrupted = await queueMessage(a, b, randomBytes(8192));
    await until('discarded UDP traffic', () => dropped > 0);
    await delay(1700);
    assert.deepEqual(interrupted.progress(), { received: 0, delivered: false });
    blocked = false;
    await interrupted.wait();
    await delay(1200); // Keep observing for late duplicates.
    assert.deepEqual(interrupted.progress(), { received: 1, delivered: true });

    const previous = b;
    await stopHost(previous);
    b = await startHost(exe, dir, 'B', previous.address);
    assert.equal(b.id, previous.id, 'NodeID changed after restart');
    assert.equal(b.address, previous.address, 'Restart did not reclaim the UDP address');
    await connectBoth(a, b, via);
    await exchange(b, a, randomBytes(4096));
    await exchange(a, b, randomBytes(16384));
    await stopHost(b);
    await stopHost(a);
    console.log(`Verified 5 loopback deliveries with receipts, B's persistent identity after restart, and recovery after ${dropped} dropped UDP datagrams.`);
    if (limitUdp) console.log(`The proxy enforced a 1472-byte UDP payload limit throughout the test. Oversized datagrams dropped: ${oversized}.`);
  } finally {
    // A failed bind already closes the socket.
    if (proxy) {
      try {
        proxy.close();
      } catch (error) {
        if (error.code !== 'ERR_SOCKET_DGRAM_NOT_RUNNING') failure ??= error;
      }
    }
    // On a failed assertion, terminate only children started by this invocation.
    for (const host of hosts.filter(h => !h.exit)) {
      host.stopping = true;
      host.child.kill('SIGKILL');
    }
    await until('child cleanup', () => hosts.every(h => h.exit), 10_000, false);
    const realDir = await fs.realpath(dir);
    assert.equal(path.dirname(realDir), root);
    assert.ok(path.basename(realDir).startsWith('kononexus-transport-'));
    await fs.rm(realDir, { recursive: true, force: true });
  }
  if (failure) throw failure;
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
