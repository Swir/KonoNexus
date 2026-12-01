'use strict';

const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { promisify } = require('node:util');

const run = promisify(execFile);
const fixtureBuild = '0.0.0-synthetic-loopback+git.' + '0'.repeat(40);
const labels = Array.from({ length: 8 }, (_, index) => `loopback writer ${index}`);

function requireLines(output, ...expected) {
  const lines = output.split(/\r?\n/);
  for (const line of expected) assert.ok(lines.includes(line), `Missing ${line} in:\n${output}`);
}

// Wait for every child to exit before removing its files, including on failure.
async function finishAll(tasks) {
  const results = await Promise.allSettled(tasks);
  const failed = results.find(result => result.status === 'rejected');
  if (failed) throw failed.reason;
}

async function checkConcurrentWrites(file, write, checkSnapshot) {
  let writing = true;
  let reads = 0;
  const writers = finishAll(labels.map(write)).finally(() => { writing = false; });
  async function readSnapshots() {
    do {
      const snapshot = JSON.parse(await fs.readFile(file, 'utf8'));
      checkSnapshot(snapshot);
      reads++;
      await delay(2);
    } while (writing);
  }
  await finishAll([writers, readSnapshots()]);
  return reads;
}

async function main() {
  assert.equal(process.argv.length, 4, 'Usage: node test-packaged-probe.cjs <probe.exe> <package-version>');
  const exe = path.resolve(process.argv[2]);
  const version = process.argv[3];
  async function invoke(...args) {
    const { stdout } = await run(exe, args, {
      windowsHide: true,
      timeout: 30_000,
      env: { ...process.env, TOKIO_WORKER_THREADS: '1' },
    });
    return stdout;
  }

  assert.equal((await invoke('--version')).trim(), `kononexus-probe ${version}`);
  const fixtures = ['a', 'b'].map(side => path.join(__dirname, '..', 'fixtures', `loopback-${side}.json`));
  const [reportA, reportB] = await Promise.all(fixtures.map(async file => JSON.parse(await fs.readFile(file, 'utf8'))));
  for (const file of fixtures) {
    const verified = await invoke('--verify-report', file, '--expected-tester-build', fixtureBuild);
    requireLines(verified, 'REPORT_VALID=1', 'DELIVERY_PASSED=1', 'WAN_MATRIX_ELIGIBLE=0');
  }

  const root = await fs.realpath(os.tmpdir());
  const dir = await fs.mkdtemp(path.join(root, 'kononexus-probe-'));
  try {
    const pair = path.join(dir, 'pair.json');
    const matrix = path.join(dir, 'matrix.json');
    const seeds = labels.map((_, i) => path.join(dir, `input-${i}.json`));
    const sentinels = ['.pair.json.tmp', '.matrix.json.tmp'].map(name => path.join(dir, name));
    for (const file of sentinels) await fs.writeFile(file, 'keep this neighbor');

    async function writePair(label, dest) {
      const output = await invoke('--pair-report', ...fixtures, '--scenario', 'same_lan',
        '--network-label', label, '--pair-output', dest);
      requireLines(output, 'MATRIX_ROW_ELIGIBLE=0');
    }
    async function writeMatrix(input) {
      const output = await invoke('--matrix-pair', input, '--matrix-output', matrix);
      requireLines(output, 'BUNDLE_COUNT=1', 'MANUAL_REVIEW_READY=0');
    }
    function checkPair(snapshot) {
      assert.ok(labels.includes(snapshot.network_label), `Unexpected pair label: ${snapshot.network_label}`);
      assert.equal(snapshot.matrix_row_eligible, false);
      assert.deepEqual(snapshot.report_a, reportA);
      assert.deepEqual(snapshot.report_b, reportB);
    }

    await finishAll(labels.map((label, i) => writePair(label, seeds[i])));
    await fs.copyFile(seeds[0], pair);
    await writeMatrix(seeds[0]);
    const pairReads = await checkConcurrentWrites(pair, label => writePair(label, pair), checkPair);
    const matrixReads = await checkConcurrentWrites(matrix, (_, i) => writeMatrix(seeds[i]), snapshot => {
      assert.equal(snapshot.bundles.length, 1);
      checkPair(snapshot.bundles[0]);
    });

    requireLines(await invoke('--verify-pair', pair, '--expected-tester-build', fixtureBuild),
      'PAIR_VALID=1', 'MATRIX_ROW_ELIGIBLE=0');
    requireLines(await invoke('--verify-matrix', matrix, '--expected-tester-build', fixtureBuild),
      'MATRIX_VALID=1', 'BUNDLE_COUNT=1', 'INELIGIBLE_SCENARIOS=same_lan', 'MANUAL_REVIEW_READY=0');
    for (const file of sentinels) assert.equal(await fs.readFile(file, 'utf8'), 'keep this neighbor');
    console.log(`Verified probe ${version}: ${labels.length} writers per output, ${pairReads} pair and ${matrixReads} matrix reads.`);
  } finally {
    const resolved = await fs.realpath(dir);
    assert.equal(path.dirname(resolved), root);
    assert.ok(path.basename(resolved).startsWith('kononexus-probe-'));
    await fs.rm(resolved, { recursive: true, force: true });
  }
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
