// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// run.mjs's container (container.mjs; Task 12 fix round 2, F1): on macOS the _firefox drives run
// inside the Playwright image pinned by digest, the tree mounted at its own path, so that the Mac
// runs the Linux Firefox build CI installs; on Linux, and for Chromium, run.mjs runs as it is. A
// docker that is missing or not running fails the drive and says so, never skips it. The drive
// gives this script a program it does not use; it prints "run.mjs container: ok".

import assert from 'node:assert/strict'
import {chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {containerCommand, image, runInContainer} from './container.mjs'

const base = {root: '/w', cwd: '/w/libs/crypto/test/browser', script: 'run.mjs',
    args: ['--browser', 'firefox', '--program', '/w/bin/p.js'], name: 'webcpp-run-1'}

// Firefox on macOS: the image by digest, the tree at its own path, the driver run again inside,
// from the drive's directory.
assert.match(image, /^mcr\.microsoft\.com\/playwright:v1\.59\.0-noble@sha256:[0-9a-f]{64}$/)
assert.deepEqual(containerCommand({...base, platform: 'darwin', browser: 'firefox', env: {}}), [
    'run', '--rm', '--init', '--ipc=host', '--name', 'webcpp-run-1',
    '-e', 'WEBCPP_RUN_IN_CONTAINER=1', '-v', '/w:/w', '-w', '/w/libs/crypto/test/browser',
    image, 'node', 'run.mjs', '--browser', 'firefox', '--program', '/w/bin/p.js'])
// Linux, Chromium, and the run inside the container: none.
assert.equal(containerCommand({...base, platform: 'linux', browser: 'firefox', env: {}}), null)
assert.equal(containerCommand({...base, platform: 'darwin', browser: 'chromium', env: {}}), null)
assert.equal(containerCommand({...base, platform: 'darwin', browser: 'firefox',
    env: {WEBCPP_RUN_IN_CONTAINER: '1'}}), null)

// A stand-in docker: `info` answers as the environment says, `run` logs its arguments and exits 3.
const scratch = mkdtempSync(join(tmpdir(), 'webcpp-run-test-'))
try {
    const docker = join(scratch, 'docker')
    const log = join(scratch, 'log')
    writeFileSync(docker, `#!/bin/sh
if [ "$1" = info ]; then
    [ "$DOCKER_UP" = 1 ] && exit 0
    echo "Cannot connect to the Docker daemon" >&2
    exit 1
fi
echo "$@" >> "${log}"
exit 3
`)
    chmodSync(docker, 0o755)
    const command = ['run', '--name', 'n', 'x']
    await assert.rejects(runInContainer({docker, command, name: 'n', env: {DOCKER_UP: '0'}}),
        /docker is not running.*Cannot connect to the Docker daemon/s)
    await assert.rejects(
        runInContainer({docker: join(scratch, 'none'), command, name: 'n', env: {}}),
        /docker is missing/)
    assert.equal(await runInContainer({docker, command, name: 'n', env: {DOCKER_UP: '1'}}), 3)
    assert.equal(readFileSync(log, 'utf8'), 'run --name n x\n')
} finally {
    rmSync(scratch, {recursive: true, force: true})
}
console.log('run.mjs container: ok')
