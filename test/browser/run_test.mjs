// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// run.mjs's container (container.mjs; Task 12 fix rounds 2 and 3): on macOS the _firefox drives
// run inside the Playwright image pinned by digest, with no network, the tree read-only at its own
// path but for the drive's output directory, so that the Mac runs the Linux Firefox build CI
// installs; the lane's preparation target pulls the image, outside any drive's bound, and a drive
// never pulls it (an absent image fails, naming the pull). On Linux, and for Chromium, run.mjs
// runs as it is. A docker that is missing or not running fails and says so, never skips. The
// drive gives this script a program it does not use; it prints "run.mjs container: ok".

import assert from 'node:assert/strict'
import {chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {containerCommand, image, prepareImage, runInContainer} from './container.mjs'

const base = {root: '/w', cwd: '/w', writable: '/w/bin/t/browser', script: 'run.mjs',
    args: ['--browser', 'firefox', '--program', '/w/bin/p.js'], name: 'webcpp-run-1'}

// Firefox on macOS: the image by digest, never pulled by the run (the lane's preparation target
// pulls it), with no network, the tree read-only at its own path but for the drive's output
// directory, the driver run again inside, from the drive's directory.
assert.match(image, /^mcr\.microsoft\.com\/playwright:v1\.59\.0-noble@sha256:[0-9a-f]{64}$/)
assert.deepEqual(containerCommand({...base, platform: 'darwin', browser: 'firefox', env: {}}), [
    'run', '--rm', '--init', '--ipc=host', '--pull', 'never', '--network', 'none',
    '--name', 'webcpp-run-1', '-e', 'WEBCPP_RUN_IN_CONTAINER=1',
    '-v', '/w:/w:ro', '-v', '/w/bin/t/browser:/w/bin/t/browser', '-w', '/w',
    image, 'node', 'run.mjs', '--browser', 'firefox', '--program', '/w/bin/p.js'])
// Linux, Chromium, and the run inside the container: none.
assert.equal(containerCommand({...base, platform: 'linux', browser: 'firefox', env: {}}), null)
assert.equal(containerCommand({...base, platform: 'darwin', browser: 'chromium', env: {}}), null)
assert.equal(containerCommand({...base, platform: 'darwin', browser: 'firefox',
    env: {WEBCPP_RUN_IN_CONTAINER: '1'}}), null)

// A stand-in docker: `info` answers as DOCKER_UP says, `image inspect` as IMAGE says, `pull`
// logs and makes the image present, `run` logs its arguments and exits 3.
const scratch = mkdtempSync(join(tmpdir(), 'webcpp-run-test-'))
try {
    const docker = join(scratch, 'docker')
    const log = join(scratch, 'log')
    const present = join(scratch, 'present')
    writeFileSync(docker, `#!/bin/sh
if [ "$1" = info ]; then
    [ "$DOCKER_UP" = 1 ] && exit 0
    echo "Cannot connect to the Docker daemon" >&2
    exit 1
fi
if [ "$1" = image ] && [ "$2" = inspect ]; then
    [ -f "${present}" ] && exit 0
    exit 1
fi
echo "$@" >> "${log}"
[ "$1" = pull ] && touch "${present}" && exit 0
exit 3
`)
    chmodSync(docker, 0o755)
    const up = {DOCKER_UP: '1'}
    const command = ['run', '--name', 'n', 'x']
    await assert.rejects(runInContainer({docker, command, name: 'n', env: {DOCKER_UP: '0'}}),
        /docker is not running.*Cannot connect to the Docker daemon/s)
    await assert.rejects(
        runInContainer({docker: join(scratch, 'none'), command, name: 'n', env: {}}),
        /docker is missing/)
    // The image absent: the run fails, naming the pull that prepares it.
    await assert.rejects(runInContainer({docker, command, name: 'n', env: up}),
        new RegExp(`docker pull ${image.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`))
    // The preparation: nothing but on macOS; there, a pull of the image by digest, once.
    assert.equal(prepareImage({docker, platform: 'linux', env: up}), 'not needed')
    assert.throws(() => prepareImage({docker, platform: 'darwin', env: {DOCKER_UP: '0'}}),
        /docker is not running/)
    assert.equal(prepareImage({docker, platform: 'darwin', env: up}), 'pulled')
    assert.equal(prepareImage({docker, platform: 'darwin', env: up}), 'present')
    assert.equal(await runInContainer({docker, command, name: 'n', env: up}), 3)
    assert.equal(readFileSync(log, 'utf8'), `pull ${image}\nrun --name n x\n`)
} finally {
    rmSync(scratch, {recursive: true, force: true})
}
console.log('run.mjs container: ok')
