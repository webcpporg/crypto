// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// run.mjs's container (Task 12 fix round 2, F1): Playwright's Firefox does not launch on the
// development Mac (its cause not established), so on macOS a _firefox drive runs run.mjs again
// inside the Playwright 1.59.0 image, pinned by digest, the superproject mounted read-only at its
// own path, so that every path the drive gives stays valid, the drive's output directory alone
// writable, and no network: the Mac runs the Linux Firefox build 1511 that the CI's firefox action
// installs. The lane's preparation target (prepare_image.mjs) pulls the image, outside any drive's
// bound; a run never pulls it. On Linux, and for Chromium, run.mjs runs as it is. A docker that is
// missing or not running fails and says so; it never skips.

import {spawn, spawnSync} from 'node:child_process'

// The image of Playwright 1.59.0 on Ubuntu 24.04, by the digest it was pulled at.
export const image = 'mcr.microsoft.com/playwright:v1.59.0-noble'
    + '@sha256:11707c5282fec52f0705aad3a23f46b3409b3de4aed378b3dbe118d8b8c87b67'

// The arguments of `docker` that run `node script args` in the image, from the directory cwd (the
// drive's, which its relative paths need), root read-only and writable (the drive's output
// directory, where the throughput table is written) the one place it writes, or null where
// run.mjs runs as it is: any browser but Firefox, any platform but macOS, and the run inside the
// container.
export const containerCommand = ({platform, browser, env, root, cwd, writable, script, args,
    name}) => {
    if (browser !== 'firefox' || platform !== 'darwin' || env.WEBCPP_RUN_IN_CONTAINER === '1') {
        return null
    }
    return ['run', '--rm', '--init', '--ipc=host', '--pull', 'never', '--network', 'none',
        '--name', name, '-e', 'WEBCPP_RUN_IN_CONTAINER=1',
        '-v', `${root}:${root}:ro`, '-v', `${writable}:${writable}`, '-w', cwd,
        image, 'node', script, ...args]
}

const why = 'Firefox runs in the Playwright image on macOS'

// Whether docker answers: nothing, or the reason it does not.
const unanswered = (docker, env) => {
    const info = spawnSync(docker, ['info', '--format', '{{.ServerVersion}}'],
        {encoding: 'utf8', env})
    if (info.error) {
        return `${why}, and docker is missing: ${info.error.message}`
    }
    if (info.status !== 0) {
        return `${why}, and docker is not running: ${(info.stderr || '').trim()}`
    }
    return null
}

// Whether the image is on this machine.
const present = (docker, env) =>
    spawnSync(docker, ['image', 'inspect', image], {stdio: 'ignore', env}).status === 0

// The lane's preparation (prepare_image.mjs): on macOS, the image pulled by digest unless it is
// here, 'pulled' or 'present'; elsewhere 'not needed'. Throws where docker does not answer or the
// pull fails.
export const prepareImage = ({docker = 'docker', platform = process.platform,
    env = process.env}) => {
    if (platform !== 'darwin') {
        return 'not needed'
    }
    const reason = unanswered(docker, env)
    if (reason) {
        throw new Error(`prepare_image.mjs: ${reason}`)
    }
    if (present(docker, env)) {
        return 'present'
    }
    const pull = spawnSync(docker, ['pull', image], {stdio: 'inherit', env})
    if (pull.status !== 0) {
        throw new Error(`prepare_image.mjs: docker pull ${image} failed`)
    }
    return 'pulled'
}

// Runs `docker command`, its output this process's, and gives its exit status; the container
// named `name` is removed when this process is stopped. A docker that is missing or whose daemon
// does not answer rejects, saying so, and so does an absent image, naming the pull.
export const runInContainer = ({docker = 'docker', command, name, env = process.env}) => {
    const reason = unanswered(docker, env)
    if (reason) {
        return Promise.reject(new Error(`run.mjs: ${reason}`))
    }
    if (!present(docker, env)) {
        return Promise.reject(new Error(`run.mjs: ${why}, and the image is not here; the lane's `
            + `preparation target pulls it: docker pull ${image}`))
    }
    return new Promise((resolve, reject) => {
        const child = spawn(docker, command, {stdio: 'inherit', env})
        const stop = () => spawnSync(docker, ['rm', '-f', name], {stdio: 'ignore', env})
        const signals = ['SIGHUP', 'SIGINT', 'SIGTERM']
        const stopped = signal => {
            stop()
            process.exit(128 + {SIGHUP: 1, SIGINT: 2, SIGTERM: 15}[signal])
        }
        for (const signal of signals) process.on(signal, stopped)
        child.on('error', reject)
        child.on('exit', (status, signal) => {
            for (const each of signals) process.off(each, stopped)
            resolve(status ?? 128 + (signal === 'SIGKILL' ? 9 : 15))
        })
    })
}
