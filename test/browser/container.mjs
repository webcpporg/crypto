// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// run.mjs's container (Task 12 fix round 2, F1): Playwright's Firefox does not launch on the
// development Mac (its cause not established), so on macOS a _firefox drive runs run.mjs again
// inside the Playwright 1.59.0 image, pinned by digest, the superproject mounted at its own path,
// so that every path the drive gives stays valid and the Mac runs the Linux Firefox build 1511
// that the CI's firefox action installs. On Linux, and for Chromium, run.mjs runs as it is. A
// docker that is missing or not running fails the drive and says so; it never skips it.

import {spawn, spawnSync} from 'node:child_process'

// The image of Playwright 1.59.0 on Ubuntu 24.04, by the digest it was pulled at.
export const image = 'mcr.microsoft.com/playwright:v1.59.0-noble'
    + '@sha256:11707c5282fec52f0705aad3a23f46b3409b3de4aed378b3dbe118d8b8c87b67'

// The arguments of `docker` that run `node script args` in the image, from the directory cwd (the
// drive's, which its relative paths need), or null where run.mjs runs as it is: any browser but
// Firefox, any platform but macOS, and the run inside the container.
export const containerCommand = ({platform, browser, env, root, cwd, script, args, name}) => {
    if (browser !== 'firefox' || platform !== 'darwin' || env.WEBCPP_RUN_IN_CONTAINER === '1') {
        return null
    }
    return ['run', '--rm', '--init', '--ipc=host', '--name', name,
        '-e', 'WEBCPP_RUN_IN_CONTAINER=1', '-v', `${root}:${root}`, '-w', cwd,
        image, 'node', script, ...args]
}

// Runs `docker command`, its output this process's, and gives its exit status; the container
// named `name` is removed when this process is stopped. A docker that is missing or whose daemon
// does not answer rejects, saying so.
export const runInContainer = ({docker = 'docker', command, name, env = process.env}) => {
    const info = spawnSync(docker, ['info', '--format', '{{.ServerVersion}}'],
        {encoding: 'utf8', env})
    const why = 'run.mjs: Firefox runs in the Playwright image on macOS'
    if (info.error) {
        return Promise.reject(new Error(`${why}, and docker is missing: ${info.error.message}`))
    }
    if (info.status !== 0) {
        return Promise.reject(new Error(`${why}, and docker is not running: `
            + `${(info.stderr || '').trim()}`))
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
