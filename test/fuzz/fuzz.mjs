// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Runs a libFuzzer target for --seconds from a scratch copy of the corpus --corpus names, so that
// the inputs libFuzzer adds to its corpus never reach the source tree, with a fixed seed and 10 s
// for any one input, and passes with its exit status: libFuzzer exits 0 when the time ran out with
// no crash, and with another status on a crash, a sanitizer's report (UndefinedBehaviorSanitizer
// stops at its first, -fno-sanitize-recover=all), a timeout or a leak. Each input libFuzzer wrote
// as an artifact, the crash's among them, is printed in base64, so that the log alone reproduces
// it: `base64 -d > input`, then the program with that file, or the replay with it in the corpus.
import {spawnSync} from 'node:child_process'
import {cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'

const option = name => {
    const at = process.argv.indexOf(name)
    if (at === -1 || at + 1 >= process.argv.length - 1) {
        console.error(`fuzz.mjs: ${name} <value> is required, before the program`)
        process.exit(1)
    }
    return process.argv[at + 1]
}
const program = process.argv[process.argv.length - 1]
const corpus = option('--corpus')
const seconds = option('--seconds')
const scratch = mkdtempSync(join(tmpdir(), 'webcpp-crypto-fuzz-'))
const copy = join(scratch, 'corpus')
const artifacts = join(scratch, 'artifacts')
cpSync(corpus, copy, {recursive: true})
mkdirSync(artifacts)
const run = spawnSync(program, [`-max_total_time=${seconds}`, '-seed=20261126', '-timeout=10',
    `-artifact_prefix=${artifacts}/`, copy], {stdio: 'inherit'})
let status = run.status ?? 1
if (run.error) {
    console.error(`fuzz.mjs: ${program} could not run: ${run.error.message}`)
    status = 1
} else if (run.signal) {
    console.error(`fuzz.mjs: ${program} ended by ${run.signal}`)
}
for (const name of readdirSync(artifacts).sort()) {
    const input = readFileSync(join(artifacts, name))
    console.error(`fuzz.mjs: ${name}, ${input.length} bytes, in base64: ${input.toString('base64')}`)
}
rmSync(scratch, {recursive: true, force: true})
process.exit(status)
