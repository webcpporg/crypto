// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The lane browser's driver (design D15; webcpp::webrtc's interop driver is its model): it serves
// a program of the lane, its page and webcpp::asio's loader from 127.0.0.1, opens the page in
// headless Chromium or Firefox through Playwright, once per suspension variant (JSPI, and
// Asyncify with WebAssembly.Suspending removed so that the loader picks it), and passes when the
// program printed the expected line, ended with status 0, loaded the variant asked for, and the
// browser reported no exception and no console.error. A browser without JSPI (no
// WebAssembly.Suspending) runs Asyncify alone and prints its JSPI as a run-time cell; Chromium
// must have it. With --table, the lines that begin with "|" are the program's table, written once
// per variant, the browser and the variant in its title, beside the program's manifest, to that
// file with the browser in its name (browser_throughput_firefox.md for browser_throughput.md).
//
//   node run.mjs --browser <chromium|firefox> --timeout <seconds> --manifest <name>.variants.json
//       --expected <line> [--page <page.html>] [--table <file>] --program <program.js>
//
// --timeout is the drive's own (<webcpp-drive-timeout>): every variant's page together has at
// most nine tenths of it, so that a page that hangs fails here, with its lines, before the drive
// kills the driver. Chromium is the Chrome that CHROME names, else, on macOS, the newest Chromium
// in Playwright's cache; Firefox is the one FIREFOX names, else Playwright's own, the build
// Playwright pins, and on macOS the one of the Playwright image this script runs again in
// (container.mjs; docker must run). Playwright is pinned by package.json and package-lock.json
// (npm ci).

import assert from 'node:assert/strict'
import {once} from 'node:events'
import {existsSync, readdirSync, readFileSync, statSync, writeFileSync} from 'node:fs'
import {createServer} from 'node:http'
import {homedir} from 'node:os'
import {basename, dirname, extname, join, relative, resolve, sep} from 'node:path'
import {parseArgs} from 'node:util'
import {fileURLToPath} from 'node:url'
import {chromium, firefox} from 'playwright'
import {containerCommand, runInContainer} from './container.mjs'

const here = dirname(fileURLToPath(import.meta.url))
const root = resolve(here, '../../../..')
const {values: options} = parseArgs({options: {
    program: {type: 'string'}, manifest: {type: 'string'}, expected: {type: 'string'},
    page: {type: 'string', default: 'page.html'}, table: {type: 'string'},
    browser: {type: 'string'}, timeout: {type: 'string'},
}})
const usage = 'usage: node run.mjs --browser <chromium|firefox> --timeout <seconds> --manifest'
    + ' <name>.variants.json --expected <line> [--page <page.html>] [--table <file>] --program'
    + ' <program.js>'
assert.ok(options.program && options.manifest && options.expected && options.timeout, usage)
assert.ok(['chromium', 'firefox'].includes(options.browser), usage)
const named = {chromium: 'Chromium', firefox: 'Firefox'}[options.browser]
const variants = ['jspi', 'asyncify']
// How long one variant's page may take to print its verdict: every page together, at most nine
// tenths of the drive's timeout, never more than half of it each.
const bound = Math.floor(Number(options.timeout) * 1000 * 0.9 / variants.length)
assert.ok(bound > 0, `--timeout ${options.timeout} is no number of seconds`)

const left = {browser: null, server: null}
const cleanUp = async () => {
    await left.browser?.close().catch(() => {})
    left.server?.closeAllConnections()
    left.server?.close()
}

const findFirefox = () => process.env.FIREFOX || undefined

const findChrome = () => {
    if (process.env.CHROME) return process.env.CHROME
    assert.equal(process.platform, 'darwin', 'set CHROME to the Chrome executable')
    const cache = join(homedir(), 'Library/Caches/ms-playwright')
    const builds = existsSync(cache) ? readdirSync(cache)
        .filter(name => /^chromium-[0-9]+$/.test(name))
        .sort((a, b) => Number(b.split('-')[1]) - Number(a.split('-')[1])) : []
    for (const build of builds) {
        for (const arch of ['arm64', 'x64']) {
            const path = join(cache, build, `chrome-mac-${arch}`, 'Google Chrome for Testing.app',
                'Contents/MacOS/Google Chrome for Testing')
            if (existsSync(path)) return path
        }
    }
    throw new Error(`no Chromium in ${cache}; set CHROME`)
}

// The program's manifest, the one named --manifest whose JSPI artifact is the program: b2 builds
// it in the directory of the lane's own properties, which need not be the program's (a twin
// without exceptions), so it is looked for under the program's build directory of this
// Jamfile. The directory that holds it and every artifact it names is served: b2 may build the
// Asyncify artifact in a sibling directory.
const program = resolve(options.program)
const manifest = (() => {
    let top = dirname(program)
    while (basename(top) !== 'browser' && dirname(top) !== top) top = dirname(top)
    const found = []
    const look = directory => {
        for (const entry of readdirSync(directory, {withFileTypes: true})) {
            const path = join(directory, entry.name)
            if (entry.isDirectory()) look(path)
            else if (entry.name === options.manifest) {
                const jspi = JSON.parse(readFileSync(path, 'utf8')).jspi.script
                if (resolve(dirname(path), jspi) === program) found.push(path)
            }
        }
    }
    look(top)
    assert.ok(found.length > 0, `no ${options.manifest} names ${program}`)
    // Several may name the program (one an earlier build of another variant left): the choice is
    // harmless only when they name the same artifacts, so they must; the newest is taken, b2
    // writing it before the drive.
    const artifactsOf = path => JSON.stringify(Object.fromEntries(Object.entries(
        JSON.parse(readFileSync(path, 'utf8'))).map(([variant, artifact]) =>
        [variant, resolve(dirname(path), artifact.script)])))
    assert.ok(found.every(path => artifactsOf(path) === artifactsOf(found[0])),
        `the manifests that name ${program} name different artifacts: ${found.join(', ')}`)
    return found.sort((a, b) => statSync(b).mtimeMs - statSync(a).mtimeMs)[0]
})()
// On macOS, Firefox's drive runs this script again in the Playwright image (container.mjs), the
// manifest's directory, where the table is written, its one writable place.
const container = {name: `webcpp-run-${process.pid}-${Date.now()}`}
container.command = containerCommand({platform: process.platform, browser: options.browser,
    env: process.env, root, cwd: process.cwd(), writable: dirname(manifest),
    script: fileURLToPath(import.meta.url), args: process.argv.slice(2), name: container.name})
// Outside the container, a stop closes the browser and the server first.
const signals = [['SIGHUP', 1], ['SIGINT', 2], ['SIGTERM', 15]]
for (const [signal, number] of container.command ? [] : signals) {
    process.on(signal, () => cleanUp().finally(() => process.exit(128 + number)))
}

const builds = () => {
    const artifacts = Object.values(JSON.parse(readFileSync(manifest, 'utf8')))
        .map(artifact => resolve(dirname(manifest), artifact.script))
    let directory = dirname(manifest)
    while (!artifacts.every(artifact => artifact.startsWith(directory + sep))) directory = dirname(directory)
    return directory
}

// The page, the program and webcpp::asio's loader, from 127.0.0.1.
const types = {'.html': 'text/html', '.js': 'text/javascript', '.mjs': 'text/javascript',
    '.wasm': 'application/wasm', '.json': 'application/json', '.data': 'application/octet-stream'}
const serve = async () => {
    const roots = {'/build/': builds(),
        '/loader/': join(root, 'libs/asio/include/webcpp/asio'), '/': here}
    const server = createServer((request, response) => {
        const url = new URL(request.url, 'http://127.0.0.1')
        const path = decodeURIComponent(url.pathname)
        if (path === '/worklet.mjs') {
            // The audio worklet's module (page_worklet.html): a worklet imports nothing
            // dynamically, so this one imports the program's script statically and runs it in
            // the processor, the WebAssembly given in its options, its output sent through the
            // port.
            response.writeHead(200, {'Content-Type': 'text/javascript', 'Cache-Control': 'no-store'})
                .end(worklet(url.searchParams.get('script')))
            return
        }
        const [prefix, directory] = Object.entries(roots).find(([prefix]) => path.startsWith(prefix))
        const file = resolve(directory, path.slice(prefix.length))
        if (!file.startsWith(directory + sep) || !existsSync(file) || !statSync(file).isFile()) {
            response.writeHead(404).end()
            return
        }
        response.writeHead(200, {'Content-Type': types[extname(file)] ?? 'application/octet-stream',
            'Cache-Control': 'no-store'}).end(readFileSync(file))
    })
    left.server = server
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    return `http://127.0.0.1:${server.address().port}`
}

// The audio worklet's module for the program's script (/worklet.mjs).
const worklet = script => `import factory from ${JSON.stringify(script)}
registerProcessor('webcpp-crypto-worklet', class extends AudioWorkletProcessor {
    constructor(options) {
        super()
        const port = this.port
        const send = line => port.postMessage({line: String(line)})
        factory({wasmBinary: options.processorOptions.wasm, print: send, printErr: send,
                 webcppTestFinished: status => port.postMessage({status})})
            .catch(error => port.postMessage({error: String(error && error.stack || error)}))
    }
    process() {
        return true
    }
})
`

// One variant: the page loads the program, which prints its lines and ends.
const visit = async (base, variant) => {
    console.log(`${basename(program)} (${variant}): ${options.page} in ${named}`)
    const context = await left.browser.newContext()
    try {
        if (variant === 'asyncify') await context.addInitScript({content: 'delete WebAssembly.Suspending'})
        const page = await context.newPage()
        const problems = []
        page.on('pageerror', error => problems.push(`exception: ${error.message}`))
        page.on('console', message => {
            if (message.type() === 'error') problems.push(`console.error: ${message.text()}`)
        })
        const query = new URLSearchParams({variant,
            manifest: `/build/${relative(builds(), manifest).split(sep).join('/')}`})
        await page.goto(`${base}/${options.page}?${query}`)
        const ended = await page.waitForFunction(
            () => window.report.error || window.report.status !== null, null,
            {timeout: bound, polling: 100}).then(() => true, () => false)
        const report = await page.evaluate(() => window.report)
        for (const line of report.lines) console.log(line)
        assert.ok(ended, `the page gave no verdict within ${bound} ms`)
        assert.ok(!report.error, `the page failed: ${report.error}`)
        assert.deepEqual(problems, [], `${named} reported an exception or a console.error`)
        assert.equal(report.variant, variant, `the page loaded ${report.variant}, not ${variant}`)
        assert.equal(report.status, 0, `the program ended with ${report.status}`)
        assert.ok(report.lines.includes(options.expected), `the program did not print "${options.expected}"`)
        console.log(`${basename(program)} (${variant}): passed`)
        return report.lines
    } finally {
        await context.close()
    }
}

// Whether the browser has JSPI, asked of a blank page.
const hasJspi = async () => {
    const context = await left.browser.newContext()
    try {
        const page = await context.newPage()
        return await page.evaluate(() => typeof WebAssembly.Suspending === 'function')
    } finally {
        await context.close()
    }
}

const launch = () => {
    if (options.browser === 'firefox') {
        const executable = findFirefox()
        return firefox.launch({
            executablePath: executable,
            // No request of Firefox's own leaves the machine: every host but 127.0.0.1 goes to a
            // proxy that does not listen.
            proxy: {server: 'http://127.0.0.1:9', bypass: '127.0.0.1'},
            firefoxUserPrefs: {'media.autoplay.default': 0, 'media.autoplay.block-webaudio': false},
        }).then(browser => [browser, executable ?? firefox.executablePath()])
    }
    const executable = findChrome()
    return chromium.launch({
        executablePath: executable,
        args: [
            '--autoplay-policy=no-user-gesture-required',
            // No request of Chromium's own leaves the machine: no host resolves but 127.0.0.1.
            '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
        ],
    }).then(browser => [browser, executable])
}

if (container.command) {
    console.log(`${basename(program)}: ${named} in the Playwright image on macOS (container.mjs)`)
    try {
        process.exitCode = await runInContainer({command: container.command, name: container.name})
    } catch (error) {
        console.error(error.message)
        process.exitCode = 1
    }
} else try {
    const base = await serve()
    const [browser, executable] = await launch()
    left.browser = browser
    console.log(`${basename(program)}: ${named} ${executable}, version ${browser.version()}`)
    const tables = []
    const jspi = await hasJspi()
    assert.ok(jspi || options.browser !== 'chromium', 'Chromium has no WebAssembly.Suspending')
    if (!jspi) {
        console.log(`${basename(program)} (jspi): ${named} ${browser.version()} has no JSPI `
            + '(WebAssembly.Suspending), its run-time cell')
    }
    for (const variant of variants.filter(variant => jspi || variant !== 'jspi')) {
        const lines = await visit(base, variant)
        const table = lines.filter(line => line.startsWith('|'))
        if (options.table) {
            assert.ok(table.length > 2, `the program printed no table (${variant})`)
            tables.push(`## ${variant === 'jspi' ? 'JSPI' : 'Asyncify'}, ${named} `
                + `${browser.version()}\n\n${table.join('\n')}\n`)
        }
    }
    if (options.table) {
        // Beside the program's manifest, in the build's own directory, the browser in its name
        // (each browser's drive writes its own).
        const file = resolve(dirname(manifest),
            options.table.replace(/(\.[^.]*)?$/, extension => `_${options.browser}${extension}`))
        writeFileSync(file, tables.join('\n'))
        console.log(`${basename(program)}: the table is ${file}`)
    }
    console.log(`${basename(program)}: passed`)
} catch (error) {
    console.error(error)
    process.exitCode = 1
} finally {
    await cleanUp()
}
