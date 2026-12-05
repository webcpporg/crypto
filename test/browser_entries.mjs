// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The driver of browser_suspension_test.cpp, its post-js: the JavaScript events that call the
// test's exports while main waits in run and after main returned. It ends the test with
// webcpp::test's status (Module.webcppTestFinished, tools/node-test/node-pre.js), 1 when main's
// checks or its own failed.
Module['webcppCryptoEntries'] = (() => {
    const cannotSuspend = 23;
    // Under JSPI the module's exports are promising (WebAssembly.Suspending exists and Asyncify's
    // runtime does not).
    const jspi = typeof Asyncify === 'undefined' || Asyncify.State === undefined;
    const failures = [];
    const expect = (what, actual, expected) => {
        if (actual !== expected) {
            failures.push(`${what}: ${actual}, expected ${expected}`);
        }
    };
    return {
        jspi,
        duringRun() {
            setTimeout(() => {
                expect('the plain export while main waits', Module['_refused_from_event'](),
                    cannotSuspend);
                if (jspi) {
                    Module['_allowed_from_event']();
                }
            }, 20);
        },
        afterMain(mainFailures) {
            setTimeout(async () => {
                expect('the plain export after main', Module['_refused_from_event'](),
                    cannotSuspend);
                const value = jspi
                    ? await Module['_allowed_from_event']()
                    : await Module['ccall']('allowed_from_event', 'number', [], [],
                        { async: true });
                expect('the listed export after main', value, 7);
                for (const failure of failures) {
                    console.error(`browser_entries: ${failure}`);
                }
                const status = mainFailures === 0 && failures.length === 0 ? 0 : 1;
                console.log(`browser_entries: ${jspi ? 'JSPI' : 'Asyncify'}, status ${status}`);
                Module['webcppTestFinished'](status);
            }, 0);
        },
    };
})();
