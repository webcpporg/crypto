// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The driver of browser_suspension_test.cpp and browser_entries_test.cpp, their post-js: the
// JavaScript events that call the test's exports while main waits in run and after main returned,
// and checks that WebAssembly's own functions are back after the module instantiated. It ends the
// test with webcpp::test's status (Module.webcppTestFinished, tools/node-test/node-pre.js), 1 when
// main's checks or its own failed.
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
            setTimeout(async () => {
                expect('the plain export while main waits', Module['_refused_from_event'](),
                    cannotSuspend);
                // The listed export while main waits: a promising export under JSPI, ccall's
                // {async: true} under Asyncify, which runs no export while main sleeps (final
                // review B, m1).
                expect('the listed export while main waits', jspi
                    ? await Module['_allowed_from_event']()
                    : await Module['ccall']('allowed_from_event', 'number', [], [],
                        { async: true }), cannotSuspend);
            }, 0);
        },
        afterMain(mainFailures) {
            setTimeout(async () => {
                expect('the plain export after main', Module['_refused_from_event'](),
                    cannotSuspend);
                // A listed export called while another is suspended, under both variants (final
                // review B, m1): the one C stack holds the suspended export's frames, so the
                // second is refused, and the first still completes.
                const listed = () => (jspi
                    ? Module['_allowed_from_event']()
                    : Module['ccall']('allowed_from_event', 'number', [], [], { async: true }));
                const suspended = listed();
                expect('a listed export while another is suspended', await listed(),
                    cannotSuspend);
                expect('the suspended listed export', await suspended, 7);
                const value = jspi
                    ? await Module['_allowed_from_event']()
                    : await Module['ccall']('allowed_from_event', 'number', [], [],
                        { async: true });
                expect('the listed export after main', value, 7);
                if (!jspi) {
                    // cwrap's function with {async: true} counts as ccall's call does.
                    const wrapped = Module['cwrap']('allowed_from_event', 'number', [],
                        { async: true });
                    expect('the listed export through cwrap', await wrapped(), 7);
                }
                // suspension.js restored WebAssembly's own functions once the module
                // instantiated (ruling R5): no other module of the page is counted.
                for (const name of ['promising', 'Suspending']) {
                    if (typeof WebAssembly[name] === 'function') {
                        expect(`WebAssembly.${name} restored`,
                            Function.prototype.toString.call(WebAssembly[name])
                                .includes('[native code]'), true);
                    }
                }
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
