// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The driver of browser_no_entry_test.cpp, its post-js: once the runtime runs, the page calls
// the plain export and the listed one, and ends the test with webcpp::test's status
// (Module.webcppTestFinished, tools/node-test/node-pre.js), there being no main to end it.
Module['postRun'] = [].concat(Module['postRun'] ?? [], () => {
    setTimeout(async () => {
        const cannotSuspend = 23;
        // Under JSPI the module's exports are promising (Asyncify's runtime is not there).
        const jspi = typeof Asyncify === 'undefined' || Asyncify.State === undefined;
        const failures = [];
        const expect = (what, actual, expected) => {
            if (actual !== expected) {
                failures.push(`${what}: ${actual}, expected ${expected}`);
            }
        };
        expect('the plain export', Module['_refused_from_event'](), cannotSuspend);
        const value = jspi
            ? await Module['_allowed_from_event']()
            : await Module['ccall']('allowed_from_event', 'number', [], [], { async: true });
        expect('the listed export', value, 7);
        expect('the plain export after the listed one', Module['_refused_from_event'](),
            cannotSuspend);
        for (const failure of failures) {
            console.error(`browser_no_entry: ${failure}`);
        }
        const status = failures.length === 0 ? 0 : 1;
        console.log(`browser_no_entry: ${jspi ? 'JSPI' : 'Asyncify'}, status ${status}`);
        Module['webcppTestFinished'](status);
    }, 0);
});
