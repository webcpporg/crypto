// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The driver of browser_two_modules_test.cpp, its post-js, in both instances of the program. The
// first instance, which node runs, loads the second one from the same file while it instantiates
// itself: node runs a required file in a scope of its own, so the second instance is a module of
// its own, with its own Module, wasmExports and crypto libraries, and only WebAssembly is shared.
// The first instance's main reads the second one through otherReady and callOtherPlain; after main
// the driver calls the second instance's listed export, checks that WebAssembly's own functions
// are back, and ends both instances with one status (webcpp::test's Module.webcppTestFinished,
// tools/node-test/node-pre.js, which each instance runs).
//
// The order in which the two runtimes start, which is the order in which their suspension
// libraries restore WebAssembly's functions, is the test's, not node's (review 1 fix N4): each
// instance holds a run dependency, and the first instance releases the one that starts first and,
// once its runtime is up, the other. The first instance starts first, unless the pre-js
// browser_two_modules_reversed.mjs set globalThis.__webcppCryptoTwoModulesReversed.
Module['webcppCryptoTwoModules'] = (() => {
    const instances = (globalThis.__webcppCryptoTwoModules ??= []);
    const second = instances.length > 0;
    instances.push(Module);
    const started = (globalThis.__webcppCryptoTwoModulesStarted ??= []);
    const releases = (globalThis.__webcppCryptoTwoModulesReleases ??= []);
    const dependency = 'webcpp-crypto-two-modules';
    addRunDependency(dependency);
    releases.push(() => removeRunDependency(dependency));
    // After the suspension library's own post-constructor callback, which restored its wrappers.
    addOnPostCtor(() => {
        started.push(second ? 'second' : 'first');
        if (started.length === 1) {
            releases[reversed() ? 0 : 1]();
        }
    });
    const reversed = () => globalThis.__webcppCryptoTwoModulesReversed === true;
    if (!second) {
        // The second instance: the same file run again, which node's cache would skip.
        delete require.cache[__filename];
        require(__filename);
        releases[reversed() ? 1 : 0]();
    }
    // Under JSPI the module's exports are promising (WebAssembly.Suspending exists and Asyncify's
    // runtime does not).
    const jspi = typeof Asyncify === 'undefined' || Asyncify.State === undefined;
    const failures = [];
    const expect = (what, actual, expected) => {
        if (actual !== expected) {
            failures.push(`${what}: ${actual}, expected ${expected}`);
        }
    };
    const other = () => instances[1]['webcppCryptoTwoModules'];
    return {
        second,
        ready: false,
        otherReady() {
            return other().ready;
        },
        callOtherPlain() {
            return instances[1]['_plain_export']();
        },
        afterMain(mainFailures) {
            setTimeout(async () => {
                const module = instances[1];
                const value = jspi
                    ? await module['_listed_export']()
                    : await module['ccall']('listed_export', 'number', [], [], { async: true });
                expect('the other instance\'s listed export', value, 7);
                expect('the order the runtimes started in', started.join(' '),
                    reversed() ? 'second first' : 'first second');
                for (const name of ['promising', 'Suspending']) {
                    if (typeof WebAssembly[name] === 'function') {
                        expect(`WebAssembly.${name} restored`,
                            Function.prototype.toString.call(WebAssembly[name])
                                .includes('[native code]'), true);
                    }
                }
                for (const failure of failures) {
                    console.error(`browser_two_modules: ${failure}`);
                }
                const status = mainFailures === 0 && failures.length === 0 ? 0 : 1;
                console.log(`browser_two_modules: ${jspi ? 'JSPI' : 'Asyncify'}, status ${status}`);
                for (const instance of instances) {
                    instance['webcppTestFinished'](status);
                }
            }, 0);
        },
    };
})();
