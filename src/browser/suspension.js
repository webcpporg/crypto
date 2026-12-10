// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// webcpp::crypto's JavaScript library on Emscripten (--js-library) that tells where the WebAssembly
// stack can suspend: webcpp_crypto_can_suspend, which a synchronous form of backends::browser asks
// before it waits for WebCrypto (design D5), and the bookkeeping it reads. The bookkeeping is the
// module's own (a library object lives in the module's scope, one per instance of a MODULARIZE
// factory), and it hooks the runtime through the runtime's own callbacks, which a program's
// assignment of Module's hooks cannot replace (review I1, I2).
//
// Under JSPI it keeps the stack of this module's running promising activations: main and every
// export of JSPI_EXPORTS. WebAssembly.promising and WebAssembly.Suspending are wrapped from the
// library's start, before the module instantiates, and restored once the static initializers ran,
// after Emscripten has instrumented the exports and imports (ruling R5). Another module of the page
// may instantiate in between, another webcpp::crypto program among them: the wrappers track only
// this module's own exports and imports (those of wasmExports and wasmImports, the module's own
// variables) and hand every other function to the function they wrapped. Restoring is nesting-safe:
// a wrapper another module's wrapper has since replaced is retired, and the restore of the wrapper
// above it skips every retired wrapper below, so that WebAssembly's own functions come back
// whatever order the modules instantiate in. A promising call pushes its activation and pops it
// when it returns without suspending; a suspending import pops the activation that suspends,
// whatever it returns (JSPI waits for any result as a promise), and pushes it back when that
// settles, before WebAssembly resumes; a promising call's promise removes its activation when it
// settles. It also counts this
// module's suspended activations. The stack can suspend only in the one running activation while
// none is suspended (ruling R16): the module's activations share one C stack in linear memory,
// which JSPI does not switch, so an export that suspended above a suspended main would have its
// frames overwritten once main resumed first and unwound (Asyncify, which runs one suspension at
// a time, refuses there too), and an export called synchronously from JavaScript that main called
// would return its promise there at its suspension and let main go on over its frames.
//
// A function Emscripten makes promising after the restore (embind's asynchronous functions, a
// promising dynCall) is not tracked, and its stack is refused, the safe side.
//
// One window stays out of sight (ruling R6, review m1): when a promising export that suspended and
// resumed returns, its activation leaves the stack only in its promise's settlement, a microtask
// later, since a promising call has no synchronous return hook. A plain export that a microtask
// queued by that run calls in between is taken as suspendable and fails with JSPI's SuspendError.
// Asyncify's count of ccall's calls has the same window, two microtasks long (ccall's own
// settlement, then this count's).
//
// Each library object is named, never `this`: Closure Compiler turns its methods into free
// functions (review 1 fix N3).
//
// Under Asyncify it counts the calls in flight of Module.ccall with {async: true} and of the
// functions Module.cwrap makes with {async: true}, the ways to call an export that may suspend
// besides main. The runtime's own ccall, which a program's EM_ASM or post-js may call, is not
// counted: such a call is refused, the safe side. It also reads Asyncify's stack of exports
// (Asyncify.exportCallStack, kept by the wrapper Emscripten puts around each export), which must
// hold one call of an export from JavaScript: an export called from JavaScript that a running
// export called (an EM_ASM's, a library function's) cannot suspend, since Asyncify would unwind
// through that JavaScript into the export below. The dynCall_* exports above the outermost call are
// not counted: the invoke_* imports of JavaScript exception handling, which Asyncify unwinds
// through, call them. They are known by their names where the exports keep them, and else (a
// release build, which minifies the names) through Emscripten's internal table of them, dynCalls,
// which holds their final functions (wasmExports'), the exports as WebAssembly gave them being kept
// from Asyncify.instrumentWasmExports (Emscripten 6.0.11), wrapped here, for every module it
// instruments: the program's and each side module's (-sMAIN_MODULE), instrumented after it. A
// dynCall_* export that other JavaScript calls above the outermost call, embind's or a program's,
// is not seen. The imports themselves cannot tell, since an optimized build without assertions
// never passes them to Asyncify.instrumentWasmImports and minifies their names.

addToLibrary({
    $webcppCryptoSuspension__deps: [
        '$addOnPostCtor',
#if ASYNCIFY == 1
        '$Asyncify',
        // dynCalls, Emscripten's internal table of the dynCall_* exports, which this library
        // relies on: reached through the public $dynCallLegacy, which depends on it, as the
        // Emscripten version the superproject pins (6.0.11) has it.
        '$dynCallLegacy',
#endif
    ],
    $webcppCryptoSuspension__postset: 'webcppCryptoSuspension.install();',
    $webcppCryptoSuspension: {
        // The running promising activations, innermost last (JSPI).
        running: [],
        // The promising activations suspended in one of the module's imports (JSPI).
        suspended: 0,
        // The calls of ccall with {async: true} in flight (Asyncify).
        asyncCcall: 0,
        // The module's own main, as WebAssembly exports it (Asyncify): what Asyncify's stack of
        // exports holds, whatever wrappers Emscripten puts around it and whatever its name.
        mains: [],
        // The exports of every module Asyncify instrumented, the program's and each side
        // module's (-sMAIN_MODULE), as WebAssembly exports them (Asyncify).
        rawExports: [],
        // The dynCall_* exports among them, once known since the last module (Asyncify).
        dynCallExports: null,
        // Whether can_suspend said once that this Emscripten lacks dynCalls.
        toldUnsupported: false,
        install() {
#if PTHREADS
            // A worker thread never suspends for WebCrypto (webcpp_crypto_can_suspend), and its
            // runtime calls no post-constructor callback.
            if (ENVIRONMENT_IS_PTHREAD) {
                return;
            }
#endif
#if ASYNCIFY == 2
            webcppCryptoSuspension.trackActivations();
#elif ASYNCIFY == 1
            webcppCryptoSuspension.recordMain();
            webcppCryptoSuspension.keepExports();
            addOnPostCtor(() => webcppCryptoSuspension.countAsyncCcall());
#endif
        },
#if ASYNCIFY == 2
        trackActivations() {
            const state = webcppCryptoSuspension;
            // The mark every webcpp::crypto module's wrapper carries, shared across the page: the
            // function it wrapped and whether it is retired.
            const mark = Symbol.for('webcpp.crypto.suspension');
            const own = (value, table) =>
                typeof table === 'object' && table !== null && Object.values(table).includes(value);
            const remove = (activation) => {
                const index = state.running.indexOf(activation);
                if (index >= 0) {
                    state.running.splice(index, 1);
                }
            };
            const originalPromising = WebAssembly.promising;
            const OriginalSuspending = WebAssembly.Suspending;
            const promising = (exported) => {
                if (!own(exported, wasmExports)) {
                    return originalPromising(exported);
                }
                const call = originalPromising(exported);
                return (...parameters) => {
                    const activation = {};
                    state.running.push(activation);
                    let result;
                    try {
                        result = call(...parameters);
                    } catch (error) {
                        remove(activation);
                        throw error;
                    }
                    if (state.running.at(-1) === activation) {
                        state.running.pop();
                    }
                    return result.finally(() => remove(activation));
                };
            };
            const Suspending = function (imported) {
                if (!own(imported, wasmImports)) {
                    return new OriginalSuspending(imported);
                }
                return new OriginalSuspending((...parameters) => {
                    const result = imported(...parameters);
                    // JSPI suspends on every result of a suspending import, waiting for it as a
                    // promise, a Promise or not (a thenable, a plain value): each one pops the
                    // activation that suspends and gives it back when it settles, and the value
                    // reaches WebAssembly through a real Promise (final review A, N2).
                    const activation = state.running.pop();
                    state.suspended += 1;
                    return Promise.resolve(result).finally(() => {
                        state.suspended -= 1;
                        if (activation) {
                            state.running.push(activation);
                        }
                    });
                });
            };
            promising[mark] = { wrapped: originalPromising, retired: false };
            Suspending[mark] = { wrapped: OriginalSuspending, retired: false };
            WebAssembly.promising = promising;
            WebAssembly.Suspending = Suspending;
            const restore = (name, ours) => {
                ours[mark].retired = true;
                if (WebAssembly[name] !== ours) {
                    return;
                }
                let below = ours;
                while (below[mark]?.retired) {
                    below = below[mark].wrapped;
                }
                WebAssembly[name] = below;
            };
            addOnPostCtor(() => {
                restore('promising', promising);
                restore('Suspending', Suspending);
            });
        },
#endif
#if ASYNCIFY == 1
        recordMain() {
            // Asyncify's stack of exports holds the exports WebAssembly gave; the functions the
            // program calls may be wrapped again (-sABORT_ON_WASM_EXCEPTIONS), and a release
            // build minifies the exports' names, so neither wasmExports' main nor the name
            // 'main' finds it. main's export is the first one Asyncify pushes on its empty stack
            // while the runtime's callMain runs its entry function, _main: callMain is wrapped,
            // and _main within it, to record it. callMain calls other exports around the entry
            // function (stackAlloc for argv before it when main takes parameters, the exit
            // functions after it), which are not main (review 1 fix N1).
#if !HAS_MAIN || MAIN_MODULE
            // There is no _main to wrap: a program without main (--no-entry), whose glue
            // declares none, which Closure Compiler would refuse to name; or a program that
            // links dynamically (-sMAIN_MODULE), whose callMain finds main through
            // resolveGlobalSymbol. No export is main's then, and a synchronous form refuses on
            // main's stack under Asyncify (review 2 re-review NF1, NF2).
            return;
#else
            if (typeof callMain !== 'function') {
                return;
            }
            const call = callMain;
            callMain = (...parameters) => {
                const entry = _main;
                const stack = Asyncify.exportCallStack;
                const push = stack.push;
                let entered = false;
                const restore = () => {
                    // The array's own push, Array.prototype's, comes back.
                    delete stack.push;
                };
                stack.push = (...exported) => {
                    if (entered && stack.length === 0 && exported.length === 1) {
                        restore();
                        webcppCryptoSuspension.mains.push(exported[0]);
                    }
                    return push.apply(stack, exported);
                };
                _main = (...arguments_) => {
                    entered = true;
                    try {
                        return entry(...arguments_);
                    } finally {
                        entered = false;
                    }
                };
                try {
                    return call(...parameters);
                } finally {
                    _main = entry;
                    restore();
                }
            };
#endif
        },
        keepExports() {
            const state = webcppCryptoSuspension;
            const instrumentWasmExports = Asyncify.instrumentWasmExports;
            Asyncify.instrumentWasmExports = (exports) => {
                state.rawExports.push(exports);
                state.dynCallExports = null;
                return instrumentWasmExports(exports);
            };
        },
        // Emscripten's internal dynCalls table, or undefined where this Emscripten has none.
        dynCallsTable() {
            return typeof dynCalls === 'undefined' ? undefined : dynCalls;
        },
        // The calls of an export from JavaScript on Asyncify's stack of exports: the outermost
        // call whatever it is, and every other call but a dynCall_* export's.
        exportCalls() {
            const state = webcppCryptoSuspension;
            // The dynCall_* exports, once the exports are assigned: by their names, or (names
            // minified) as the exports whose final functions dynCalls holds.
            if (state.dynCallExports === null) {
                const dynCalls = state.dynCallsTable();
                if (dynCalls === undefined) {
                    throw new Error('webcpp::crypto: this library relies on Emscripten\'s ' +
                        'internal dynCalls table, validated with Emscripten 6.0.11, which this ' +
                        'Emscripten does not have');
                }
                const tabled = new Set(Object.values(dynCalls));
                state.dynCallExports = new Set();
                for (const exports of state.rawExports) {
                    for (const [name, original] of Object.entries(exports)) {
                        if (name.startsWith('dynCall_') || tabled.has(wasmExports[name])) {
                            state.dynCallExports.add(original);
                        }
                    }
                }
            }
            return Asyncify.exportCallStack.filter(
                (exported, index) => index === 0 || !state.dynCallExports.has(exported)).length;
        },
        countAsyncCcall() {
            const state = webcppCryptoSuspension;
            const count = (call) => {
                state.asyncCcall += 1;
                let result;
                try {
                    result = call();
                } catch (error) {
                    state.asyncCcall -= 1;
                    throw error;
                }
                if (result && typeof result.then === 'function') {
                    return result.finally(() => {
                        state.asyncCcall -= 1;
                    });
                }
                state.asyncCcall -= 1;
                return result;
            };
            // Read through their descriptors: a debug build that does not export one defines a
            // getter that aborts the program.
            const ccall = Object.getOwnPropertyDescriptor(Module, 'ccall')?.value;
            if (typeof ccall === 'function') {
                Module['ccall'] = (...parameters) => parameters[4]?.async
                    ? count(() => ccall(...parameters))
                    : ccall(...parameters);
            }
            // cwrap's function calls the runtime's own ccall, not Module's.
            const cwrap = Object.getOwnPropertyDescriptor(Module, 'cwrap')?.value;
            if (typeof cwrap === 'function') {
                Module['cwrap'] = (identifier, returnType, argumentTypes, options) => {
                    const wrapped = cwrap(identifier, returnType, argumentTypes, options);
                    return options?.async
                        ? (...parameters) => count(() => wrapped(...parameters))
                        : wrapped;
                };
            }
        },
#endif
    },

    // 1 where the current WebAssembly activation can suspend, else 0 (design D5): under JSPI while
    // one promising activation of the module runs alone and none is suspended; under Asyncify
    // while nothing sleeps, Asyncify's stack of exports holds one call of an export from
    // JavaScript and the outermost export is main or a call of ccall with {async: true} (the
    // static initializers run in __wasm_call_ctors, after main returned the outermost export is
    // the one an event called); never on a worker thread.
    webcpp_crypto_can_suspend__deps: [
        '$webcppCryptoSuspension',
#if ASYNCIFY == 1
        '$Asyncify',
        // dynCalls, Emscripten's internal table of the dynCall_* exports, which this library
        // relies on: reached through the public $dynCallLegacy, which depends on it, as the
        // Emscripten version the superproject pins (6.0.11) has it.
        '$dynCallLegacy',
#endif
    ],
    webcpp_crypto_can_suspend: () => {
#if PTHREADS
        if (ENVIRONMENT_IS_PTHREAD) {
            return 0;
        }
#endif
#if ASYNCIFY == 1
        if (Asyncify.currData !== null || Asyncify.state !== Asyncify.State.Normal) {
            return 0;
        }
        // exportCalls throws where Emscripten lacks the internal table it relies on: said once on
        // the console and refused, never a throw into C++ (ruling R2).
        let calls;
        try {
            calls = webcppCryptoSuspension.exportCalls();
        } catch (error) {
            if (!webcppCryptoSuspension.toldUnsupported) {
                webcppCryptoSuspension.toldUnsupported = true;
                err(String(error && error.message || error));
            }
            return 0;
        }
        if (calls > 1) {
            return 0;
        }
        const outermost = Asyncify.exportCallStack[0];
        const main = outermost !== undefined && webcppCryptoSuspension.mains.includes(outermost);
        return main || webcppCryptoSuspension.asyncCcall > 0 ? 1 : 0;
#elif ASYNCIFY == 2
        return webcppCryptoSuspension.running.length === 1 &&
            webcppCryptoSuspension.suspended === 0 ? 1 : 0;
#else
        return 0;
#endif
    },
});
