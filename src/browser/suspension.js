// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// webcpp::crypto's pre-js on Emscripten: the bookkeeping that tells where the WebAssembly stack can
// suspend, read by webcpp_crypto_can_suspend (webcrypto.js) before a synchronous form of
// backends::browser waits for WebCrypto (design D5).
//
// Under JSPI it keeps the stack of this module's running promising activations: main and every
// export of JSPI_EXPORTS. WebAssembly.promising and WebAssembly.Suspending are wrapped while the
// module instantiates, and restored in preRun, after Emscripten has instrumented the exports and
// imports, so that no other module of the page is counted (ruling R5). A promising call pushes
// its activation and pops it when it returns without suspending; a suspending import that returns
// a promise pops the activation that suspends and pushes it back when the promise settles, before
// WebAssembly resumes; a promising call's promise removes its activation when it settles.
//
// Under Asyncify it records that the runtime is initialized (after the static initializers) and
// counts the calls of ccall with {async: true} in flight, the one way to call an export that may
// suspend besides main.
(() => {
    const state = { initialized: false, running: [], asyncCcall: 0 };
    globalThis.__webcppCryptoSuspension = state;

    const remove = (activation) => {
        const index = state.running.indexOf(activation);
        if (index >= 0) {
            state.running.splice(index, 1);
        }
    };

    const originalPromising = WebAssembly.promising;
    const OriginalSuspending = WebAssembly.Suspending;
    if (typeof originalPromising === 'function' && typeof OriginalSuspending === 'function') {
        WebAssembly.promising = (exported) => {
            const promising = originalPromising(exported);
            return (...parameters) => {
                const activation = {};
                state.running.push(activation);
                let result;
                try {
                    result = promising(...parameters);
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
        WebAssembly.Suspending = function (imported) {
            return new OriginalSuspending((...parameters) => {
                const result = imported(...parameters);
                if (result && typeof result.then === 'function') {
                    const activation = state.running.pop();
                    return result.finally(() => {
                        if (activation) {
                            state.running.push(activation);
                        }
                    });
                }
                return result;
            });
        };
        Module['preRun'] = [].concat(Module['preRun'] || [], () => {
            WebAssembly.promising = originalPromising;
            WebAssembly.Suspending = OriginalSuspending;
        });
    }

    Module['onRuntimeInitialized'] = ((previous) => () => {
        state.initialized = true;
        // Read through its descriptor: a debug build that does not export ccall defines a getter
        // that aborts the program.
        const descriptor = Object.getOwnPropertyDescriptor(Module, 'ccall');
        const ccall = descriptor?.value;
        if (typeof ccall === 'function') {
            Module['ccall'] = (...parameters) => {
                if (!parameters[4]?.async) {
                    return ccall(...parameters);
                }
                state.asyncCcall += 1;
                let result;
                try {
                    result = ccall(...parameters);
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
        }
        previous?.();
    })(Module['onRuntimeInitialized']);
})();
