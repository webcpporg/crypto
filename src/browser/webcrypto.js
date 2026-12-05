// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// webcpp::crypto's JavaScript library on Emscripten (--js-library): the functions C++ calls for
// backends::browser (design D3). Every function C++ calls returns a value and never throws (ruling
// R2); a WebCrypto operation is a promise that always fulfils, with an envelope {ok, value, name}.

addToLibrary({
    // The tables C++ names by handle: the pending promises a wait takes, and the envelopes a wait
    // returns. A handle is never 0, so that 0 can mean "none".
    $webcppCrypto: {
        next: 1,
        promises: new Map(),
        envelopes: new Map(),
        // Registers a promise that never rejects and returns its handle.
        track(promise) {
            const handle = this.next++;
            this.promises.set(handle, promise);
            return handle;
        },
    },

    // 1 where the current WebAssembly activation can suspend, else 0 (design D5): under JSPI while
    // one of the module's promising activations runs; under Asyncify once the runtime is
    // initialized, nothing sleeps, and the outermost export is main or a call of ccall with
    // {async: true}; never on a worker thread.
    webcpp_crypto_can_suspend__deps: [
#if ASYNCIFY == 1
        '$Asyncify',
#endif
    ],
    webcpp_crypto_can_suspend: () => {
        const state = globalThis.__webcppCryptoSuspension;
        if (!state) {
            return 0;
        }
#if PTHREADS
        if (ENVIRONMENT_IS_PTHREAD) {
            return 0;
        }
#endif
#if ASYNCIFY == 1
        if (!state.initialized || Asyncify.currData !== null ||
            Asyncify.state !== Asyncify.State.Normal) {
            return 0;
        }
        const outermost = Asyncify.exportCallStack[0];
        const wrapper = outermost && Asyncify.funcWrappers.get(outermost);
        const main = wrapper !== undefined &&
            (wrapper === wasmExports['main'] || wrapper === wasmExports['__main_argc_argv']);
        return main || state.asyncCcall > 0 ? 1 : 0;
#elif ASYNCIFY == 2
        return state.running.length > 0 ? 1 : 0;
#else
        return 0;
#endif
    },

    // Waits for the pending promise promise_handle by suspending the stack (a suspending import
    // under JSPI, a sleep under Asyncify: __async 'auto' has Emscripten wrap the async function in
    // both) and returns the handle of its envelope, the same number. The promise never rejects.
    webcpp_crypto_wait__deps: ['$webcppCrypto'],
    webcpp_crypto_wait__async: 'auto',
    webcpp_crypto_wait: async (promise_handle) => {
        const promise = webcppCrypto.promises.get(promise_handle);
        webcppCrypto.promises.delete(promise_handle);
        const envelope = promise === undefined
            ? { ok: false, value: undefined, name: 'InvalidStateError' }
            : await promise;
        webcppCrypto.envelopes.set(promise_handle, envelope);
        return promise_handle;
    },
});
