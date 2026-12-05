// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// webcpp::crypto's JavaScript library on Emscripten (--js-library): the functions C++ calls for
// backends::browser (design D3). Every function C++ calls returns a value and never throws (ruling
// R2); a WebCrypto operation is a promise that always fulfils, with an envelope
// {ok, bytes, key, name}. Each thread of a program with pthreads is a realm of its own, with its own
// tables: a handle names an entry of the realm that made it, which C++ checks (design D6).

addToLibrary({
    // The tables C++ names by handle: the keys (CryptoKey objects), the pending promises a wait
    // takes, the envelopes a wait gives and the envelopes a cancelled wait abandoned. A handle is
    // counted from 1, never 0, and never reused while the module lives.
    $webcppCrypto: {
        next: 1,
        keys: new Map(),
        pending: new Map(),
        envelopes: new Map(),
        abandoned: new Set(),
        // The runtime's SubtleCrypto, or a throw whose name the envelope maps to no_subtle.
        subtle() {
            const subtle = globalThis.crypto && globalThis.crypto.subtle;
            if (!subtle) {
                const missing = new Error('this runtime has no crypto.subtle');
                missing.name = 'webcpp.NoSubtle';
                throw missing;
            }
            return subtle;
        },
        // Copies `size` bytes of WebAssembly memory at `pointer` into a fresh Uint8Array, so that
        // neither a memory growth nor a later change of the caller's bytes affects the operation.
        copy(pointer, size) {
            return HEAPU8.slice(pointer, pointer + size);
        },
        // Stores a key and returns its handle.
        keep(key) {
            const handle = this.next++;
            this.keys.set(handle, key);
            return handle;
        },
        // An operation's result as an envelope: a CryptoKey is kept and named by its handle; an
        // object {key, bytes} gives both; bytes (an ArrayBuffer or a view) are copied; a boolean
        // (a verification) is one byte.
        envelope(result) {
            const settled = { ok: true, bytes: null, key: 0, name: '' };
            if (typeof CryptoKey !== 'undefined' && result instanceof CryptoKey) {
                settled.key = this.keep(result);
            } else if (typeof result === 'boolean') {
                settled.bytes = new Uint8Array([result ? 1 : 0]);
            } else if (result instanceof ArrayBuffer) {
                settled.bytes = new Uint8Array(result);
            } else if (ArrayBuffer.isView(result)) {
                settled.bytes = new Uint8Array(result.buffer, result.byteOffset, result.byteLength);
            } else if (result && typeof result === 'object') {
                // The bytes first: a conversion that throws keeps no key.
                if (result.bytes) {
                    settled.bytes = new Uint8Array(result.bytes);
                }
                if (result.key) {
                    settled.key = this.keep(result.key);
                }
            }
            return settled;
        },
        // The failed envelope of a rejection or a throw, named by the error's name.
        failure(thrown) {
            return {
                ok: false,
                bytes: null,
                key: 0,
                name: (thrown && typeof thrown.name === 'string') ? thrown.name : '',
            };
        },
        // Starts `operation`, a function that returns WebCrypto's promise, and returns the handle
        // of a promise that always fulfils with an envelope; a synchronous throw of the operation,
        // and a result the envelope cannot convert, become a failed envelope too. Every
        // Uint8Array of `wipe` (a secret's copy) is zeroed when the operation settles.
        settle(operation, wipe) {
            const handle = this.next++;
            let started;
            try {
                started = Promise.resolve(operation());
            } catch (thrown) {
                started = Promise.reject(thrown);
            }
            const settled = started.then((result) => this.envelope(result))
                .catch((thrown) => this.failure(thrown))
                .finally(() => {
                    for (const secret of wipe || []) {
                        secret.fill(0);
                    }
                });
            this.pending.set(handle, settled);
            return handle;
        },
        // Stores the envelope of `handle`, unless its wait was cancelled: then it is dropped, its
        // bytes zeroed and its key deleted.
        store(handle, settled) {
            if (this.abandoned.delete(handle)) {
                this.drop(settled);
                return;
            }
            this.envelopes.set(handle, settled);
        },
        // Zeroes an envelope's bytes, which may be a secret (a plaintext, a shared secret).
        drop(settled) {
            if (settled.bytes) {
                settled.bytes.fill(0);
            }
            if (settled.key !== 0) {
                this.keys.delete(settled.key);
            }
        },
        // The failed envelope of a handle the table does not hold.
        missing() {
            return { ok: false, bytes: null, key: 0, name: 'InvalidStateError' };
        },
        // The value of dom_error for an envelope's name.
        error(settled) {
            if (settled.ok) {
                return 0;
            }
            switch (settled.name) {
                case 'OperationError': return 1;
                case 'NotSupportedError': return 2;
                case 'DataError': return 3;
                case 'InvalidAccessError': return 4;
                case 'webcpp.NoSubtle': return 6;
                default: return 5;
            }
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
    // both) and returns the handle of its envelope, the same number. settle's promise never
    // rejects; a promise that does all the same (a defect) gives a failed envelope, since a
    // rejection would throw into WebAssembly across C++ frames under JSPI and never wake the
    // sleep under Asyncify (ruling R2).
    webcpp_crypto_wait__deps: ['$webcppCrypto'],
    webcpp_crypto_wait__async: 'auto',
    webcpp_crypto_wait: async (promise_handle) => {
        const promise = webcppCrypto.pending.get(promise_handle);
        webcppCrypto.pending.delete(promise_handle);
        let settled = webcppCrypto.missing();
        if (promise !== undefined) {
            try {
                settled = await promise;
            } catch (thrown) {
                settled = webcppCrypto.failure(thrown);
            }
        }
        webcppCrypto.store(promise_handle, settled);
        return promise_handle;
    },

    // The asynchronous wait's promise (design D9): takes the pending promise promise_handle out
    // of the table and returns, as an embind handle for browser::async_await, a promise that
    // stores its envelope under the same handle and fulfils with the handle; it never rejects,
    // a rejection of the pending promise (a defect) giving a failed envelope, as for the wait.
    webcpp_crypto_promise_value__deps: ['$webcppCrypto', '$Emval'],
    webcpp_crypto_promise_value: (promise_handle) => {
        const promise = webcppCrypto.pending.get(promise_handle);
        webcppCrypto.pending.delete(promise_handle);
        const settling = (promise === undefined ? Promise.resolve(webcppCrypto.missing()) : promise)
            .catch((thrown) => webcppCrypto.failure(thrown))
            .then((settled) => {
                webcppCrypto.store(promise_handle, settled);
                return promise_handle;
            });
        return Emval.toHandle(settling);
    },

    // The envelope's fields, read by envelope.hpp.
    webcpp_crypto_envelope_ok__deps: ['$webcppCrypto'],
    webcpp_crypto_envelope_ok: (handle) => {
        const settled = webcppCrypto.envelopes.get(handle);
        return settled !== undefined && settled.ok ? 1 : 0;
    },
    webcpp_crypto_envelope_error__deps: ['$webcppCrypto'],
    webcpp_crypto_envelope_error: (handle) =>
        webcppCrypto.error(webcppCrypto.envelopes.get(handle) || webcppCrypto.missing()),
    webcpp_crypto_envelope_copy__deps: ['$webcppCrypto'],
    webcpp_crypto_envelope_copy: (handle, output, capacity) => {
        const settled = webcppCrypto.envelopes.get(handle);
        if (settled === undefined || !settled.bytes) {
            return 0;
        }
        const count = Math.min(capacity, settled.bytes.length);
        HEAPU8.set(settled.bytes.subarray(0, count), output);
        return count;
    },
    // The key an import or a generation made: the envelope gives it up, so that releasing the
    // envelope leaves it in the table.
    webcpp_crypto_envelope_key__deps: ['$webcppCrypto'],
    webcpp_crypto_envelope_key: (handle) => {
        const settled = webcppCrypto.envelopes.get(handle);
        if (settled === undefined) {
            return 0;
        }
        const key = settled.key;
        settled.key = 0;
        return key;
    },
    // Releases an envelope, its bytes zeroed and a key it still holds deleted; for a handle whose
    // promise has not settled (a cancelled wait), marks it abandoned.
    webcpp_crypto_envelope_release__deps: ['$webcppCrypto'],
    webcpp_crypto_envelope_release: (handle) => {
        const settled = webcppCrypto.envelopes.get(handle);
        if (settled === undefined) {
            webcppCrypto.abandoned.add(handle);
            return;
        }
        webcppCrypto.envelopes.delete(handle);
        webcppCrypto.drop(settled);
    },

    // Deletes a key of the table (a key pair's or a cipher's reset): an operation in flight keeps
    // its CryptoKey in its own closure.
    webcpp_crypto_key_delete__deps: ['$webcppCrypto'],
    webcpp_crypto_key_delete: (handle) => {
        webcppCrypto.keys.delete(handle);
    },
});
