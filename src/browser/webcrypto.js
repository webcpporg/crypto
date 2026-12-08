// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// webcpp::crypto's JavaScript library on Emscripten (--js-library): the functions C++ calls for
// backends::browser (design D3). Every function C++ calls returns a value and never throws (ruling
// R2); a WebCrypto operation is a promise that always fulfils, with an envelope
// {ok, bytes, key, name}. Each thread of a program with pthreads is a realm of its own, with its
// own tables: a handle names an entry of the realm that made it, which C++ checks (design D6).

// The library object is named, never `this`: Closure Compiler turns its methods into free functions
// (review 1 fix N3).
addToLibrary({
    // The tables C++ names by handle: the keys (CryptoKey objects), the pending promises a wait
    // takes, the envelopes a wait gives and the envelopes a cancelled wait abandoned. A handle is
    // an unsigned 32-bit number counted from 1, never 0, which wraps from 2^32 - 1 back to 1 and
    // skips every number a table still holds, so that a handle is never given twice while it names
    // something (design D6). C++ passes it as an int, which a handle of 2^31 and above turns
    // negative: every function that takes one reads it with >>> 0.
    $webcppCrypto: {
        next: 1,
        // How many operations settle started: every WebCrypto call goes through it, so that a
        // refusal is seen to leave it unchanged (Review Focus 1).
        calls: 0,
        keys: new Map(),
        pending: new Map(),
        // The handles of the promises a wait took that have not settled yet.
        settling: new Set(),
        envelopes: new Map(),
        abandoned: new Set(),
        // The runtime's SubtleCrypto, or a throw whose name the envelope maps to no_subtle: where
        // there is none, and where reading globalThis.crypto throws (a page's own getter).
        subtle() {
            let subtle;
            try {
                subtle = globalThis.crypto && globalThis.crypto.subtle;
            } catch {
                subtle = undefined;
            }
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
            return webcppCrypto.memory(pointer, size).slice();
        },
        // The `size` bytes of WebAssembly memory at `pointer`, without a copy: valid until the
        // memory grows, so for a copy made at once.
        memory(pointer, size) {
            pointer >>>= 0;
            return HEAPU8.subarray(pointer, pointer + size);
        },
        // The key `handle` names, or a throw that fails the operation's envelope: C++ checks the
        // handle and its thread before it calls, so a missing key is a defect.
        key(handle) {
            const key = webcppCrypto.keys.get(handle >>> 0);
            if (key === undefined) {
                const missing = new Error('no key under this handle');
                missing.name = 'InvalidStateError';
                throw missing;
            }
            return key;
        },
        // The public keys verify and agree imported, by their algorithm and their bytes in hex
        // (design R8): a key used again needs no import. At most `public_limit`, the oldest
        // forgotten first, so that a program that verifies many keys holds a bounded table.
        publics: new Map(),
        public_limit: 64,
        // The CryptoKey of a raw public key of `algorithm`, imported once for `usages` and kept in
        // `publics`; a promise, which rejects with WebCrypto's error for bytes it refuses.
        public_key(algorithm, bytes, usages) {
            const name = algorithm.name + ':' + Array.from(bytes,
                (byte) => byte.toString(16).padStart(2, '0')).join('');
            const kept = webcppCrypto.publics.get(name);
            if (kept !== undefined) {
                // Used again: the newest now.
                webcppCrypto.publics.delete(name);
                webcppCrypto.publics.set(name, kept);
                return Promise.resolve(kept);
            }
            return webcppCrypto.subtle().importKey('raw', bytes, algorithm, true, usages)
                .then((key) => {
                    webcppCrypto.publics.set(name, key);
                    if (webcppCrypto.publics.size > webcppCrypto.public_limit) {
                        webcppCrypto.publics.delete(webcppCrypto.publics.keys().next().value);
                    }
                    return key;
                });
        },
        // The algorithm and the usages of a private key import_pkcs8 imports, by C++'s number:
        // 1 Ed25519, 2 X25519.
        private_kinds: {
            1: { algorithm: { name: 'Ed25519' }, usages: ['sign'] },
            2: { algorithm: { name: 'X25519' }, usages: ['deriveBits'] },
        },
        // P-256's algorithms: ECDSA with SHA-256, and ECDH.
        p256_ecdsa: { name: 'ECDSA', namedCurve: 'P-256' },
        p256_ecdh: { name: 'ECDH', namedCurve: 'P-256' },
        // AES-GCM's parameters: the nonce, the associated data, and the 16-byte tag crypto uses.
        gcm(nonce, nonce_size, associated_data, associated_data_size) {
            return {
                name: 'AES-GCM',
                iv: webcppCrypto.copy(nonce, nonce_size),
                additionalData: webcppCrypto.copy(associated_data, associated_data_size),
                tagLength: 128,
            };
        },
        // Whether a table holds `handle`.
        held(handle) {
            return webcppCrypto.keys.has(handle) || webcppCrypto.pending.has(handle) ||
                webcppCrypto.settling.has(handle) || webcppCrypto.envelopes.has(handle) ||
                webcppCrypto.abandoned.has(handle);
        },
        // The next handle no table holds.
        handle() {
            let handle;
            do {
                handle = webcppCrypto.next;
                webcppCrypto.next = handle >= 0xffffffff ? 1 : handle + 1;
            } while (webcppCrypto.held(handle));
            return handle;
        },
        // Stores a key and returns its handle.
        keep(key) {
            const handle = webcppCrypto.handle();
            webcppCrypto.keys.set(handle, key);
            return handle;
        },
        // An operation's bytes (an ArrayBuffer or a view, its own fresh result) as a Uint8Array
        // over the same memory, without a copy, so that zeroing the envelope zeroes the only copy
        // of a secret; anything else throws a TypeError.
        view(bytes) {
            if (bytes instanceof ArrayBuffer) {
                return new Uint8Array(bytes);
            }
            if (ArrayBuffer.isView(bytes)) {
                return new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
            }
            throw new TypeError('the bytes are neither an ArrayBuffer nor a view');
        },
        // An operation's result as an envelope: a CryptoKey is kept and named by its handle; an
        // object {key, bytes} gives both; bytes, at the top or in {key, bytes}, are taken by
        // view(), without a copy; a boolean (a verification) is one byte.
        envelope(result) {
            const settled = { ok: true, bytes: null, key: 0, name: '' };
            if (typeof CryptoKey !== 'undefined' && result instanceof CryptoKey) {
                settled.key = webcppCrypto.keep(result);
            } else if (typeof result === 'boolean') {
                settled.bytes = new Uint8Array([result ? 1 : 0]);
            } else if (result instanceof ArrayBuffer || ArrayBuffer.isView(result)) {
                settled.bytes = webcppCrypto.view(result);
            } else if (result && typeof result === 'object') {
                // The bytes first: a conversion that throws keeps no key.
                if (result.bytes) {
                    settled.bytes = webcppCrypto.view(result.bytes);
                }
                if (result.key) {
                    settled.key = webcppCrypto.keep(result.key);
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
        // Uint8Array of `wipe` (a secret's copy) is zeroed when the operation settles. A throw of
        // the glue itself (an allocation's RangeError) gives 0, which every wait reads as no
        // promise, a failed envelope: no JavaScript exception crosses C++ (ruling R2; final review
        // A, M4); the secrets are zeroed and a promise already made is dropped when it settles.
        settle(operation, wipe) {
            let settled;
            try {
                const handle = webcppCrypto.handle();
                webcppCrypto.calls += 1;
                let started;
                try {
                    started = Promise.resolve(operation());
                } catch (thrown) {
                    started = Promise.reject(thrown);
                }
                settled = started.then((result) => webcppCrypto.envelope(result))
                    .catch((thrown) => webcppCrypto.failure(thrown))
                    .finally(() => {
                        for (const secret of wipe || []) {
                            secret.fill(0);
                        }
                    });
                webcppCrypto.pending.set(handle, settled);
                return handle;
            } catch {
                if (settled) {
                    settled.then((late) => webcppCrypto.drop(late), () => {});
                } else {
                    for (const secret of wipe || []) {
                        secret.fill(0);
                    }
                }
                return 0;
            }
        },
        // Stores the envelope of `handle`, unless its wait was cancelled: then it is dropped, its
        // bytes zeroed and its key deleted.
        store(handle, settled) {
            webcppCrypto.settling.delete(handle);
            if (webcppCrypto.abandoned.delete(handle)) {
                webcppCrypto.drop(settled);
                return;
            }
            webcppCrypto.envelopes.set(handle, settled);
        },
        // Zeroes an envelope's bytes, which may be a secret (a plaintext, a shared secret).
        drop(settled) {
            if (settled.bytes) {
                settled.bytes.fill(0);
            }
            if (settled.key !== 0) {
                webcppCrypto.keys.delete(settled.key);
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

    // Waits for the pending promise promise_handle by suspending the stack (a suspending import
    // under JSPI, a sleep under Asyncify: __async 'auto' has Emscripten wrap the async function in
    // both) and returns the handle of its envelope, the same number. settle's promise never
    // rejects; a promise that does all the same (a defect) gives a failed envelope, since a
    // rejection would throw into WebAssembly across C++ frames under JSPI and never wake the
    // sleep under Asyncify (ruling R2).
    webcpp_crypto_wait__deps: ['$webcppCrypto'],
    webcpp_crypto_wait__async: 'auto',
    webcpp_crypto_wait: async (promise_handle) => {
        promise_handle >>>= 0;
        let settled;
        try {
            const promise = webcppCrypto.pending.get(promise_handle);
            webcppCrypto.pending.delete(promise_handle);
            webcppCrypto.settling.add(promise_handle);
            settled = webcppCrypto.missing();
            if (promise !== undefined) {
                try {
                    settled = await promise;
                } catch (thrown) {
                    settled = webcppCrypto.failure(thrown);
                }
            }
            webcppCrypto.store(promise_handle, settled);
            return promise_handle;
        } catch {
            // The glue's own throw (final review A, M4): 0, no envelope, a failed wait; an
            // envelope settled but not stored is dropped, its bytes zeroed (fix-wave re-review,
            // m1).
            webcppCrypto.settling.delete(promise_handle);
            if (settled) {
                webcppCrypto.drop(settled);
            }
            return 0;
        }
    },

    // 1 when the runtime has crypto.subtle, else 0: an asynchronous form asks before it starts,
    // so that a runtime without WebCrypto (an AudioWorkletGlobalScope) gets not_supported
    // posted at the initiation, with no wait to begin (the foundation's task 4.4).
    // Reading globalThis.crypto may throw (a page's own getter): 0 then, never a throw into C++
    // (ruling R2).
    webcpp_crypto_has_subtle: () => {
        try {
            return globalThis.crypto && globalThis.crypto.subtle ? 1 : 0;
        } catch {
            return 0;
        }
    },

    // The asynchronous wait's promise (design D9): takes the pending promise promise_handle out
    // of the table and returns, as an embind handle for browser::async_await, a promise that
    // stores its envelope under the same handle and fulfils with the handle; it never rejects,
    // a rejection of the pending promise (a defect) giving a failed envelope, as for the wait.
    webcpp_crypto_promise_value__deps: ['$webcppCrypto', '$Emval'],
    webcpp_crypto_promise_value: (promise_handle) => {
        promise_handle >>>= 0;
        let settling;
        try {
            const promise = webcppCrypto.pending.get(promise_handle);
            webcppCrypto.pending.delete(promise_handle);
            webcppCrypto.settling.add(promise_handle);
            settling =
                (promise === undefined ? Promise.resolve(webcppCrypto.missing()) : promise)
                    .catch((thrown) => webcppCrypto.failure(thrown))
                    .then((settled) => {
                        try {
                            webcppCrypto.store(promise_handle, settled);
                        } catch (thrown) {
                            // Not stored (fix-wave re-review, m1): dropped, its bytes zeroed,
                            // and the wait rejected, a backend's failure.
                            webcppCrypto.drop(settled);
                            throw thrown;
                        }
                        return promise_handle;
                    });
            return Emval.toHandle(settling);
        } catch {
            // The glue's own throw (final review A, M4): the envelope, when it settles, is
            // dropped, its bytes zeroed; undefined, a constant handle that allocates nothing,
            // fulfils the wait, whose reading finds no envelope, a failed operation.
            if (settling) {
                webcppCrypto.abandoned.add(promise_handle);
            } else {
                webcppCrypto.settling.delete(promise_handle);
            }
            return Emval.toHandle(undefined);
        }
    },

    // The envelope's fields, read by envelope.hpp.
    webcpp_crypto_envelope_ok__deps: ['$webcppCrypto'],
    webcpp_crypto_envelope_ok: (handle) => {
        handle >>>= 0;
        const settled = webcppCrypto.envelopes.get(handle);
        return settled !== undefined && settled.ok ? 1 : 0;
    },
    webcpp_crypto_envelope_error__deps: ['$webcppCrypto'],
    webcpp_crypto_envelope_error: (handle) =>
        webcppCrypto.error(webcppCrypto.envelopes.get(handle >>> 0) || webcppCrypto.missing()),
    webcpp_crypto_envelope_copy__deps: ['$webcppCrypto'],
    webcpp_crypto_envelope_copy: (handle, offset, output, capacity) => {
        handle >>>= 0;
        const settled = webcppCrypto.envelopes.get(handle);
        if (settled === undefined || !settled.bytes || offset >= settled.bytes.length) {
            return 0;
        }
        const count = Math.min(capacity, settled.bytes.length - offset);
        try {
            HEAPU8.set(settled.bytes.subarray(offset, offset + count), output >>> 0);
        } catch {
            // The glue's own throw (final review A, M4): nothing copied, a failed reading.
            return 0;
        }
        return count;
    },
    webcpp_crypto_envelope_size__deps: ['$webcppCrypto'],
    webcpp_crypto_envelope_size: (handle) => {
        const settled = webcppCrypto.envelopes.get(handle >>> 0);
        return settled !== undefined && settled.bytes ? settled.bytes.length : 0;
    },
    // The key an import or a generation made: the envelope gives it up, so that releasing the
    // envelope leaves it in the table.
    webcpp_crypto_envelope_key__deps: ['$webcppCrypto'],
    webcpp_crypto_envelope_key: (handle) => {
        handle >>>= 0;
        const settled = webcppCrypto.envelopes.get(handle);
        if (settled === undefined) {
            return 0;
        }
        const key = settled.key;
        settled.key = 0;
        return key;
    },
    // Releases an envelope, its bytes zeroed and a key it still holds deleted. For a handle whose
    // promise a wait took and has not settled (a cancelled wait), marks it abandoned; for a promise
    // no wait took, drops its envelope when it settles. A handle that names none of them (a
    // double release) changes nothing.
    webcpp_crypto_envelope_release__deps: ['$webcppCrypto'],
    webcpp_crypto_envelope_release: (handle) => {
        handle >>>= 0;
        const settled = webcppCrypto.envelopes.get(handle);
        if (settled !== undefined) {
            webcppCrypto.envelopes.delete(handle);
            webcppCrypto.drop(settled);
            return;
        }
        const untaken = webcppCrypto.pending.get(handle);
        if (untaken !== undefined) {
            webcppCrypto.pending.delete(handle);
            untaken.then((late) => webcppCrypto.drop(late), () => {});
            return;
        }
        if (webcppCrypto.settling.has(handle)) {
            webcppCrypto.abandoned.add(handle);
        }
    },

    // Deletes a key of the table (a key pair's or a cipher's reset): an operation in flight keeps
    // its CryptoKey in its own closure.
    webcpp_crypto_key_delete__deps: ['$webcppCrypto'],
    webcpp_crypto_key_delete: (handle) => {
        handle >>>= 0;
        webcppCrypto.keys.delete(handle);
    },

    // AES-GCM (design D2): a raw key imported non-extractable for encrypt and decrypt, its copy
    // zeroed when the import settles; a seal's envelope holds the ciphertext and the tag, an
    // open's the plaintext, from data and the tag joined in one copy. The inputs are copied
    // inside settle's operation, so that a copy that throws (an allocation that fails) fails the
    // envelope instead of throwing into C++ (ruling R2); a secret's copy joins the list settle
    // zeroes.
    webcpp_crypto_gcm_import__deps: ['$webcppCrypto'],
    webcpp_crypto_gcm_import: (key, key_size) => {
        const wipe = [];
        return webcppCrypto.settle(() => {
            const key_bytes = webcppCrypto.copy(key, key_size);
            wipe.push(key_bytes);
            return webcppCrypto.subtle().importKey('raw', key_bytes, { name: 'AES-GCM' }, false,
                ['encrypt', 'decrypt']);
        }, wipe);
    },
    webcpp_crypto_gcm_seal__deps: ['$webcppCrypto'],
    webcpp_crypto_gcm_seal: (key, nonce, nonce_size, associated_data, associated_data_size,
        data, data_size) => {
        const wipe = [];
        return webcppCrypto.settle(() => {
            const parameters = webcppCrypto.gcm(nonce, nonce_size, associated_data,
                associated_data_size);
            const plaintext = webcppCrypto.copy(data, data_size);
            wipe.push(plaintext);
            return webcppCrypto.subtle().encrypt(parameters, webcppCrypto.key(key), plaintext);
        }, wipe);
    },
    webcpp_crypto_gcm_open__deps: ['$webcppCrypto'],
    webcpp_crypto_gcm_open: (key, nonce, nonce_size, associated_data, associated_data_size,
        data, data_size, tag) => webcppCrypto.settle(() => {
        const parameters = webcppCrypto.gcm(nonce, nonce_size, associated_data,
            associated_data_size);
        const sealed = new Uint8Array(data_size + 16);
        sealed.set(webcppCrypto.memory(data, data_size));
        sealed.set(webcppCrypto.memory(tag, 16), data_size);
        return webcppCrypto.subtle().decrypt(parameters, webcppCrypto.key(key), sealed);
    }, []),

    // A private key from its PKCS#8 (design D6), of the kind private_kinds names, imported
    // non-extractable; the DER's copy, which holds the secret, is zeroed when the import settles.
    webcpp_crypto_import_pkcs8__deps: ['$webcppCrypto'],
    webcpp_crypto_import_pkcs8: (kind, der, der_size) => {
        const wipe = [];
        return webcppCrypto.settle(() => {
            const chosen = webcppCrypto.private_kinds[kind];
            const der_bytes = webcppCrypto.copy(der, der_size);
            wipe.push(der_bytes);
            if (chosen === undefined) {
                throw new TypeError('no private key of this kind');
            }
            return webcppCrypto.subtle().importKey('pkcs8', der_bytes, chosen.algorithm, false,
                chosen.usages);
        }, wipe);
    },

    // Ed25519 (design D2): a key pair WebCrypto draws, its private key non-extractable, with its
    // public key's raw bytes read once (the envelope holds both); a signature of the message; a
    // verification of a raw public key, imported once and cached (R8), whose envelope holds one
    // byte, 1 for a signature that verifies.
    webcpp_crypto_ed25519_generate__deps: ['$webcppCrypto'],
    webcpp_crypto_ed25519_generate: () => webcppCrypto.settle(() => webcppCrypto.subtle()
        .generateKey({ name: 'Ed25519' }, false, ['sign', 'verify'])
        .then((pair) => webcppCrypto.subtle().exportKey('raw', pair.publicKey)
            .then((public_bytes) => ({ key: pair.privateKey, bytes: public_bytes }))), []),
    webcpp_crypto_ed25519_sign__deps: ['$webcppCrypto'],
    webcpp_crypto_ed25519_sign: (key, message, message_size) => webcppCrypto.settle(() =>
        webcppCrypto.subtle().sign({ name: 'Ed25519' }, webcppCrypto.key(key),
            webcppCrypto.copy(message, message_size)), []),
    webcpp_crypto_ed25519_verify__deps: ['$webcppCrypto'],
    webcpp_crypto_ed25519_verify: (public_key, message, message_size, signature) =>
        webcppCrypto.settle(() => {
            const algorithm = { name: 'Ed25519' };
            const public_bytes = webcppCrypto.copy(public_key, 32);
            const message_bytes = webcppCrypto.copy(message, message_size);
            const signature_bytes = webcppCrypto.copy(signature, 64);
            return webcppCrypto.public_key(algorithm, public_bytes, ['verify'])
                .then((key) => webcppCrypto.subtle().verify(algorithm, key, signature_bytes,
                    message_bytes));
        }, []),

    // X25519 (design D2): a key pair WebCrypto draws, its private key non-extractable, with its
    // public key's raw bytes read once (the envelope holds both); an agreement, deriveBits of 256
    // bits with the peer's raw public key, imported once and cached (R8), whose envelope holds the
    // shared secret, zeroed when it is released. The private key is taken at the call, so that a
    // key pair destroyed while the peer's key is imported changes nothing; WebCrypto refuses an
    // all-zero result with an OperationError.
    webcpp_crypto_x25519_generate__deps: ['$webcppCrypto'],
    webcpp_crypto_x25519_generate: () => webcppCrypto.settle(() => webcppCrypto.subtle()
        .generateKey({ name: 'X25519' }, false, ['deriveBits'])
        .then((pair) => webcppCrypto.subtle().exportKey('raw', pair.publicKey)
            .then((public_bytes) => ({ key: pair.privateKey, bytes: public_bytes }))), []),
    webcpp_crypto_x25519_agree__deps: ['$webcppCrypto'],
    webcpp_crypto_x25519_agree: (key, peer_public_key) => webcppCrypto.settle(() => {
        const algorithm = { name: 'X25519' };
        const private_key = webcppCrypto.key(key);
        const peer_bytes = webcppCrypto.copy(peer_public_key, 32);
        return webcppCrypto.public_key(algorithm, peer_bytes, [])
            .then((peer) => webcppCrypto.subtle().deriveBits({ name: 'X25519', public: peer },
                private_key, 256));
    }, []),

    // P-256 (design D2, R9): a scalar's PKCS#8 imported twice, non-extractable, as an ECDSA key
    // for sign and as an ECDH key for deriveBits, since WebCrypto binds a key to one algorithm;
    // the table keeps both under one handle, {ecdsa, ecdh}, which one deletion empties, and the
    // DER's copy is zeroed when both imports settled. A signature of the message with SHA-256, r
    // then s; a verification of a raw public point, imported once and cached (R8), whose
    // envelope holds one byte, 1 for a signature that verifies; an agreement, deriveBits of 256
    // bits, the shared point's x, with the peer's raw point, imported once and cached, the
    // private key taken at the call, before the peer's import settles, so that a key pair
    // destroyed in flight still agrees (browser_p256's destroyed_in_flight_agree).
    webcpp_crypto_p256_import__deps: ['$webcppCrypto'],
    webcpp_crypto_p256_import: (der, der_size) => {
        const wipe = [];
        return webcppCrypto.settle(() => {
            const der_bytes = webcppCrypto.copy(der, der_size);
            wipe.push(der_bytes);
            const subtle = webcppCrypto.subtle();
            return Promise.all([
                subtle.importKey('pkcs8', der_bytes, webcppCrypto.p256_ecdsa, false, ['sign']),
                subtle.importKey('pkcs8', der_bytes, webcppCrypto.p256_ecdh, false,
                    ['deriveBits']),
            ]).then(([ecdsa, ecdh]) => ({ key: { ecdsa, ecdh } }));
        }, wipe);
    },
    webcpp_crypto_p256_sign__deps: ['$webcppCrypto'],
    webcpp_crypto_p256_sign: (key, message, message_size) => webcppCrypto.settle(() =>
        webcppCrypto.subtle().sign({ name: 'ECDSA', hash: 'SHA-256' },
            webcppCrypto.key(key).ecdsa, webcppCrypto.copy(message, message_size)), []),
    webcpp_crypto_p256_verify__deps: ['$webcppCrypto'],
    webcpp_crypto_p256_verify: (public_key, message, message_size, signature) =>
        webcppCrypto.settle(() => {
            const public_bytes = webcppCrypto.copy(public_key, 65);
            const message_bytes = webcppCrypto.copy(message, message_size);
            const signature_bytes = webcppCrypto.copy(signature, 64);
            return webcppCrypto.public_key(webcppCrypto.p256_ecdsa, public_bytes, ['verify'])
                .then((key) => webcppCrypto.subtle().verify({ name: 'ECDSA', hash: 'SHA-256' },
                    key, signature_bytes, message_bytes));
        }, []),
    webcpp_crypto_p256_agree__deps: ['$webcppCrypto'],
    webcpp_crypto_p256_agree: (key, peer_public_key) => webcppCrypto.settle(() => {
        const private_key = webcppCrypto.key(key).ecdh;
        const peer_bytes = webcppCrypto.copy(peer_public_key, 65);
        return webcppCrypto.public_key(webcppCrypto.p256_ecdh, peer_bytes, [])
            .then((peer) => webcppCrypto.subtle().deriveBits({ name: 'ECDH', public: peer },
                private_key, 256));
    }, []),
});
