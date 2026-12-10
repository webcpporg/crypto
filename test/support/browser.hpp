// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The helpers of the browser tests, on Emscripten: the test's own operation `echo`, started through
// webcrypto.js's settle (a promise that fulfils after a timer, rejects, throws synchronously, or
// calls crypto.subtle), the value of a settled envelope, the sizes of webcrypto.js's tables, a
// stand-in key, crypto.subtle hidden, webcrypto.js's count of the operations it started, which a
// refusal must leave unchanged (Review Focus 1), its copy of memory made to throw, the key and the
// plaintext WebCrypto took, remembered to see them zeroed, Chrome's refusal of 192-bit AES keys, a
// runtime's refusal of Ed25519, X25519, ECDSA or ECDH, the last key's attributes (a P-256 key
// pair's two keys among them), the count of the public keys verification and agreement keep
// imported and of the raw imports webcrypto.js makes, a runtime that checks Ed25519 points at
// importKey, a runtime whose deriveBits gives zeros without refusing, node's refusal of short
// AES-GCM nonces, and whether the runtime is node, imports 192-bit AES keys and seals an AES-GCM
// nonce's size.

#ifndef WEBCPP_TEST_CRYPTO_SUPPORT_BROWSER_HPP
#define WEBCPP_TEST_CRYPTO_SUPPORT_BROWSER_HPP

#ifndef __EMSCRIPTEN__
#error "support/browser.hpp is for the browser tests, on Emscripten only"
#endif

#include <webcpp/crypto/detail/browser/suspension.hpp>
#include <webcpp/crypto/error.hpp>

#include <boost/system/errc.hpp>
#include <boost/system/error_code.hpp>

#include <emscripten/em_js.h>

#include <cstddef>
#include <cstdint>
#include <optional>

// The tests reach webcrypto.js's table, $webcppCrypto, by naming it a dependency of their own
// JavaScript.
EM_JS_DEPS(webcpp_crypto_test_browser, "$webcppCrypto");

// clang-format off
// Starts the test's own operation through webcrypto.js's settle and returns its pending promise's
// handle: by mode, 0 fulfils after milliseconds with value's four bytes (little-endian), the
// Uint8Array kept as the last fulfilled value (webcpp_crypto_test_last_zeroed) and counted
// (webcpp_crypto_test_echoes), 1
// rejects after milliseconds with an OperationError, 2 throws synchronously, 3 calls
// crypto.subtle's digest through webcrypto.js's subtle(), which throws where it is hidden. Three
// modes stand for a defect of webcrypto.js the waits survive: 4 puts a raw promise that rejects
// after milliseconds in the pending table, bypassing settle; 5 fulfils with a value the envelope
// cannot convert (bytes a BigInt), so that settle's own promise rejects; 6 returns a handle the
// pending table does not hold; 7 fulfils as 0 does, the value given as {bytes}, an operation's
// object result; 8 fulfils with 1 where the runtime's own crypto.subtle (never webcrypto.js's
// subtle(), which a test may wrap) imports a 24-byte AES-GCM key, 0 where it refuses; 9 fulfils
// with 0 where the runtime's own crypto.subtle seals with AES-128-GCM under a nonce of value bytes,
// else with the number of the error it refuses it with: 1 OperationError, 2 NotSupportedError,
// 3 DataError, 4 InvalidAccessError, -1 another.
EM_JS(int, webcpp_crypto_test_echo, (int value, int mode, int milliseconds), {
    if (mode === 4) {
        const handle = webcppCrypto.handle();
        webcppCrypto.pending.set(handle, new Promise((resolve, reject) => {
            setTimeout(() => reject(new TypeError("raw rejection")), milliseconds);
        }));
        return handle;
    }
    if (mode === 6) {
        return webcppCrypto.handle();
    }
    const four = (value) => new Uint8Array(new Int32Array([value]).buffer);
    return webcppCrypto.settle(() => {
        if (mode === 9) {
            const engine = globalThis.crypto.subtle;
            const errors = ["", "OperationError", "NotSupportedError", "DataError",
                            "InvalidAccessError"];
            return engine
                .importKey("raw", new Uint8Array(16), {name: "AES-GCM"}, false, ["encrypt"])
                .then((key) => engine
                    .encrypt({name: "AES-GCM", iv: new Uint8Array(value)}, key, new Uint8Array(1))
                    .then(() => four(0), (error) => four(errors.indexOf(error.name))));
        }
        if (mode === 8) {
            return globalThis.crypto.subtle
                .importKey("raw", new Uint8Array(24), {name: "AES-GCM"}, false, ["encrypt"])
                .then(() => four(1), () => four(0));
        }
        if (mode === 5) {
            return new Promise((resolve) => setTimeout(() => resolve({bytes: 1n}), milliseconds));
        }
        if (mode === 2) {
            throw new TypeError("echo threw");
        }
        if (mode === 3) {
            return webcppCrypto.subtle().digest("SHA-256", new Uint8Array(1));
        }
        return new Promise((resolve, reject) => {
            setTimeout(() => {
                if (mode === 1) {
                    reject(new DOMException("echo rejected", "OperationError"));
                } else {
                    globalThis.__webcppCryptoLastValue =
                        new Uint8Array(new Uint32Array([value >>> 0]).buffer);
                    globalThis.__webcppCryptoEchoes = (globalThis.__webcppCryptoEchoes | 0) + 1;
                    resolve(mode === 7 ? {bytes: globalThis.__webcppCryptoLastValue}
                                       : globalThis.__webcppCryptoLastValue);
                }
            }, milliseconds);
        });
    }, []);
});

// The value of the settled envelope handle, its four bytes little-endian, which it releases, or -1
// where there is none or it failed.
EM_JS(int, webcpp_crypto_test_envelope_value, (int handle), {
    const settled = webcppCrypto.envelopes.get(handle >>> 0);
    webcppCrypto.envelopes.delete(handle >>> 0);
    if (settled === undefined || !settled.ok || !settled.bytes || settled.bytes.length !== 4) {
        return -1;
    }
    return new DataView(settled.bytes.buffer, settled.bytes.byteOffset, 4).getInt32(0, true);
});

// Whether every byte of the last value mode 0 or 7 fulfilled with is zero, which webcrypto.js
// does when it releases or drops the envelope that holds it: 1, 0 where one is not, -1 where there
// is none.
EM_JS(int, webcpp_crypto_test_last_zeroed, (), {
    const last = globalThis.__webcppCryptoLastValue;
    if (last === undefined) {
        return -1;
    }
    return last.every((byte) => byte === 0) ? 1 : 0;
});

// How many values modes 0 and 7 fulfilled with so far.
EM_JS(int, webcpp_crypto_test_echoes, (), { return globalThis.__webcppCryptoEchoes | 0; });

// How many entries each table of webcrypto.js holds: 0 keys, 1 pending promises, 2 envelopes,
// 3 abandoned envelopes, 4 the promises a wait took that have not settled.
EM_JS(int, webcpp_crypto_test_held, (int table), {
    return [webcppCrypto.keys, webcppCrypto.pending, webcppCrypto.envelopes,
            webcppCrypto.abandoned, webcppCrypto.settling][table].size;
});

// Makes one of webcrypto.js's own glue calls throw a RangeError once, as an allocation could
// (final review A, M4): 1 the handle's draw in settle, 2 the pending table's set in settle,
// 3 Emval.toHandle in the asynchronous wait's promise, 4 HEAPU8.set in an envelope's copy, 5 the
// envelope table's set in store (fix-wave re-review, m1). The function is restored at its first
// call.
EM_JS(void, webcpp_crypto_test_glue_fault, (int which), {
    const once = (object, name) => {
        const own = Object.prototype.hasOwnProperty.call(object, name);
        const original = object[name];
        object[name] = function() {
            if (own) {
                object[name] = original;
            } else {
                delete object[name];
            }
            throw new RangeError("the glue's allocation failed (test)");
        };
    };
    if (which === 1) {
        once(webcppCrypto, "handle");
    } else if (which === 2) {
        once(webcppCrypto.pending, "set");
    } else if (which === 3) {
        once(Emval, "toHandle");
    } else if (which === 4) {
        once(HEAPU8, "set");
    } else if (which === 5) {
        once(webcppCrypto.envelopes, "set");
    }
});

// Sets the next handle webcrypto.js gives, unsigned.
EM_JS(void, webcpp_crypto_test_set_next_handle, (int handle), {
    webcppCrypto.next = handle >>> 0;
});

// Keeps a stand-in for a CryptoKey in the key table and returns its handle.
EM_JS(int, webcpp_crypto_test_keep_key, (), {
    return webcppCrypto.keep({});
});

// Hides crypto.subtle (hidden 1: globalThis.crypto undefined; hidden 2: a globalThis.crypto whose
// getter throws; hidden 3: an insecure context's crypto, getRandomValues alone, its draws
// counted) or restores it (hidden 0).
EM_JS(void, webcpp_crypto_test_hide_subtle, (int hidden), {
    if (hidden) {
        globalThis.__webcppCryptoSaved = Object.getOwnPropertyDescriptor(globalThis, "crypto");
        if (hidden === 3) {
            const original = globalThis.crypto;
            globalThis.__webcppCryptoDraws = 0;
            const insecure = {
                getRandomValues(array) {
                    globalThis.__webcppCryptoDraws += 1;
                    return original.getRandomValues(array);
                },
            };
            Object.defineProperty(globalThis, "crypto", {value: insecure, configurable: true});
        } else if (hidden === 2) {
            Object.defineProperty(globalThis, "crypto", {
                get() {
                    throw new Error("crypto is not available here");
                },
                configurable: true,
            });
        } else {
            Object.defineProperty(globalThis, "crypto", {value: undefined, configurable: true});
        }
    } else if (globalThis.__webcppCryptoSaved) {
        Object.defineProperty(globalThis, "crypto", globalThis.__webcppCryptoSaved);
    }
});

// How many times the insecure context's getRandomValues drew (webcpp_crypto_test_hide_subtle 3).
EM_JS(int, webcpp_crypto_test_draws, (), {
    return globalThis.__webcppCryptoDraws || 0;
});

// How many operations webcrypto.js's settle started, every WebCrypto call among them.
EM_JS(int, webcpp_crypto_test_calls, (), {
    return webcppCrypto.calls;
});
// Has webcrypto.js's copy of WebAssembly memory throw a RangeError, as an allocation that fails
// does (failing 1), or copy again (failing 0).
EM_JS(void, webcpp_crypto_test_fail_copies, (int failing), {
    if (failing) {
        globalThis.__webcppCryptoCopy = webcppCrypto.copy;
        webcppCrypto.copy = function() {
            throw new RangeError("copy failed");
        };
    } else if (globalThis.__webcppCryptoCopy) {
        webcppCrypto.copy = globalThis.__webcppCryptoCopy;
    }
});

// Has webcrypto.js's subtle() give a SubtleCrypto that remembers the Uint8Array of the key
// importKey took (raw, or a P-256 key pair's PKCS#8) and of the plaintext encrypt took, and a view
// of the buffer decrypt and deriveBits fulfil with, the one the envelope views (remembering 1),
// or the runtime's again (remembering 0).
EM_JS(void, webcpp_crypto_test_remember_inputs, (int remembering), {
    if (remembering) {
        const subtle = webcppCrypto.subtle;
        globalThis.__webcppCryptoSubtle = subtle;
        webcppCrypto.subtle = function() {
            const real = subtle();
            return {
                importKey: function(format, bytes, algorithm, extractable, usages) {
                    globalThis.__webcppCryptoImported = bytes;
                    return real.importKey(format, bytes, algorithm, extractable, usages);
                },
                encrypt: function(parameters, key, bytes) {
                    globalThis.__webcppCryptoEncrypted = bytes;
                    return real.encrypt(parameters, key, bytes);
                },
                decrypt: function(parameters, key, bytes) {
                    return real.decrypt(parameters, key, bytes).then((plain) => {
                        globalThis.__webcppCryptoDecrypted = new Uint8Array(plain);
                        return plain;
                    });
                },
                deriveBits: function(parameters, key, length) {
                    return real.deriveBits(parameters, key, length).then((bits) => {
                        globalThis.__webcppCryptoDerived = new Uint8Array(bits);
                        return bits;
                    });
                },
            };
        };
    } else if (globalThis.__webcppCryptoSubtle) {
        webcppCrypto.subtle = globalThis.__webcppCryptoSubtle;
    }
});

// Whether every byte of the remembered input or result is zero: which 0 the raw key, 1 the
// plaintext encrypt took, 2 the plaintext decrypt gave, 3 the bits deriveBits gave; 1, 0 where
// one is not, -1 where none was remembered.
EM_JS(int, webcpp_crypto_test_remembered_zeroed, (int which), {
    const remembered = [globalThis.__webcppCryptoImported, globalThis.__webcppCryptoEncrypted,
                        globalThis.__webcppCryptoDecrypted, globalThis.__webcppCryptoDerived][which];
    if (remembered === undefined) {
        return -1;
    }
    return remembered.every((byte) => byte === 0) ? 1 : 0;
});
// Has webcrypto.js's subtle() give a SubtleCrypto whose importKey rejects a 24-byte raw key with a
// NotSupportedError, as Chrome's does (refusing 1), or the runtime's again (refusing 0).
EM_JS(void, webcpp_crypto_test_refuse_aes192, (int refusing), {
    if (refusing) {
        const subtle = webcppCrypto.subtle;
        globalThis.__webcppCryptoUnrefused = subtle;
        webcppCrypto.subtle = function() {
            const real = subtle();
            return {
                importKey: function(format, bytes, algorithm, extractable, usages) {
                    if (bytes.length === 24) {
                        return Promise.reject(new DOMException("no 192-bit AES keys",
                                                               "NotSupportedError"));
                    }
                    return real.importKey(format, bytes, algorithm, extractable, usages);
                },
                encrypt: function(parameters, key, bytes) {
                    return real.encrypt(parameters, key, bytes);
                },
                decrypt: function(parameters, key, bytes) {
                    return real.decrypt(parameters, key, bytes);
                },
            };
        };
    } else if (globalThis.__webcppCryptoUnrefused) {
        webcppCrypto.subtle = globalThis.__webcppCryptoUnrefused;
    }
});
// Has the runtime's own crypto.subtle refuse, with an OperationError, an AES-GCM nonce of fewer
// than 12 bytes, as Node 26.7.0's (OpenSSL 3.5.7) does (refusing 1), or take what it took
// (refusing 0). It is the engine that refuses, so that the probe (mode 9 of the echo) sees it.
EM_JS(void, webcpp_crypto_test_refuse_short_nonces, (int refusing), {
    const engine = globalThis.crypto.subtle;
    for (const name of ["encrypt", "decrypt"]) {
        delete engine[name];
        if (refusing) {
            const real = engine[name];
            engine[name] = function(parameters, key, bytes) {
                if (parameters.name === "AES-GCM" && parameters.iv.byteLength < 12) {
                    return Promise.reject(new DOMException("a nonce of fewer than 12 bytes",
                                                           "OperationError"));
                }
                return real.call(engine, parameters, key, bytes);
            };
        }
    }
});
// Whether the key the table took last is an AES-GCM key of `bits` bits, non-extractable, for
// encrypt and decrypt alone: 1, 0 where it is not, -1 where the table holds no key.
EM_JS(int, webcpp_crypto_test_last_key_locked, (int bits), {
    const keys = Array.from(webcppCrypto.keys.values());
    if (keys.length === 0) {
        return -1;
    }
    const key = keys[keys.length - 1];
    const usages = Array.from(key.usages).sort();
    return key.extractable === false && key.algorithm.name === "AES-GCM" &&
                   key.algorithm.length === bits && usages.length === 2 &&
                   usages[0] === "decrypt" && usages[1] === "encrypt"
               ? 1
               : 0;
});
// The curve algorithms a test refuses or checks, by number: 0 Ed25519, 1 X25519, 2 ECDSA, 3 ECDH,
// each with the one usage of its private key.
EM_JS(void, webcpp_crypto_test_curves, (), {
    if (!globalThis.__webcppCryptoCurves) {
        globalThis.__webcppCryptoCurves = [
            { name: "Ed25519", usage: "sign" },
            { name: "X25519", usage: "deriveBits" },
            { name: "ECDSA", usage: "sign" },
            { name: "ECDH", usage: "deriveBits" },
        ];
    }
});
// Has webcrypto.js's subtle() give a SubtleCrypto whose every method rejects the curve `curve`
// names with a NotSupportedError, as a runtime without it does (refusing 1), or the runtime's again
// (refusing 0).
EM_JS(void, webcpp_crypto_test_refuse_curve, (int curve, int refusing), {
    const algorithm = globalThis.__webcppCryptoCurves[curve].name;
    const kept = "__webcppCryptoWith" + algorithm;
    if (refusing) {
        const subtle = webcppCrypto.subtle;
        globalThis[kept] = subtle;
        webcppCrypto.subtle = function() {
            const real = subtle();
            return new Proxy(real, {
                get(target, name) {
                    const method = target[name];
                    if (typeof method !== "function") {
                        return method;
                    }
                    return function(...parameters) {
                        const named = (parameter) => parameter === algorithm ||
                            (parameter !== null && typeof parameter === "object" &&
                             parameter.name === algorithm);
                        if (parameters.some(named)) {
                            return Promise.reject(new DOMException("no " + algorithm,
                                                                   "NotSupportedError"));
                        }
                        return method.apply(target, parameters);
                    };
                },
            });
        };
    } else if (globalThis[kept]) {
        webcppCrypto.subtle = globalThis[kept];
        delete globalThis[kept];
    }
});
// Has webcrypto.js's subtle() give a SubtleCrypto whose importKey refuses, with a DataError, a raw
// X25519 public key that is not canonical, its most significant bit set or its u at least
// 2^255 - 19, as Firefox refuses some (strict 1), or the runtime's again (strict 0).
EM_JS(void, webcpp_crypto_test_strict_x25519_import, (int strict), {
    if (strict) {
        const subtle = webcppCrypto.subtle;
        globalThis.__webcppCryptoLenient = subtle;
        webcppCrypto.subtle = function() {
            const real = subtle();
            return new Proxy(real, {
                get(target, name) {
                    const method = target[name];
                    if (typeof method !== "function") {
                        return method;
                    }
                    if (name !== "importKey") {
                        return method.bind(target);
                    }
                    return function(format, data, algorithm, ...rest) {
                        const bytes = new Uint8Array(data.buffer || data, data.byteOffset || 0,
                                                     data.byteLength);
                        const x25519 = algorithm === "X25519" ||
                                       (algorithm !== null && typeof algorithm === "object" &&
                                        algorithm.name === "X25519");
                        // u >= 2^255 - 19: bytes 1 to 30 all 0xff, byte 31 0x7f, byte 0 >= 0xed.
                        const top = bytes[31] === 0x7f && bytes.slice(1, 31).every(
                            (byte) => byte === 0xff) && bytes[0] >= 0xed;
                        if (format === "raw" && x25519 && ((bytes[31] & 0x80) !== 0 || top)) {
                            return Promise.reject(new DOMException("not canonical", "DataError"));
                        }
                        return method.call(target, format, data, algorithm, ...rest);
                    };
                },
            });
        };
    } else if (globalThis.__webcppCryptoLenient) {
        webcppCrypto.subtle = globalThis.__webcppCryptoLenient;
        delete globalThis.__webcppCryptoLenient;
    }
});

// Whether the key the table took last is a private key of the curve `curve` names,
// non-extractable, for its one usage alone: 1, 0 where it is not, -1 where the table holds no key.
EM_JS(int, webcpp_crypto_test_last_curve_locked, (int curve), {
    const expected = globalThis.__webcppCryptoCurves[curve];
    const keys = Array.from(webcppCrypto.keys.values());
    if (keys.length === 0) {
        return -1;
    }
    const key = keys[keys.length - 1];
    const usages = Array.from(key.usages);
    return key.extractable === false && key.type === "private" &&
                   key.algorithm.name === expected.name && usages.length === 1 &&
                   usages[0] === expected.usage
               ? 1
               : 0;
});
// Whether the entry the key table took last is a P-256 key pair's, {ecdsa, ecdh} (design R9): two
// private keys of P-256, non-extractable, ECDSA for sign alone and ECDH for deriveBits alone: 1, 0
// where it is not, -1 where the table holds no key.
EM_JS(int, webcpp_crypto_test_last_p256_locked, (), {
    const keys = Array.from(webcppCrypto.keys.values());
    if (keys.length === 0) {
        return -1;
    }
    const pair = keys[keys.length - 1];
    const locked = (key, name, usage) => key !== undefined && key.extractable === false &&
        key.type === "private" && key.algorithm.name === name &&
        key.algorithm.namedCurve === "P-256" && key.usages.length === 1 &&
        key.usages[0] === usage;
    return locked(pair.ecdsa, "ECDSA", "sign") && locked(pair.ecdh, "ECDH", "deriveBits") ? 1 : 0;
});
// Counts webcrypto.js's raw imports (importKey with format "raw": a cipher's key, a verification's
// public key) from now on (counting 1), through a Proxy over its subtle(), or stops counting and
// restores the runtime's (counting 0); webcpp_crypto_test_raw_imports reads the count.
EM_JS(void, webcpp_crypto_test_count_raw_imports, (int counting), {
    if (counting) {
        const subtle = webcppCrypto.subtle;
        globalThis.__webcppCryptoUncounted = subtle;
        globalThis.__webcppCryptoRawImports = 0;
        webcppCrypto.subtle = function() {
            const real = subtle();
            return new Proxy(real, {
                get(target, name) {
                    const method = target[name];
                    if (typeof method !== "function") {
                        return method;
                    }
                    return function(...parameters) {
                        if (name === "importKey" && parameters[0] === "raw") {
                            ++globalThis.__webcppCryptoRawImports;
                        }
                        return method.apply(target, parameters);
                    };
                },
            });
        };
    } else if (globalThis.__webcppCryptoUncounted) {
        webcppCrypto.subtle = globalThis.__webcppCryptoUncounted;
    }
});
EM_JS(int, webcpp_crypto_test_raw_imports, (), { return globalThis.__webcppCryptoRawImports | 0; });
// Has webcrypto.js's subtle() reject every raw Ed25519 import with a DataError, as a runtime that
// checks the point at importKey would for one off the curve (rejecting 1), or the runtime's again
// (rejecting 0).
EM_JS(void, webcpp_crypto_test_reject_ed25519_points, (int rejecting), {
    if (rejecting) {
        const subtle = webcppCrypto.subtle;
        globalThis.__webcppCryptoPointsAccepted = subtle;
        webcppCrypto.subtle = function() {
            const real = subtle();
            return new Proxy(real, {
                get(target, name) {
                    const method = target[name];
                    if (typeof method !== "function") {
                        return method;
                    }
                    return function(...parameters) {
                        const algorithm = parameters[2];
                        const ed25519 = algorithm === "Ed25519" ||
                                        (algorithm !== null && typeof algorithm === "object" &&
                                         algorithm.name === "Ed25519");
                        if (name === "importKey" && parameters[0] === "raw" && ed25519) {
                            return Promise.reject(new DOMException("not a point", "DataError"));
                        }
                        return method.apply(target, parameters);
                    };
                },
            });
        };
    } else if (globalThis.__webcppCryptoPointsAccepted) {
        webcppCrypto.subtle = globalThis.__webcppCryptoPointsAccepted;
    }
});
// Has webcrypto.js's subtle() give a SubtleCrypto whose deriveBits resolves to as many zero bytes
// as it was asked for, never refusing, as a runtime that does not check an agreement's result
// would (zeroing 1), or the runtime's again (zeroing 0).
EM_JS(void, webcpp_crypto_test_zero_derived_bits, (int zeroing), {
    if (zeroing) {
        const subtle = webcppCrypto.subtle;
        globalThis.__webcppCryptoDerivedBits = subtle;
        webcppCrypto.subtle = function() {
            const real = subtle();
            return new Proxy(real, {
                get(target, name) {
                    const method = target[name];
                    if (typeof method !== "function") {
                        return method;
                    }
                    if (name === "deriveBits") {
                        return function(algorithm, key, length) {
                            return Promise.resolve(new ArrayBuffer(length / 8));
                        };
                    }
                    return method.bind(target);
                },
            });
        };
    } else if (globalThis.__webcppCryptoDerivedBits) {
        webcppCrypto.subtle = globalThis.__webcppCryptoDerivedBits;
        delete globalThis.__webcppCryptoDerivedBits;
    }
});
// Whether the program runs on node (1) rather than in a browser (0).
EM_JS(int, webcpp_crypto_test_on_node, (), {
    return typeof process === "object" && process.versions !== undefined &&
                   process.versions.node !== undefined
               ? 1
               : 0;
});
// How many public keys webcrypto.js's verification keeps imported.
EM_JS(int, webcpp_crypto_test_publics, (), { return webcppCrypto.publics.size; });
// clang-format on

namespace webcpp::test::crypto_browser {

namespace crypto = webcpp::crypto;

/** How the test's operation settles. */
enum class echo_mode : unsigned char {
    /** Fulfils with the value after the timer. */
    fulfil = 0,
    /** Rejects with an `OperationError` after the timer. */
    reject = 1,
    /** Throws synchronously. */
    throw_now = 2,
    /** Calls `crypto.subtle`, which throws where it is hidden. */
    subtle = 3,
    /** A raw promise that rejects, in the pending table without settle. */
    raw_reject = 4,
    /** Fulfils with a value the envelope cannot convert: settle's promise rejects. */
    unconvertible = 5,
    /** A handle the pending table does not hold. */
    unknown = 6,
    /** Fulfils as `fulfil` does, the value given as an object's bytes, {bytes}. */
    object_bytes = 7,
    /** Fulfils with 1 where the runtime's own WebCrypto imports a 192-bit AES key, else 0. */
    aes192_probe = 8,
    /** Fulfils with how the runtime's own WebCrypto refuses an AES-GCM nonce of value bytes. */
    gcm_nonce_probe = 9,
};

/** The test's operation, started by webcrypto.js's settle, by its pending promise's handle. */
inline std::uint32_t echo(int value, echo_mode mode = echo_mode::fulfil, int milliseconds = 10) {
    return static_cast<std::uint32_t>(
        webcpp_crypto_test_echo(value, static_cast<int>(mode), milliseconds));
}

/** A pending promise that fulfils after `milliseconds` with `value`, by its handle. */
inline std::uint32_t timer_promise(int value, int milliseconds = 10) {
    return echo(value, echo_mode::fulfil, milliseconds);
}

/**
 Whether webcrypto.js zeroed the bytes of the last value `echo_mode::fulfil` or
 `echo_mode::object_bytes` fulfilled with, when it released or dropped their envelope; false where
 there is none.
*/
inline bool last_value_zeroed() {
    return webcpp_crypto_test_last_zeroed() == 1;
}

/** How many values the echo's modes 0 and 7 fulfilled with so far. */
inline int echoes() {
    return webcpp_crypto_test_echoes();
}

/** webcrypto.js's tables. */
enum class table : unsigned char {
    /** The keys. */
    keys = 0,
    /** The pending promises. */
    pending = 1,
    /** The settled envelopes. */
    envelopes = 2,
    /** The envelopes of cancelled waits, dropped when they settle. */
    abandoned = 3,
    /** The promises a wait took that have not settled. */
    settling = 4,
};

/** How many entries `which` holds. */
inline int held(table which) {
    return webcpp_crypto_test_held(static_cast<int>(which));
}

/** A glue call of webcrypto.js that `glue_fault` makes throw once. */
enum class glue : unsigned char {
    /** settle's draw of a handle. */
    handle = 1,
    /** settle's set of the pending table. */
    pending_set = 2,
    /** The asynchronous wait's Emval.toHandle. */
    to_handle = 3,
    /** An envelope's copy into HEAPU8. */
    heap_set = 4,
    /** store's set of the envelope table, once the promise settled. */
    envelope_set = 5,
};

/** Makes `which` throw a RangeError once, as an allocation of the glue could. */
inline void glue_fault(glue which) {
    webcpp_crypto_test_glue_fault(static_cast<int>(which));
}

/** Sets the next handle webcrypto.js gives. */
inline void set_next_handle(std::uint32_t handle) {
    webcpp_crypto_test_set_next_handle(static_cast<int>(handle));
}

/** A stand-in key kept in the key table, by its handle. */
inline std::uint32_t keep_key() {
    return static_cast<std::uint32_t>(webcpp_crypto_test_keep_key());
}

/** Hides `crypto.subtle` (true) or restores it (false). */
inline void hide_subtle(bool hidden) {
    webcpp_crypto_test_hide_subtle(hidden ? 1 : 0);
}

/** Has globalThis.crypto's getter throw, as a page's own code may make it, until
 * hide_subtle(false). */
inline void throw_at_crypto() {
    webcpp_crypto_test_hide_subtle(2);
}

/** Leaves an insecure context's crypto, getRandomValues without subtle, its draws counted, until
 * hide_subtle(false). */
inline void insecure_context() {
    webcpp_crypto_test_hide_subtle(3);
}

/** How many times the insecure context's getRandomValues drew. */
inline int draws() {
    return webcpp_crypto_test_draws();
}

/** Has WebCrypto refuse a non-canonical raw X25519 public key at import, as Firefox refuses
 * some (true), or import it again (false). */
inline void strict_x25519_import(bool strict) {
    webcpp_crypto_test_strict_x25519_import(strict ? 1 : 0);
}

/** The value of the settled envelope `handle`, or -1. */
inline int envelope_value(std::uint32_t handle) {
    return webcpp_crypto_test_envelope_value(static_cast<int>(handle));
}

/**
 Whether this runtime's own WebCrypto imports 192-bit AES keys (node does, Chrome does not), asked
 of `crypto.subtle` itself, never through crypto's code or a test's refusal: where it does, every
 192-bit test must pass, and only where it does not may one be `not_supported`. One operation of
 webcrypto.js's settle, counted by `calls()`.
*/
inline bool runtime_imports_aes192() {
    return envelope_value(
               webcpp::crypto::detail::browser::wait(echo(0, echo_mode::aes192_probe))) == 1;
}

/** What crypto's AES-GCM gives for a nonce whose size the runtime's WebCrypto refuses. */
struct gcm_nonce_refusal {
    /** `seal`'s error. */
    boost::system::error_code seal;
    /** `open`'s error. */
    boost::system::error_code open;
};

/**
 What crypto's AES-GCM gives for a nonce of `size` bytes, 1 to 128, where this runtime's own
 WebCrypto refuses that size (Node 26.7.0 refuses fewer than 12 bytes with an `OperationError`),
 asked of `crypto.subtle` itself, never through crypto's code: design D8's mapping of the error the
 runtime refused it with. Only where it is not empty may a seal or an open fail for its nonce's
 size. One operation of webcrypto.js's settle, counted by `calls()`.

 @param size The nonce's size.
 @return The errors; nothing where the runtime seals the size, where it fails with an error the
 mapping does not name, and for 12 and 16 bytes, which every runtime must take.
*/
inline std::optional<gcm_nonce_refusal> refused_gcm_nonce(std::size_t size) {
    if (size == 12 || size == 16) {
        return std::nullopt;
    }
    auto const not_supported = make_error_code(boost::system::errc::not_supported);
    switch (envelope_value(webcpp::crypto::detail::browser::wait(
        echo(static_cast<int>(size), echo_mode::gcm_nonce_probe)))) {
        case 1:
            return gcm_nonce_refusal{
                .seal = crypto::error::backend_failure,
                .open = crypto::error::authentication_failed,
            };
        case 2: return gcm_nonce_refusal{.seal = not_supported, .open = not_supported};
        case 3:
        case 4:
            return gcm_nonce_refusal{
                .seal = crypto::error::invalid_input_size,
                .open = crypto::error::invalid_input_size,
            };
        default: return std::nullopt;
    }
}

/** Has the runtime refuse AES-GCM nonces under 12 bytes, as Node 26.7.0 does (true). */
inline void refuse_short_nonces(bool refusing) {
    webcpp_crypto_test_refuse_short_nonces(refusing ? 1 : 0);
}

/** Whether the program runs on node, whose WebCrypto has 192-bit AES keys, not in a browser. */
inline bool on_node() {
    return webcpp_crypto_test_on_node() == 1;
}

/** How many operations webcrypto.js's settle started, every WebCrypto call among them. */
inline int calls() {
    return webcpp_crypto_test_calls();
}

/** Has webcrypto.js's copy of WebAssembly memory throw (true), or copy again (false). */
inline void fail_copies(bool failing) {
    webcpp_crypto_test_fail_copies(failing ? 1 : 0);
}

/** The input of WebCrypto a test remembers. */
enum class input : unsigned char {
    /** The key `importKey` took: raw, or a P-256 key pair's PKCS#8. */
    raw_key = 0,
    /** The plaintext `encrypt` took. */
    plaintext = 1,
    /** The plaintext `decrypt` gave, which the envelope views (final review B, m8). */
    decrypted = 2,
    /** The shared secret `deriveBits` gave, which the envelope views. */
    derived = 3,
};

/** Has WebCrypto's inputs remembered (true), or no more (false). */
inline void remember_inputs(bool remembering) {
    webcpp_crypto_test_remember_inputs(remembering ? 1 : 0);
}

/** 1 where every byte of the remembered `which` is zero, 0 where one is not, -1 where none is. */
inline int remembered_zeroed(input which) {
    return webcpp_crypto_test_remembered_zeroed(static_cast<int>(which));
}

/** Has WebCrypto refuse 192-bit AES keys with `NotSupportedError`, as Chrome does (true). */
inline void refuse_aes192(bool refusing) {
    webcpp_crypto_test_refuse_aes192(refusing ? 1 : 0);
}

/**
 1 where the key the table took last is an AES-GCM key of `bits` bits, non-extractable, for
 encrypt and decrypt alone; 0 where it is not; -1 where the table holds no key.
*/
inline int last_key_locked(int bits) {
    return webcpp_crypto_test_last_key_locked(bits);
}

/** Counts webcrypto.js's raw imports from zero (true), or stops counting (false). */
inline void count_raw_imports(bool counting) {
    webcpp_crypto_test_count_raw_imports(counting ? 1 : 0);
}

/** How many raw imports webcrypto.js made since `count_raw_imports(true)`. */
inline int raw_imports() {
    return webcpp_crypto_test_raw_imports();
}

/** Has WebCrypto reject raw Ed25519 public keys with `DataError`, as a validating runtime (true).
 */
inline void reject_ed25519_points(bool rejecting) {
    webcpp_crypto_test_reject_ed25519_points(rejecting ? 1 : 0);
}

/**
 Has WebCrypto's deriveBits resolve to zero bytes without refusing (true), as a runtime that does
 not check an agreement's result would, or the runtime's again (false).
*/
inline void zero_derived_bits(bool zeroing) {
    webcpp_crypto_test_zero_derived_bits(zeroing ? 1 : 0);
}

/** The curves `refuse_curve` and `last_curve_locked` name. */
enum class curve : int {
    /** Ed25519, whose private key signs. */
    ed25519 = 0,
    /** X25519, whose private key derives bits. */
    x25519 = 1,
    /** P-256's ECDSA, whose private key signs. */
    ecdsa = 2,
    /** P-256's ECDH, whose private key derives bits. */
    ecdh = 3,
};

/** Has WebCrypto refuse `refused` with `NotSupportedError`, as a runtime without it does (true). */
inline void refuse_curve(curve refused, bool refusing) {
    webcpp_crypto_test_curves();
    webcpp_crypto_test_refuse_curve(static_cast<int>(refused), refusing ? 1 : 0);
}

/** Has WebCrypto refuse Ed25519 with `NotSupportedError`, as a runtime without it does (true). */
inline void refuse_ed25519(bool refusing) {
    refuse_curve(curve::ed25519, refusing);
}

/**
 1 where the key the table took last is a private key of `checked`, non-extractable, for its one
 usage alone (Ed25519's sign, X25519's deriveBits); 0 where it is not; -1 where the table holds no
 key.
*/
inline int last_curve_locked(curve checked) {
    webcpp_crypto_test_curves();
    return webcpp_crypto_test_last_curve_locked(static_cast<int>(checked));
}

/**
 1 where the key the table took last is an Ed25519 private key, non-extractable, for sign alone; 0
 where it is not; -1 where the table holds no key.
*/
inline int last_ed25519_locked() {
    return last_curve_locked(curve::ed25519);
}

/**
 1 where the entry the table took last is a P-256 key pair's two private keys, non-extractable,
 ECDSA for sign alone and ECDH for deriveBits alone (design R9); 0 where it is not; -1 where the
 table holds no key.
*/
inline int last_p256_locked() {
    return webcpp_crypto_test_last_p256_locked();
}

/** How many public keys webcrypto.js's verification keeps imported (design R8). */
inline int publics() {
    return webcpp_crypto_test_publics();
}

}  // namespace webcpp::test::crypto_browser

#endif
