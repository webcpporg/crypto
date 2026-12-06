// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The faults of the browser's error tests, on Emscripten (design D8): webcrypto.js's subtle()
// made to give a SubtleCrypto one of whose methods fails, by a rejection or a synchronous throw,
// with an error of a name the table maps, counting that method's calls; and webcrypto.js's cache
// of imported public keys emptied, so that a verification's or an agreement's import runs again;
// and every settlement held back by a macrotask, so that a cancellation test reads its state first.

#ifndef WEBCPP_TEST_CRYPTO_SUPPORT_BROWSER_FAULTS_HPP
#define WEBCPP_TEST_CRYPTO_SUPPORT_BROWSER_FAULTS_HPP

#include "browser.hpp"

#include <emscripten/em_js.h>

namespace webcpp::test::crypto_browser {

/** The methods of SubtleCrypto a fault fails, by number. */
enum class subtle_method : int {
    import_key = 0,
    encrypt = 1,
    decrypt = 2,
    sign = 3,
    verify = 4,
    derive_bits = 5,
    generate_key = 6,
    export_key = 7,
};

/** The errors a fault gives, by number: the four names design D8 maps, and another. */
enum class fault_name : int {
    operation = 0,
    not_supported = 1,
    data = 2,
    invalid_access = 3,
    other = 4,
};

/** How a fault fails: a rejected promise, or a throw before the method returns. */
enum class fault_kind : int {
    rejects = 0,
    throws = 1,
};

}  // namespace webcpp::test::crypto_browser

// clang-format off
// Has webcrypto.js's subtle() give a SubtleCrypto whose method `method` (subtle_method) fails with
// an error named by `name` (fault_name: a DOMException of OperationError, NotSupportedError,
// DataError or InvalidAccessError, or a TypeError), rejecting (kind 0) or throwing synchronously
// (kind 1), every other method the runtime's own; method -1 restores the runtime's. Each call of
// the failing method is counted (webcpp_crypto_test_faulted).
EM_JS(void, webcpp_crypto_test_fault, (int method, int name, int kind), {
    if (globalThis.__webcppCryptoUnfaulted) {
        webcppCrypto.subtle = globalThis.__webcppCryptoUnfaulted;
        delete globalThis.__webcppCryptoUnfaulted;
    }
    globalThis.__webcppCryptoFaulted = 0;
    if (method < 0) {
        return;
    }
    const methods = ["importKey", "encrypt", "decrypt", "sign", "verify", "deriveBits",
                     "generateKey", "exportKey"];
    const names = ["OperationError", "NotSupportedError", "DataError", "InvalidAccessError"];
    const failing = methods[method];
    const error = () => name < names.length ? new DOMException("a test's fault", names[name])
                                            : new TypeError("a test's fault");
    const subtle = webcppCrypto.subtle;
    globalThis.__webcppCryptoUnfaulted = subtle;
    webcppCrypto.subtle = function() {
        const real = subtle();
        return new Proxy(real, {
            get(target, property) {
                const original = target[property];
                if (typeof original !== "function") {
                    return original;
                }
                if (property !== failing) {
                    return original.bind(target);
                }
                return function() {
                    ++globalThis.__webcppCryptoFaulted;
                    if (kind === 1) {
                        throw error();
                    }
                    return Promise.reject(error());
                };
            },
        });
    };
});
// Has webcrypto.js's subtle() give a SubtleCrypto every method of which holds its promise's
// settlement back, with the runtime's value or reason, until webcpp_crypto_test_release, after
// which every settlement goes through at once, so that a test reads a state before the settlement
// whatever microtasks the runtime runs in between; webcpp_crypto_test_fault(-1, ...) restores the
// runtime's.
EM_JS(void, webcpp_crypto_test_hold, (), {
    if (globalThis.__webcppCryptoUnfaulted) {
        webcppCrypto.subtle = globalThis.__webcppCryptoUnfaulted;
    }
    const subtle = webcppCrypto.subtle;
    globalThis.__webcppCryptoUnfaulted = subtle;
    const held = [];
    let released = false;
    globalThis.__webcppCryptoRelease = () => {
        released = true;
        for (const settle of held.splice(0)) {
            settle();
        }
    };
    const later = (settle) => new Promise((resolve, reject) => {
        const run = () => settle(resolve, reject);
        if (released) {
            run();
        } else {
            held.push(run);
        }
    });
    webcppCrypto.subtle = function() {
        const real = subtle();
        return new Proxy(real, {
            get(target, property) {
                const original = target[property];
                if (typeof original !== "function") {
                    return original;
                }
                return function(...parameters) {
                    return original.apply(target, parameters).then(
                        value => later(resolve => resolve(value)),
                        reason => later((resolve, reject) => reject(reason)));
                };
            },
        });
    };
});
// Lets every settlement webcpp_crypto_test_hold held back go through, and every later one.
EM_JS(void, webcpp_crypto_test_release, (), {
    if (globalThis.__webcppCryptoRelease) {
        globalThis.__webcppCryptoRelease();
    }
});
// How many calls the failing method of webcpp_crypto_test_fault took since it was set.
EM_JS(int, webcpp_crypto_test_faulted, (), { return globalThis.__webcppCryptoFaulted | 0; });
// Empties webcrypto.js's cache of the public keys verification and agreement imported.
EM_JS(void, webcpp_crypto_test_forget_publics, (), { webcppCrypto.publics.clear(); });
// clang-format on

namespace webcpp::test::crypto_browser {

/** Fails `method` with `name`, as `kind` says, until `clear_fault`. */
inline void set_fault(subtle_method method, fault_name name, fault_kind kind) {
    webcpp_crypto_test_fault(static_cast<int>(method), static_cast<int>(name),
                             static_cast<int>(kind));
}

/** The runtime's own SubtleCrypto again. */
inline void clear_fault() {
    webcpp_crypto_test_fault(-1, 0, 0);
}

/** The failing method's calls since the fault was set. */
inline int faulted() {
    return webcpp_crypto_test_faulted();
}

/** Each promise of the runtime's SubtleCrypto held back until `release_settlements`. */
inline void hold_settlements() {
    webcpp_crypto_test_hold();
}

/** The settlements `hold_settlements` held back go through, and every later one. */
inline void release_settlements() {
    webcpp_crypto_test_release();
}

/** The cache of imported public keys emptied. */
inline void forget_publics() {
    webcpp_crypto_test_forget_publics();
}

}  // namespace webcpp::test::crypto_browser

#endif
