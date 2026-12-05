// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The helpers of the browser tests, on Emscripten: the test's own operation `echo`, started through
// webcrypto.js's settle (a promise that fulfils after a timer, rejects, throws synchronously, or
// calls crypto.subtle), the value of a settled envelope, the sizes of webcrypto.js's tables, a
// stand-in key, crypto.subtle hidden, and the count of WebCrypto calls the tests' own JavaScript
// keeps, which a refusal must leave unchanged (Review Focus 1).

#ifndef WEBCPP_TEST_CRYPTO_SUPPORT_BROWSER_HPP
#define WEBCPP_TEST_CRYPTO_SUPPORT_BROWSER_HPP

#ifndef __EMSCRIPTEN__
#error "support/browser.hpp is for the browser tests, on Emscripten only"
#endif

#include <emscripten/em_js.h>

#include <cstdint>

// The tests reach webcrypto.js's table, $webcppCrypto, by naming it a dependency of their own
// JavaScript.
EM_JS_DEPS(webcpp_crypto_test_browser, "$webcppCrypto");

// clang-format off
// Starts the test's own operation through webcrypto.js's settle and returns its pending promise's
// handle: by mode, 0 fulfils after milliseconds with value's four bytes (little-endian), 1
// rejects after milliseconds with an OperationError, 2 throws synchronously, 3 calls
// crypto.subtle's digest through webcrypto.js's subtle(), which throws where it is hidden. Three
// modes stand for a defect of webcrypto.js the waits survive: 4 puts a raw promise that rejects
// after milliseconds in the pending table, bypassing settle; 5 fulfils with a value the envelope
// cannot convert (bytes a BigInt), so that settle's own promise rejects; 6 returns a handle the
// pending table does not hold.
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
    return webcppCrypto.settle(() => {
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
                    resolve(new Uint8Array(new Uint32Array([value >>> 0]).buffer));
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

// How many entries each table of webcrypto.js holds: 0 keys, 1 pending promises, 2 envelopes,
// 3 abandoned envelopes.
EM_JS(int, webcpp_crypto_test_held, (int table), {
    return [webcppCrypto.keys, webcppCrypto.pending, webcppCrypto.envelopes,
            webcppCrypto.abandoned][table].size;
});

// Sets the next handle webcrypto.js gives, unsigned.
EM_JS(void, webcpp_crypto_test_set_next_handle, (int handle), {
    webcppCrypto.next = handle >>> 0;
});

// Keeps a stand-in for a CryptoKey in the key table and returns its handle.
EM_JS(int, webcpp_crypto_test_keep_key, (), {
    return webcppCrypto.keep({});
});

// Hides crypto.subtle (hidden 1) or restores it (hidden 0).
EM_JS(void, webcpp_crypto_test_hide_subtle, (int hidden), {
    if (hidden) {
        globalThis.__webcppCryptoSaved = Object.getOwnPropertyDescriptor(globalThis, "crypto");
        Object.defineProperty(globalThis, "crypto", {value: undefined, configurable: true});
    } else if (globalThis.__webcppCryptoSaved) {
        Object.defineProperty(globalThis, "crypto", globalThis.__webcppCryptoSaved);
    }
});

// The tests' count of the WebCrypto calls they made, and one more.
EM_JS(int, webcpp_crypto_test_calls, (), {
    return globalThis.__webcppCryptoTestCalls ?? 0;
});
EM_JS(void, webcpp_crypto_test_count_call, (), {
    globalThis.__webcppCryptoTestCalls = (globalThis.__webcppCryptoTestCalls ?? 0) + 1;
});
// clang-format on

namespace webcpp::test::crypto::browser {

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
};

/** How many entries `which` holds. */
inline int held(table which) {
    return webcpp_crypto_test_held(static_cast<int>(which));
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

/** The value of the settled envelope `handle`, or -1. */
inline int envelope_value(std::uint32_t handle) {
    return webcpp_crypto_test_envelope_value(static_cast<int>(handle));
}

/** The tests' count of WebCrypto calls. */
inline int calls() {
    return webcpp_crypto_test_calls();
}

/** Counts one WebCrypto call. */
inline void count_call() {
    webcpp_crypto_test_count_call();
}

}  // namespace webcpp::test::crypto::browser

#endif
