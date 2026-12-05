// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The helpers of the browser tests, on Emscripten: a pending promise of webcrypto.js's table that
// fulfils after a timer, the value of a settled envelope, and the count of WebCrypto calls the
// tests' own JavaScript keeps, which a refusal must leave unchanged (Review Focus 1).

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
// Registers a promise that fulfils after milliseconds with the envelope {ok: true, value} and
// returns its handle.
EM_JS(int, webcpp_crypto_test_timer_promise, (int value, int milliseconds), {
    return webcppCrypto.track(new Promise((resolve) => {
        setTimeout(() => resolve({ok: true, value, name: ""}), milliseconds);
    }));
});

// The value of the settled envelope handle, which it takes out of the table, or -1 where there is
// none or it failed.
EM_JS(int, webcpp_crypto_test_envelope_value, (int handle), {
    const envelope = webcppCrypto.envelopes.get(handle);
    webcppCrypto.envelopes.delete(handle);
    return envelope !== undefined && envelope.ok ? envelope.value : -1;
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

/** A pending promise that fulfils after `milliseconds` with `value`, by its handle. */
inline std::uint32_t timer_promise(int value, int milliseconds = 10) {
    return static_cast<std::uint32_t>(webcpp_crypto_test_timer_promise(value, milliseconds));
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
