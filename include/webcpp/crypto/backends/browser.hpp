// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The backend `browser`: the browser's WebCrypto (`crypto.subtle`, the Web Cryptography API) on
 Emscripten, in a browser or node, by `/webcpp/crypto//browser`. Its keys are non-extractable
 `CryptoKey` objects held in the JavaScript table of `src/browser/webcrypto.js`, named in C++ by a
 handle and bound to the thread that made them; their secrets never leave WebCrypto
 (`exports_secret_keys_v` is false). It completes by itself: every operation is WebCrypto's
 promise, which a synchronous form waits for by suspending the WebAssembly stack (JSPI, or
 Asyncify) and an asynchronous form awaits through webcpp::asio's `browser::async_await`.

 It needs webcpp::asio, which `<webcpp/crypto.hpp>` does not bring: include this header beside
 `<webcpp/crypto/async.hpp>`.

 @see "The browser's backend", in the guide.
*/
#ifndef WEBCPP_CRYPTO_BACKENDS_BROWSER_HPP
#define WEBCPP_CRYPTO_BACKENDS_BROWSER_HPP

#ifndef __EMSCRIPTEN__
#error \
    "webcpp::crypto: backends::browser is WebCrypto in a browser or node, on Emscripten only; on this target use the family's default backend"
#elif !defined(WEBCPP_CRYPTO_HAS_BROWSER)
#error \
    "webcpp::crypto: the backend browser is used and not linked. In the program's Jamfile, add /webcpp/crypto//browser beside /webcpp/crypto//crypto. (without b2: define WEBCPP_CRYPTO_HAS_BROWSER=1 and link with --js-library src/browser/webcrypto.js, --js-library src/browser/suspension.js, -lembind, and -sJSPI or -sASYNCIFY)"
#else

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/config.hpp>
#include <webcpp/crypto/detail/asynchronous.hpp>
#include <webcpp/crypto/detail/browser/envelope.hpp>
#include <webcpp/crypto/detail/browser/suspension.hpp>
#include <webcpp/crypto/error.hpp>

#include <boost/system/result.hpp>

#include <atomic>
#include <cstdint>
#include <string_view>

extern "C" {
/** Deletes the key `key_handle` of webcrypto.js's table (webcrypto.js). */
void webcpp_crypto_key_delete(int key_handle) noexcept;
}

namespace webcpp::crypto::backends {

/** The browser's WebCrypto. @see "The browser's backend", in the guide. */
struct browser {
    /** The backend's name, which the examples print. */
    static constexpr std::string_view name = "browser";
};

}  // namespace webcpp::crypto::backends

namespace webcpp::crypto::detail {

/**
 A key of the browser backend: its handle in webcrypto.js's table, 0 for none, and the thread that
 made it, whose JavaScript realm holds the table (design D6). Each engine's state holds one.
*/
struct browser_key_state {
    /** The key's handle in the table of `thread`'s realm; 0 when the state holds no key. */
    std::uint32_t handle = 0;
    /** The thread that made the key (`browser::current_thread`). */
    std::uint32_t thread = 0;
};

namespace browser {

/**
 The calling thread, as the key table's realm: each pthread of a program built with pthreads is a
 JavaScript realm of its own, with its own table; without pthreads there is one.

 The identifier is drawn from a counter the first time a thread asks, and never given to another
 thread: a `pthread_t`, the address of the thread's structure, is reused by a thread made after
 one that was joined, which may run on another Worker, another realm (review 2 I1). Two threads
 that share a Worker have two identifiers, and each refuses the other's keys: the safe side.

 @return An identifier of the calling thread, never 0.
*/
[[nodiscard]] inline std::uint32_t current_thread() noexcept {
    static std::atomic<std::uint32_t> next_thread{1};
    // Constant-initialized, so that no thread runs an initializer: drawn on the first call.
    thread_local std::uint32_t thread = 0;
    if (thread == 0) {
        thread = next_thread.fetch_add(1, std::memory_order_relaxed);
    }
    return thread;
}

/**
 A key the table now holds under `key_handle`, made on the calling thread.

 @param key_handle The key's handle (an envelope's `key_handle`). @return The state.
*/
[[nodiscard]] inline browser_key_state adopt_key(std::uint32_t key_handle) noexcept {
    return browser_key_state{
        .handle = key_handle,
        .thread = key_handle == 0 ? 0U : current_thread(),
    };
}

/**
 Whether `key` can be used here: `error::invalid_state` for a state without a key (a moved-from
 object), `error::key_on_another_thread` on another thread than the one that made it, before any
 WebCrypto call (design D6).

 @param key The key. @return Nothing, or the error.
*/
[[nodiscard]] inline boost::system::result<void> require_key(
    browser_key_state const& key) noexcept {
    if (key.handle == 0) {
        return error::invalid_state;
    }
    if (key.thread != current_thread()) {
        return error::key_on_another_thread;
    }
    return {};
}

/**
 Empties `key`, deleting its entry from the table when the calling thread made it; on another
 thread the entry, in another realm, cannot be reached, and stays there until its realm ends.

 @param key The key, empty afterwards.
*/
inline void reset_key(browser_key_state& key) noexcept {
    if (key.handle != 0 && key.thread == current_thread()) {
        webcpp_crypto_key_delete(static_cast<int>(key.handle));
    }
    key = browser_key_state{};
}

}  // namespace browser

/**
 The operations of the browser backend that complete by themselves (`async.hpp`'s shapes), each
 `browser::async_settle` over its engine's `start_*` and `finish_*`: AES-GCM, Ed25519, X25519 and
 P-256 add their members (design D3, D9).
*/
template <>
struct async_engine<backends::browser> {};

}  // namespace webcpp::crypto::detail

#endif

#endif
