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
#include <webcpp/crypto/ciphers/gcm.hpp>
#include <webcpp/crypto/config.hpp>
#include <webcpp/crypto/detail/async_access.hpp>
#include <webcpp/crypto/detail/asynchronous.hpp>
#include <webcpp/crypto/detail/backend/symmetric.hpp>
#include <webcpp/crypto/detail/browser/envelope.hpp>
#include <webcpp/crypto/detail/browser/suspension.hpp>
#include <webcpp/crypto/detail/engines.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/secure/erase_secret.hpp>

#include <boost/hash2/digest.hpp>
#include <boost/system/result.hpp>

#include <array>
#include <atomic>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <utility>

extern "C" {
/** Deletes the key `key_handle` of webcrypto.js's table (webcrypto.js). */
void webcpp_crypto_key_delete(int key_handle) noexcept;
/** Starts AES-GCM's import of a raw key; returns its promise's handle (webcrypto.js). */
int webcpp_crypto_gcm_import(std::uint8_t const* key, int key_size) noexcept;
/** Starts AES-GCM's seal; its envelope holds the ciphertext and the tag (webcrypto.js). */
int webcpp_crypto_gcm_seal(int key_handle, std::uint8_t const* nonce, int nonce_size,
                           std::uint8_t const* associated_data, int associated_data_size,
                           std::uint8_t const* data, int data_size) noexcept;
/** Starts AES-GCM's open of data and its 16-byte tag; its envelope holds the plaintext. */
int webcpp_crypto_gcm_open(int key_handle, std::uint8_t const* nonce, int nonce_size,
                           std::uint8_t const* associated_data, int associated_data_size,
                           std::uint8_t const* data, int data_size,
                           std::uint8_t const* tag) noexcept;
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

/**
 Whether every size of an operation fits the `int` webcrypto.js's functions take: on wasm32 a
 span may hold up to 4 GiB.

 @param sizes The sizes. @return Whether each is at most `INT_MAX`.
*/
template <class... Sizes>
[[nodiscard]] constexpr bool fits_int(Sizes... sizes) noexcept {
    return ((sizes <= static_cast<std::size_t>(INT_MAX)) && ...);
}

}  // namespace browser

/** The synchronous forms on the browser wait by suspension, where the stack can (design D5). */
template <>
struct synchronous_wait<backends::browser> {
    /** Nothing, or `error::cannot_suspend`. @return The suspension's verdict. */
    [[nodiscard]] static boost::system::result<void> allowed() noexcept {
        return browser::require_suspension();
    }
};

/** What a `ciphers::gcm` stores on the browser: its key, a `CryptoKey` of webcrypto.js's table. */
template <std::size_t KeySize>
struct gcm_state<backends::browser, KeySize> {
    /** The key's handle and the thread that made it. */
    browser_key_state key;
};

/**
 AES-GCM on WebCrypto, in one shot alone (design D2): `importKey("raw")`, `encrypt` and `decrypt`
 with the nonce, the associated data and a 128-bit tag. Each operation is `start_*`, which checks
 the key's thread and starts WebCrypto's promise, and `finish_*`, which copies the settled envelope
 into the outputs and maps its error (D3, D8); the synchronous functions wait by suspension (D4),
 `async_engine<backends::browser>` through `async_settle` (D9).
*/
template <std::size_t KeySize>
struct gcm_engine<backends::browser, KeySize> {
    /** The state it works on. */
    using state = gcm_state<backends::browser, KeySize>;
    /** The tag's size, which WebCrypto appends to the ciphertext. */
    static constexpr std::size_t tag_size = 16;

    /**
     Whether a message of `size` bytes and its tag fit the `int` WebCrypto's input is measured in,
     without the sum, which wraps a 32-bit `size_t`.

     @param size The message's size. @return Whether it is at most `INT_MAX - tag_size`.
    */
    [[nodiscard]] static constexpr bool fits_int_with_tag(std::size_t size) noexcept {
        return size <= static_cast<std::size_t>(INT_MAX) - tag_size;
    }

    /**
     Starts the import of a raw key.

     @param key_bytes `KeySize` bytes. @return The promise's handle; `invalid_key_size`.
    */
    [[nodiscard]] static boost::system::result<std::uint32_t> start_import(
        std::span<std::uint8_t const> key_bytes) noexcept {
        if (key_bytes.size() != KeySize) {
            return error::invalid_key_size;
        }
        return static_cast<std::uint32_t>(
            webcpp_crypto_gcm_import(key_bytes.data(), static_cast<int>(key_bytes.size())));
    }

    /**
     The imported key, kept in `engine_state`.

     @param settled The import's envelope. @param engine_state An empty state, keyed after.
     @return Nothing; `errc::not_supported` (a key size the browser lacks), `invalid_key_size`,
     `backend_failure`.
    */
    [[nodiscard]] static boost::system::result<void> finish_import(browser::envelope const& settled,
                                                                   state& engine_state) noexcept {
        if (!settled.ok()) {
            return browser::map_error(browser::operation_kind::import_key, settled.error_name());
        }
        std::uint32_t const key_handle = settled.key_handle();
        if (key_handle == 0) {
            return error::backend_failure;
        }
        engine_state.key = browser::adopt_key(key_handle);
        return {};
    }

    /**
     Imports a raw key, waiting by suspension.

     @param engine_state An empty state. @param key_bytes `KeySize` bytes.
     @return Nothing; `cannot_suspend`, or `finish_import`'s errors.
    */
    [[nodiscard]] static boost::system::result<void> init(
        state& engine_state, std::span<std::uint8_t const> key_bytes) noexcept {
        auto const allowed = browser::require_suspension();
        if (!allowed) {
            return allowed.error();
        }
        auto const started = start_import(key_bytes);
        if (!started) {
            return started.error();
        }
        browser::envelope const settled(browser::wait(started.unsafe_value()));
        return finish_import(settled, engine_state);
    }

    /**
     Starts a seal of the whole message, its bytes copied at the call.

     @param engine_state A keyed state. @param nonce_bytes The nonce.
     @param associated_data_bytes The associated data. @param data_bytes The plaintext.
     @return The promise's handle; `invalid_state`, `key_on_another_thread`, `message_too_long`.
    */
    [[nodiscard]] static boost::system::result<std::uint32_t> start_seal(
        state const& engine_state, std::span<std::uint8_t const> nonce_bytes,
        std::span<std::uint8_t const> associated_data_bytes,
        std::span<std::uint8_t const> data_bytes) noexcept {
        auto const usable = browser::require_key(engine_state.key);
        if (!usable) {
            return usable.error();
        }
        if (!browser::fits_int(nonce_bytes.size(), associated_data_bytes.size()) ||
            !fits_int_with_tag(data_bytes.size())) {
            return error::message_too_long;
        }
        return static_cast<std::uint32_t>(webcpp_crypto_gcm_seal(
            static_cast<int>(engine_state.key.handle), nonce_bytes.data(),
            static_cast<int>(nonce_bytes.size()), associated_data_bytes.data(),
            static_cast<int>(associated_data_bytes.size()), data_bytes.data(),
            static_cast<int>(data_bytes.size())));
    }

    /**
     The ciphertext into `data_bytes` and the tag into `tag_output`, from WebCrypto's
     `ciphertext || tag`.

     @param settled The seal's envelope. @param data_bytes The plaintext's place.
     @param tag_output The tag. @return Nothing; the mapped error, `backend_failure`.
    */
    [[nodiscard]] static boost::system::result<void> finish_seal(
        browser::envelope const& settled, std::span<std::uint8_t> data_bytes,
        boost::hash2::digest<16>& tag_output) noexcept {
        if (!settled.ok()) {
            return browser::map_error(browser::operation_kind::seal, settled.error_name());
        }
        if (settled.size() != data_bytes.size() + tag_size ||
            settled.copy_bytes(data_bytes) != data_bytes.size() ||
            settled.copy_bytes(std::span<std::uint8_t>(tag_output.data(), tag_output.size()),
                               data_bytes.size()) != tag_size) {
            return error::backend_failure;
        }
        return {};
    }

    /**
     Seals the whole message in place, waiting by suspension.

     @param engine_state A keyed state. @param nonce_bytes The nonce.
     @param associated_data_bytes The associated data. @param data_bytes The message.
     @param tag_output The tag. @return Nothing, or the error; `ciphers::gcm` zeroes the data.
    */
    [[nodiscard]] static boost::system::result<void> seal(
        state& engine_state, std::span<std::uint8_t const> nonce_bytes,
        std::span<std::uint8_t const> associated_data_bytes, std::span<std::uint8_t> data_bytes,
        boost::hash2::digest<16>& tag_output) noexcept {
        auto const allowed = browser::require_suspension();
        if (!allowed) {
            return allowed.error();
        }
        auto const started =
            start_seal(engine_state, nonce_bytes, associated_data_bytes, data_bytes);
        if (!started) {
            return started.error();
        }
        browser::envelope const settled(browser::wait(started.unsafe_value()));
        return finish_seal(settled, data_bytes, tag_output);
    }

    /**
     Starts an open of the whole message and its tag, their bytes copied at the call.

     @param engine_state A keyed state. @param nonce_bytes The nonce.
     @param associated_data_bytes The associated data. @param data_bytes The ciphertext.
     @param tag_bytes The tag.
     @return The promise's handle; `invalid_state`, `key_on_another_thread`, `message_too_long`.
    */
    [[nodiscard]] static boost::system::result<std::uint32_t> start_open(
        state const& engine_state, std::span<std::uint8_t const> nonce_bytes,
        std::span<std::uint8_t const> associated_data_bytes,
        std::span<std::uint8_t const> data_bytes,
        std::span<std::uint8_t const, tag_size> tag_bytes) noexcept {
        auto const usable = browser::require_key(engine_state.key);
        if (!usable) {
            return usable.error();
        }
        if (!browser::fits_int(nonce_bytes.size(), associated_data_bytes.size()) ||
            !fits_int_with_tag(data_bytes.size())) {
            return error::message_too_long;
        }
        return static_cast<std::uint32_t>(webcpp_crypto_gcm_open(
            static_cast<int>(engine_state.key.handle), nonce_bytes.data(),
            static_cast<int>(nonce_bytes.size()), associated_data_bytes.data(),
            static_cast<int>(associated_data_bytes.size()), data_bytes.data(),
            static_cast<int>(data_bytes.size()), tag_bytes.data()));
    }

    /**
     The plaintext into `data_bytes`.

     @param settled The open's envelope. @param data_bytes The ciphertext's place.
     @return Nothing; `authentication_failed`, the mapped error, `backend_failure`.
    */
    [[nodiscard]] static boost::system::result<void> finish_open(
        browser::envelope const& settled, std::span<std::uint8_t> data_bytes) noexcept {
        if (!settled.ok()) {
            return browser::map_error(browser::operation_kind::open, settled.error_name());
        }
        if (settled.size() != data_bytes.size() ||
            settled.copy_bytes(data_bytes) != data_bytes.size()) {
            return error::backend_failure;
        }
        return {};
    }

    /**
     Opens the whole message in place, waiting by suspension.

     @param engine_state A keyed state. @param nonce_bytes The nonce.
     @param associated_data_bytes The associated data. @param data_bytes The ciphertext.
     @param expected_tag The tag.
     @return Nothing, or the error; `ciphers::gcm` zeroes the data.
    */
    [[nodiscard]] static boost::system::result<void> open(
        state& engine_state, std::span<std::uint8_t const> nonce_bytes,
        std::span<std::uint8_t const> associated_data_bytes, std::span<std::uint8_t> data_bytes,
        std::array<std::uint8_t, tag_size> const& expected_tag) noexcept {
        auto const allowed = browser::require_suspension();
        if (!allowed) {
            return allowed.error();
        }
        auto const started =
            start_open(engine_state, nonce_bytes, associated_data_bytes, data_bytes, expected_tag);
        if (!started) {
            return started.error();
        }
        browser::envelope const settled(browser::wait(started.unsafe_value()));
        return finish_open(settled, data_bytes);
    }

    /**
     Moves the key's handle into an empty state; the source is empty.

     @param target_state An empty state. @param source_state A keyed state, emptied.
    */
    static void move(state& target_state, state& source_state) noexcept {
        target_state.key = std::exchange(source_state.key, browser_key_state{});
    }

    /** Nothing: WebCrypto keeps no message between calls. */
    static void abandon(state& /*engine_state*/) noexcept {}

    /**
     Deletes the key from the table; the state is empty.

     @param engine_state Any state.
    */
    static void reset(state& engine_state) noexcept { browser::reset_key(engine_state.key); }
};

/** The browser's AES-GCM engine by the name design D3 gives it. */
template <std::size_t KeySize>
using browser_gcm_engine = gcm_engine<backends::browser, KeySize>;

static_assert(backend::gcm_one_shot<browser_gcm_engine<16>>);
static_assert(backend::gcm_one_shot<browser_gcm_engine<24>>);
static_assert(backend::gcm_one_shot<browser_gcm_engine<32>>);
// The specialisation marker (design D5, R7): a capability of the table.
template <std::size_t KeySize>
inline constexpr bool specialized_engine_v<gcm_engine<backends::browser, KeySize>> = true;

/**
 The operations of the browser backend that complete by themselves (`async.hpp`'s shapes), each
 `browser::async_settle` over its engine's `start_*` and `finish_*` (design D3, D9): AES-GCM's
 here; Ed25519, X25519 and P-256 add theirs.
*/
template <>
struct async_engine<backends::browser> {
    /**
     AES-GCM's key, imported.

     @tparam Cipher `ciphers::gcm<C>` of a cipher on the browser.
     @param completion_executor An io_context's executor. @param key_bytes The key, read at the
     initiation. @param completion_token The completion token, `void(error_code, Cipher)`.
     @return What the completion token's `async_result` gives.
    */
    template <class Cipher, class Executor, class CompletionToken>
    static auto from_key(Executor const& completion_executor,
                         std::span<std::uint8_t const> key_bytes,
                         CompletionToken&& completion_token) {
        using engine = browser_gcm_engine<Cipher::key_size>;
        return browser::async_settle<Cipher>(
            completion_executor, [key_bytes]() noexcept { return engine::start_import(key_bytes); },
            [](browser::envelope const& settled, Cipher& made) noexcept {
                auto const imported =
                    engine::finish_import(settled, async_access::engine_state(made));
                if (imported) {
                    async_access::mark_keyed(made);
                }
                return imported;
            },
            std::forward<CompletionToken>(completion_token));
    }

    /**
     AES-GCM's seal of the whole message: the guards and the key's thread at the initiation, the
     data untouched by a refusal; the ciphertext into `data_bytes` at the completion, which, on an
     error but a refusal, zeroes it.

     @param completion_executor An io_context's executor. @param aead The keyed object, read at
     the initiation. @param nonce_bytes The nonce. @param associated_data_bytes The associated
     data. @param data_bytes The message, the caller's until the completion.
     @param completion_token The completion token, `void(error_code, Aead::result_type)`.
     @return What the completion token's `async_result` gives.
    */
    template <class Executor, class Aead, class CompletionToken>
    static auto seal(Executor const& completion_executor, Aead& aead,
                     std::span<std::uint8_t const> nonce_bytes,
                     std::span<std::uint8_t const> associated_data_bytes,
                     std::span<std::uint8_t> data_bytes, CompletionToken&& completion_token) {
        using engine = browser_gcm_engine<Aead::key_size>;
        using tag_type = Aead::result_type;
        return browser::async_settle<tag_type>(
            completion_executor,
            [&aead, nonce_bytes, associated_data_bytes,
             data_bytes]() noexcept -> boost::system::result<std::uint32_t> {
                auto const guarded = async_access::guard_message(
                    aead, nonce_bytes, associated_data_bytes, data_bytes.size(), Aead::tag_size);
                if (!guarded) {
                    return guarded.error();
                }
                return engine::start_seal(async_access::engine_state(aead), nonce_bytes,
                                          associated_data_bytes, data_bytes);
            },
            [data_bytes](browser::envelope const& settled, tag_type& tag_output) noexcept {
                auto const sealed = engine::finish_seal(settled, data_bytes, tag_output);
                if (!sealed) {
                    secure::erase_secret(data_bytes);
                }
                return sealed;
            },
            [data_bytes]() noexcept { secure::erase_secret(data_bytes); },
            std::forward<CompletionToken>(completion_token));
    }

    /**
     AES-GCM's open of the whole message, as `seal`: the plaintext into `data_bytes` at a
     successful completion, zeroed on an error but a refusal.

     @param completion_executor An io_context's executor. @param aead The keyed object, read at
     the initiation. @param nonce_bytes The nonce. @param associated_data_bytes The associated
     data. @param data_bytes The ciphertext, the caller's until the completion.
     @param tag_bytes The tag, read at the initiation.
     @param completion_token The completion token, `void(error_code)`.
     @return What the completion token's `async_result` gives.
    */
    template <class Executor, class Aead, class CompletionToken>
    static auto open(Executor const& completion_executor, Aead& aead,
                     std::span<std::uint8_t const> nonce_bytes,
                     std::span<std::uint8_t const> associated_data_bytes,
                     std::span<std::uint8_t> data_bytes, std::span<std::uint8_t const> tag_bytes,
                     CompletionToken&& completion_token) {
        using engine = browser_gcm_engine<Aead::key_size>;
        return browser::async_settle<void>(
            completion_executor,
            [&aead, nonce_bytes, associated_data_bytes, data_bytes,
             tag_bytes]() noexcept -> boost::system::result<std::uint32_t> {
                auto const guarded = async_access::guard_message(
                    aead, nonce_bytes, associated_data_bytes, data_bytes.size(), tag_bytes.size());
                if (!guarded) {
                    return guarded.error();
                }
                return engine::start_open(async_access::engine_state(aead), nonce_bytes,
                                          associated_data_bytes, data_bytes,
                                          tag_bytes.template first<engine::tag_size>());
            },
            [data_bytes](browser::envelope const& settled) noexcept {
                auto const opened = engine::finish_open(settled, data_bytes);
                if (!opened) {
                    secure::erase_secret(data_bytes);
                }
                return opened;
            },
            [data_bytes]() noexcept { secure::erase_secret(data_bytes); },
            std::forward<CompletionToken>(completion_token));
    }
};

}  // namespace webcpp::crypto::detail

#endif

#endif
