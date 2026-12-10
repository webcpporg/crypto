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

 @see "The browser's WebCrypto", in the guide.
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
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/detail/async_access.hpp>
#include <webcpp/crypto/detail/asynchronous.hpp>
#include <webcpp/crypto/detail/backend/ed25519.hpp>
#include <webcpp/crypto/detail/backend/p256.hpp>
#include <webcpp/crypto/detail/backend/symmetric.hpp>
#include <webcpp/crypto/detail/backend/x25519.hpp>
#include <webcpp/crypto/detail/browser/envelope.hpp>
#include <webcpp/crypto/detail/browser/public_keys.hpp>
#include <webcpp/crypto/detail/browser/suspension.hpp>
#include <webcpp/crypto/detail/bytes.hpp>
#include <webcpp/crypto/detail/defaults.hpp>
#include <webcpp/crypto/detail/ed25519_canonical.hpp>
#include <webcpp/crypto/detail/engines.hpp>
#include <webcpp/crypto/detail/p_curves.hpp>
#include <webcpp/crypto/detail/rfc5915.hpp>
#include <webcpp/crypto/detail/rfc8410.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/secure/declassify.hpp>
#include <webcpp/secure/erase_secret.hpp>
#include <webcpp/secure/secret.hpp>

#include <boost/hash2/digest.hpp>
#include <boost/system/errc.hpp>
#include <boost/system/result.hpp>

#include <algorithm>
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
/** Starts the import of a private key's PKCS#8 of the kind `kind` names (1 Ed25519, 2 X25519). */
int webcpp_crypto_import_pkcs8(int kind, std::uint8_t const* der, int der_size) noexcept;
/** Starts Ed25519's generation; its envelope holds the private key and the public key's bytes. */
int webcpp_crypto_ed25519_generate() noexcept;
/** Starts Ed25519's signature of a message; its envelope holds the 64 bytes. */
int webcpp_crypto_ed25519_sign(int key_handle, std::uint8_t const* message,
                               int message_size) noexcept;
/** Starts Ed25519's verification; its envelope holds one byte, 1 for a signature that verifies. */
int webcpp_crypto_ed25519_verify(std::uint8_t const* public_key, std::uint8_t const* message,
                                 int message_size, std::uint8_t const* signature) noexcept;
/** Starts X25519's generation; its envelope holds the private key and the public key's bytes. */
int webcpp_crypto_x25519_generate() noexcept;
/** Starts X25519's agreement with a peer's 32-byte public key; its envelope holds the secret. */
int webcpp_crypto_x25519_agree(int key_handle, std::uint8_t const* peer_public_key) noexcept;
/** Starts P-256's import of a scalar's PKCS#8 twice, ECDSA and ECDH; its envelope holds the key. */
int webcpp_crypto_p256_import(std::uint8_t const* der, int der_size) noexcept;
/** Starts P-256's ECDSA signature of a message with SHA-256; its envelope holds r then s. */
int webcpp_crypto_p256_sign(int key_handle, std::uint8_t const* message, int message_size) noexcept;
/** Starts P-256's ECDSA verification; its envelope holds one byte, 1 for a signature that verifies.
 */
int webcpp_crypto_p256_verify(std::uint8_t const* public_key, std::uint8_t const* message,
                              int message_size, std::uint8_t const* signature) noexcept;
/** Starts P-256's ECDH with a peer's 65-byte point; its envelope holds the shared point's x. */
int webcpp_crypto_p256_agree(int key_handle, std::uint8_t const* peer_public_key) noexcept;
}

namespace webcpp::crypto::backends {

/** The browser's WebCrypto. */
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
 Whether the runtime has no `crypto.subtle` (an insecure context, an audio worklet, a page that
 replaced `globalThis.crypto`): asked by every start right before its WebCrypto call, after each of
 its refusals of the inputs and of the key, so that a refusal is the same with WebCrypto and
 without, and leaves the caller's data untouched (final review A, M2).

 @return Whether WebCrypto is missing.
*/
[[nodiscard]] inline bool subtle_missing() noexcept {
    return webcpp_crypto_has_subtle() == 0;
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

/**
 The synchronous forms on the browser wait by suspension, where the stack can (design D5). Before
 a key pair's own draw (P-256's `generate`, whose scalar is drawn before WebCrypto is called), a
 runtime without `crypto.subtle` (an AudioWorkletGlobalScope) gives `not_supported`, as every
 other form gives it from WebCrypto's absence (the foundation's task 4.4).
*/
template <>
struct synchronous_wait<backends::browser> {
    /** Nothing, or `error::cannot_suspend`. @return The suspension's verdict. */
    [[nodiscard]] static boost::system::result<void> allowed() noexcept {
        return browser::require_suspension();
    }

    /** Nothing, or `not_supported` where the runtime has no WebCrypto. @return The verdict. */
    [[nodiscard]] static boost::system::result<void> drawable() noexcept {
        if (webcpp_crypto_has_subtle() == 0) {
            return make_error_code(boost::system::errc::not_supported);
        }
        return {};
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
        if (browser::subtle_missing()) {
            return make_error_code(boost::system::errc::not_supported);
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
     The refusals of a seal or an open before any WebCrypto call, the data neither read nor
     written: the key's (`invalid_state`, `key_on_another_thread`), then a size the int of
     webcrypto.js's functions cannot hold (`message_too_long`). `ciphers::gcm` asks it before the
     engine, so that its refusal leaves the caller's data untouched as a guard's does.

     @param engine_state The state. @param nonce_bytes The nonce.
     @param associated_data_bytes The associated data. @param data_size The message's size.
     @return Nothing, or the refusal.
    */
    [[nodiscard]] static boost::system::result<void> refusal(
        state const& engine_state, std::span<std::uint8_t const> nonce_bytes,
        std::span<std::uint8_t const> associated_data_bytes, std::size_t data_size) noexcept {
        auto const usable = browser::require_key(engine_state.key);
        if (!usable) {
            return usable.error();
        }
        if (!browser::fits_int(nonce_bytes.size(), associated_data_bytes.size()) ||
            !fits_int_with_tag(data_size)) {
            return error::message_too_long;
        }
        return {};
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
        auto const refused =
            refusal(engine_state, nonce_bytes, associated_data_bytes, data_bytes.size());
        if (!refused) {
            return refused.error();
        }
        if (browser::subtle_missing()) {
            return make_error_code(boost::system::errc::not_supported);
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
        auto const refused =
            refusal(engine_state, nonce_bytes, associated_data_bytes, data_bytes.size());
        if (!refused) {
            return refused.error();
        }
        if (browser::subtle_missing()) {
            return make_error_code(boost::system::errc::not_supported);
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
 What an Ed25519 key pair stores on the browser (design D6): its private key, a non-extractable
 `CryptoKey` of webcrypto.js's table, and its public key's bytes, which `public_key()` and every
 public format read with no WebCrypto call.
*/
template <>
struct ed25519_state<families::ed25519, backends::browser> {
    /** The private key's handle and the thread that made it. */
    browser_key_state key;
    /** The public key, RFC 8032's A. */
    std::array<std::uint8_t, 32> public_bytes{};
};

/**
 Ed25519 on WebCrypto (design D2, D6, D7): `generateKey` with the public key read once by
 `exportKey("raw")`; `from_secret` imports the seed's PKCS#8, written into secure memory, with the
 public key computed by libsodium (owner decision 8); `sign`; and `verify` after the policy
 `canonical`'s checks in C++ (`detail::ed25519_canonical`), a failure `invalid_signature` without
 a WebCrypto call, then WebCrypto's verification of the public key, imported once and cached by
 its bytes (R8). Each operation is `start_*` and `finish_*`, as AES-GCM's; the synchronous
 functions wait by suspension, `async_engine<backends::browser>` through `async_settle`.
*/
template <>
struct ed25519_engine<families::ed25519, backends::browser> {
    /** The state it works on. */
    using state = ed25519_state<families::ed25519, backends::browser>;
    /** webcrypto.js's number for an Ed25519 private key (`private_kinds`). */
    static constexpr int pkcs8_kind = 1;
    /** The size of the PKCS#8 an import writes, RFC 8410's version 1. */
    static constexpr std::size_t pkcs8_size = ed25519_pkcs8_prefix.size() + rfc8410::key_size;

    /**
     The public key of a seed, which an import keeps.

     @tparam Default The family's native default backend (design D6): a parameter, so that its
     refusal speaks only where a key pair is imported.
     @param seed_bytes The seed. @return The public key; libsodium's errors.
    */
    template <class Default = default_backend_t<families::ed25519>>
    [[nodiscard]] static boost::system::result<std::array<std::uint8_t, 32>> public_of_seed(
        std::span<std::uint8_t const, 32> seed_bytes) noexcept {
        return browser::ed25519_public_from_seed<Default>(seed_bytes);
    }

    /**
     A seed's PKCS#8, RFC 8410's version 1, written into `der_secret`.

     @param seed_bytes The seed. @param der_secret Secure memory for the PKCS#8.
    */
    static void write_pkcs8(std::span<std::uint8_t const, 32> seed_bytes,
                            secure::secret<pkcs8_size>& der_secret) noexcept {
        rfc8410::encode(ed25519_pkcs8_prefix, seed_bytes, der_secret.writable());
    }

    /**
     The seed a PKCS#8 `write_pkcs8` wrote holds, its last 32 bytes.

     @param der_secret The PKCS#8. @return A view of its seed.
    */
    [[nodiscard]] static std::span<std::uint8_t const, 32> seed_of(
        secure::secret<pkcs8_size> const& der_secret) noexcept {
        return der_secret.bytes().template last<32>();
    }

    /**
     Starts the import of a PKCS#8 `write_pkcs8` wrote (webcrypto.js copies it, and zeroes its copy
     when the import settles).

     @param der_secret The PKCS#8. @return The promise's handle.
    */
    [[nodiscard]] static boost::system::result<std::uint32_t> start_import_pkcs8(
        secure::secret<pkcs8_size> const& der_secret) noexcept {
        auto const der_bytes = der_secret.bytes();
        if (browser::subtle_missing()) {
            return make_error_code(boost::system::errc::not_supported);
        }
        return static_cast<std::uint32_t>(webcpp_crypto_import_pkcs8(
            pkcs8_kind, der_bytes.data(), static_cast<int>(der_bytes.size())));
    }

    /**
     Starts the import of a seed: its PKCS#8, written into secure memory, wiped when the call
     returns.

     @param seed_bytes The seed. @return The promise's handle.
    */
    [[nodiscard]] static boost::system::result<std::uint32_t> start_import(
        std::span<std::uint8_t const, 32> seed_bytes) noexcept {
        secure::secret<pkcs8_size> der_secret;
        write_pkcs8(seed_bytes, der_secret);
        return start_import_pkcs8(der_secret);
    }

    /**
     The imported key and its public key, kept in `engine_state`.

     @param settled The import's envelope. @param engine_state An empty state, keyed after.
     @param public_bytes The public key `public_of_seed` gave.
     @return Nothing; `errc::not_supported`, `invalid_secret_key`, `backend_failure`.
    */
    [[nodiscard]] static boost::system::result<void> finish_import(
        browser::envelope const& settled, state& engine_state,
        std::array<std::uint8_t, 32> const& public_bytes) noexcept {
        if (!settled.ok()) {
            return browser::map_error(browser::operation_kind::import_secret, settled.error_name());
        }
        std::uint32_t const key_handle = settled.key_handle();
        if (key_handle == 0) {
            return error::backend_failure;
        }
        engine_state.key = browser::adopt_key(key_handle);
        engine_state.public_bytes = public_bytes;
        return {};
    }

    /**
     Imports a seed, waiting by suspension (`ed25519_import`).

     @tparam Default The family's native default backend, which computes the public key.
     @param engine_state An empty state. @param seed_bytes The seed.
     @return Nothing; `cannot_suspend`, libsodium's errors, or `finish_import`'s.
    */
    template <class Default = default_backend_t<families::ed25519>>
    [[nodiscard]] static boost::system::result<void> import_secret(
        state& engine_state, std::span<std::uint8_t const, 32> seed_bytes) noexcept {
        auto const allowed = browser::require_suspension();
        if (!allowed) {
            return allowed.error();
        }
        auto const public_bytes = public_of_seed<Default>(seed_bytes);
        if (!public_bytes) {
            return public_bytes.error();
        }
        auto const started = start_import(seed_bytes);
        if (!started) {
            return started.error();
        }
        browser::envelope const settled(browser::wait(started.unsafe_value()));
        return finish_import(settled, engine_state, public_bytes.unsafe_value());
    }

    /**
     Starts a generation, WebCrypto's own key.

     @return The promise's handle.
    */
    [[nodiscard]] static boost::system::result<std::uint32_t> start_generate() noexcept {
        if (browser::subtle_missing()) {
            return make_error_code(boost::system::errc::not_supported);
        }
        return static_cast<std::uint32_t>(webcpp_crypto_ed25519_generate());
    }

    /**
     The generated key and its public key, kept in `engine_state`.

     @param settled The generation's envelope. @param engine_state An empty state, keyed after.
     @return Nothing; `errc::not_supported`, `backend_failure`.
    */
    [[nodiscard]] static boost::system::result<void> finish_generate(
        browser::envelope const& settled, state& engine_state) noexcept {
        if (!settled.ok()) {
            return browser::map_error(browser::operation_kind::generate, settled.error_name());
        }
        std::array<std::uint8_t, 32> public_bytes{};
        // The bytes before the key: a failure leaves the key in the envelope, which deletes it.
        if (settled.size() != public_bytes.size() ||
            settled.copy_bytes(public_bytes) != public_bytes.size()) {
            return error::backend_failure;
        }
        std::uint32_t const key_handle = settled.key_handle();
        if (key_handle == 0) {
            return error::backend_failure;
        }
        engine_state.key = browser::adopt_key(key_handle);
        engine_state.public_bytes = public_bytes;
        return {};
    }

    /**
     Generates a key pair, waiting by suspension (`ed25519_generate`).

     @param engine_state An empty state.
     @return Nothing; `cannot_suspend`, or `finish_generate`'s errors.
    */
    [[nodiscard]] static boost::system::result<void> generate(state& engine_state) noexcept {
        auto const allowed = browser::require_suspension();
        if (!allowed) {
            return allowed.error();
        }
        auto const started = start_generate();
        if (!started) {
            return started.error();
        }
        browser::envelope const settled(browser::wait(started.unsafe_value()));
        return finish_generate(settled, engine_state);
    }

    /**
     The public key (`ed25519_public`), kept in C++: no WebCrypto call.

     @param engine_state A keyed state. @param output_bytes 32 bytes. @return Nothing.
    */
    [[nodiscard]] static boost::system::result<void> public_key(
        state const& engine_state, std::span<std::uint8_t, 32> output_bytes) noexcept {
        std::ranges::copy(engine_state.public_bytes, output_bytes.begin());
        return {};
    }

    /**
     Starts a signature of the whole message, its bytes copied at the call.

     @param engine_state A keyed state. @param message_bytes The message.
     @return The promise's handle; `invalid_state`, `key_on_another_thread`, `message_too_long`.
    */
    [[nodiscard]] static boost::system::result<std::uint32_t> start_sign(
        state const& engine_state, std::span<std::uint8_t const> message_bytes) noexcept {
        auto const usable = browser::require_key(engine_state.key);
        if (!usable) {
            return usable.error();
        }
        if (!browser::fits_int(message_bytes.size())) {
            return error::message_too_long;
        }
        if (browser::subtle_missing()) {
            return make_error_code(boost::system::errc::not_supported);
        }
        return static_cast<std::uint32_t>(webcpp_crypto_ed25519_sign(
            static_cast<int>(engine_state.key.handle), message_bytes.data(),
            static_cast<int>(message_bytes.size())));
    }

    /**
     The signature into `signature_output`.

     @param settled The signature's envelope. @param signature_output 64 bytes.
     @return Nothing; the mapped error, `backend_failure`.
    */
    [[nodiscard]] static boost::system::result<void> finish_sign(
        browser::envelope const& settled, std::span<std::uint8_t, 64> signature_output) noexcept {
        if (!settled.ok()) {
            return browser::map_error(browser::operation_kind::sign, settled.error_name());
        }
        if (settled.size() != signature_output.size() ||
            settled.copy_bytes(signature_output) != signature_output.size()) {
            return error::backend_failure;
        }
        return {};
    }

    /**
     Signs the whole message, waiting by suspension (`ed25519_signing`).

     @param engine_state A keyed state. @param message_bytes The message.
     @param signature_output 64 bytes. @return Nothing, or the error.
    */
    [[nodiscard]] static boost::system::result<void> sign(
        state const& engine_state, std::span<std::uint8_t const> message_bytes,
        std::span<std::uint8_t, 64> signature_output) noexcept {
        auto const allowed = browser::require_suspension();
        if (!allowed) {
            return allowed.error();
        }
        auto const started = start_sign(engine_state, message_bytes);
        if (!started) {
            return started.error();
        }
        browser::envelope const settled(browser::wait(started.unsafe_value()));
        return finish_sign(settled, signature_output);
    }

    /**
     Starts a verification under the policy `canonical`: its checks first, in C++, a failure
     `invalid_signature` without a WebCrypto call (design D7); the bytes copied at the call.

     @param public_key A. @param message_bytes The message. @param signature_bytes R then S.
     @return The promise's handle; `invalid_signature`, `message_too_long`.
    */
    [[nodiscard]] static boost::system::result<std::uint32_t> start_verify(
        std::span<std::uint8_t const, 32> public_key, std::span<std::uint8_t const> message_bytes,
        std::span<std::uint8_t const, 64> signature_bytes) noexcept {
        if (!ed25519_canonical(signature_bytes, public_key)) {
            return error::invalid_signature;
        }
        if (!browser::fits_int(message_bytes.size())) {
            return error::message_too_long;
        }
        if (browser::subtle_missing()) {
            return make_error_code(boost::system::errc::not_supported);
        }
        return static_cast<std::uint32_t>(webcpp_crypto_ed25519_verify(
            public_key.data(), message_bytes.data(), static_cast<int>(message_bytes.size()),
            signature_bytes.data()));
    }

    /**
     WebCrypto's verdict.

     @param settled The verification's envelope.
     @return Nothing for a signature that verifies; `invalid_signature`, the mapped error.
    */
    [[nodiscard]] static boost::system::result<void> finish_verify(
        browser::envelope const& settled) noexcept {
        if (!settled.ok()) {
            return browser::map_error(browser::operation_kind::verify, settled.error_name());
        }
        std::array<std::uint8_t, 1> verdict{};
        if (settled.size() != verdict.size() || settled.copy_bytes(verdict) != verdict.size()) {
            return error::backend_failure;
        }
        if (verdict[0] != 1) {
            return error::invalid_signature;
        }
        return {};
    }

    /**
     Verifies a signature, waiting by suspension (`ed25519_verifying`).

     @param public_key A. @param message_bytes The message. @param signature_bytes R then S.
     @return Nothing; `cannot_suspend`, `invalid_signature`, or the mapped error.
    */
    [[nodiscard]] static boost::system::result<void> verify(
        std::span<std::uint8_t const, 32> public_key, std::span<std::uint8_t const> message_bytes,
        std::span<std::uint8_t const, 64> signature_bytes) noexcept {
        auto const allowed = browser::require_suspension();
        if (!allowed) {
            return allowed.error();
        }
        auto const started = start_verify(public_key, message_bytes, signature_bytes);
        if (!started) {
            return started.error();
        }
        browser::envelope const settled(browser::wait(started.unsafe_value()));
        return finish_verify(settled);
    }

    /**
     Moves the key and its public key into an empty state; the source is empty.

     @param target_state An empty state. @param source_state A keyed state, emptied.
    */
    static void move(state& target_state, state& source_state) noexcept {
        target_state.key = std::exchange(source_state.key, browser_key_state{});
        target_state.public_bytes = std::exchange(source_state.public_bytes, {});
    }

    /**
     Deletes the key from the table; the state is empty.

     @param engine_state Any state.
    */
    static void reset(state& engine_state) noexcept {
        browser::reset_key(engine_state.key);
        engine_state.public_bytes = {};
    }
};

/** The browser's Ed25519 engine by the name design D3 gives it. */
using browser_ed25519_engine = ed25519_engine<families::ed25519, backends::browser>;

static_assert(backend::ed25519_import<browser_ed25519_engine>);
static_assert(backend::ed25519_generate<browser_ed25519_engine>);
static_assert(backend::ed25519_public<browser_ed25519_engine>);
static_assert(backend::ed25519_signing<browser_ed25519_engine>);
static_assert(backend::ed25519_verifying<browser_ed25519_engine>);
static_assert(!backend::ed25519_export<browser_ed25519_engine>);
// The specialisation marker (design D5, R7): a capability of the table.
template <>
inline constexpr bool specialized_engine_v<browser_ed25519_engine> = true;

/**
 What an X25519 key pair stores on the browser (design D6): its private key, a non-extractable
 `CryptoKey` of webcrypto.js's table, and its public key's bytes, which `public_key()` and every
 public format read with no WebCrypto call. It holds no secret bytes, so crypto_kx, the boxes and
 the sealed box, which read them, are not available on it.
*/
template <>
struct x25519_state<families::x25519, backends::browser> {
    /** The private key's handle and the thread that made it. */
    browser_key_state key;
    /** The public key, RFC 7748's X25519(k, 9). */
    std::array<std::uint8_t, 32> public_bytes{};
};

/**
 X25519 on WebCrypto (design D2, D6, D8): `generateKey` with the public key read once by
 `exportKey("raw")`; `from_secret` imports the secret key's PKCS#8, written into secure memory, with
 the public key computed by libsodium (owner decision 8); `agree` is `deriveBits` of 256 bits with
 the peer's public key, imported once and cached by its bytes (R8), WebCrypto's `OperationError`
 for an all-zero result `weak_public_key`. Each operation is `start_*` and `finish_*`, as
 Ed25519's; the synchronous functions wait by suspension, `async_engine<backends::browser>` through
 `async_settle`.
*/
template <>
struct x25519_engine<families::x25519, backends::browser> {
    /** The state it works on. */
    using state = x25519_state<families::x25519, backends::browser>;
    /** webcrypto.js's number for an X25519 private key (`private_kinds`). */
    static constexpr int pkcs8_kind = 2;
    /** The size of the PKCS#8 an import writes, RFC 8410's version 1. */
    static constexpr std::size_t pkcs8_size = x25519_pkcs8_prefix.size() + rfc8410::key_size;

    /**
     The public key of a secret key, which an import keeps.

     @tparam Default The family's native default backend (design D6): a parameter, so that its
     refusal speaks only where a key pair is imported.
     @param secret_bytes The secret key. @return The public key; libsodium's errors.
    */
    template <class Default = default_backend_t<families::x25519>>
    [[nodiscard]] static boost::system::result<std::array<std::uint8_t, 32>> public_of_secret(
        std::span<std::uint8_t const, 32> secret_bytes) noexcept {
        return browser::x25519_public_from_secret<Default>(secret_bytes);
    }

    /**
     A secret key's PKCS#8, RFC 8410's version 1, written into `der_secret`.

     @param secret_bytes The secret key. @param der_secret Secure memory for the PKCS#8.
    */
    static void write_pkcs8(std::span<std::uint8_t const, 32> secret_bytes,
                            secure::secret<pkcs8_size>& der_secret) noexcept {
        rfc8410::encode(x25519_pkcs8_prefix, secret_bytes, der_secret.writable());
    }

    /**
     The secret key a PKCS#8 `write_pkcs8` wrote holds, its last 32 bytes.

     @param der_secret The PKCS#8. @return A view of its secret key.
    */
    [[nodiscard]] static std::span<std::uint8_t const, 32> secret_of(
        secure::secret<pkcs8_size> const& der_secret) noexcept {
        return der_secret.bytes().template last<32>();
    }

    /**
     Starts the import of a PKCS#8 `write_pkcs8` wrote (webcrypto.js copies it, and zeroes its copy
     when the import settles).

     @param der_secret The PKCS#8. @return The promise's handle.
    */
    [[nodiscard]] static boost::system::result<std::uint32_t> start_import_pkcs8(
        secure::secret<pkcs8_size> const& der_secret) noexcept {
        auto const der_bytes = der_secret.bytes();
        if (browser::subtle_missing()) {
            return make_error_code(boost::system::errc::not_supported);
        }
        return static_cast<std::uint32_t>(webcpp_crypto_import_pkcs8(
            pkcs8_kind, der_bytes.data(), static_cast<int>(der_bytes.size())));
    }

    /**
     The imported key and its public key, kept in `engine_state`.

     @param settled The import's envelope. @param engine_state An empty state, keyed after.
     @param public_bytes The public key `public_of_secret` gave.
     @return Nothing; `errc::not_supported`, `invalid_secret_key`, `backend_failure`.
    */
    [[nodiscard]] static boost::system::result<void> finish_import(
        browser::envelope const& settled, state& engine_state,
        std::array<std::uint8_t, 32> const& public_bytes) noexcept {
        if (!settled.ok()) {
            return browser::map_error(browser::operation_kind::import_secret, settled.error_name());
        }
        std::uint32_t const key_handle = settled.key_handle();
        if (key_handle == 0) {
            return error::backend_failure;
        }
        engine_state.key = browser::adopt_key(key_handle);
        engine_state.public_bytes = public_bytes;
        return {};
    }

    /**
     Imports a secret key, waiting by suspension (`x25519_import`): its PKCS#8 written once into
     secure memory, the public key computed from that copy.

     @tparam Default The family's native default backend, which computes the public key.
     @param engine_state An empty state. @param secret_bytes The secret key.
     @return Nothing; `cannot_suspend`, libsodium's errors, or `finish_import`'s.
    */
    template <class Default = default_backend_t<families::x25519>>
    [[nodiscard]] static boost::system::result<void> import_secret(
        state& engine_state, std::span<std::uint8_t const, 32> secret_bytes) noexcept {
        auto const allowed = browser::require_suspension();
        if (!allowed) {
            return allowed.error();
        }
        secure::secret<pkcs8_size> der_secret;
        write_pkcs8(secret_bytes, der_secret);
        auto const public_bytes = public_of_secret<Default>(secret_of(der_secret));
        if (!public_bytes) {
            return public_bytes.error();
        }
        auto const started = start_import_pkcs8(der_secret);
        if (!started) {
            return started.error();
        }
        browser::envelope const settled(browser::wait(started.unsafe_value()));
        return finish_import(settled, engine_state, public_bytes.unsafe_value());
    }

    /**
     Starts a generation, WebCrypto's own key.

     @return The promise's handle.
    */
    [[nodiscard]] static boost::system::result<std::uint32_t> start_generate() noexcept {
        if (browser::subtle_missing()) {
            return make_error_code(boost::system::errc::not_supported);
        }
        return static_cast<std::uint32_t>(webcpp_crypto_x25519_generate());
    }

    /**
     The generated key and its public key, kept in `engine_state`.

     @param settled The generation's envelope. @param engine_state An empty state, keyed after.
     @return Nothing; `errc::not_supported`, `backend_failure`.
    */
    [[nodiscard]] static boost::system::result<void> finish_generate(
        browser::envelope const& settled, state& engine_state) noexcept {
        if (!settled.ok()) {
            return browser::map_error(browser::operation_kind::generate, settled.error_name());
        }
        std::array<std::uint8_t, 32> public_bytes{};
        // The bytes before the key: a failure leaves the key in the envelope, which deletes it.
        if (settled.size() != public_bytes.size() ||
            settled.copy_bytes(public_bytes) != public_bytes.size()) {
            return error::backend_failure;
        }
        std::uint32_t const key_handle = settled.key_handle();
        if (key_handle == 0) {
            return error::backend_failure;
        }
        engine_state.key = browser::adopt_key(key_handle);
        engine_state.public_bytes = public_bytes;
        return {};
    }

    /**
     Generates a key pair, waiting by suspension (`x25519_generate`).

     @param engine_state An empty state.
     @return Nothing; `cannot_suspend`, or `finish_generate`'s errors.
    */
    [[nodiscard]] static boost::system::result<void> generate(state& engine_state) noexcept {
        auto const allowed = browser::require_suspension();
        if (!allowed) {
            return allowed.error();
        }
        auto const started = start_generate();
        if (!started) {
            return started.error();
        }
        browser::envelope const settled(browser::wait(started.unsafe_value()));
        return finish_generate(settled, engine_state);
    }

    /**
     The public key (`x25519_public`), kept in C++: no WebCrypto call.

     @param engine_state A keyed state. @param output_bytes 32 bytes. @return Nothing.
    */
    [[nodiscard]] static boost::system::result<void> public_key(
        state const& engine_state, std::span<std::uint8_t, 32> output_bytes) noexcept {
        std::ranges::copy(engine_state.public_bytes, output_bytes.begin());
        return {};
    }

    /**
     A peer's u in canonical form, as RFC 7748's X25519 reads it (section 5): the most significant
     bit cleared and the value reduced modulo 2^255 - 19. The agreement is the same, and a runtime
     that refuses a non-canonical key at import (Firefox refuses some) still agrees as libsodium.
     The key is public: no constant time is needed.

     @param peer_public_key The peer's 32 bytes. @return Its canonical encoding.
    */
    [[nodiscard]] static std::array<std::uint8_t, 32> canonical_peer(
        std::span<std::uint8_t const, 32> peer_public_key) noexcept {
        std::array<std::uint8_t, 32> canonical{};
        std::ranges::copy(peer_public_key, canonical.begin());
        canonical[31] = static_cast<std::uint8_t>(canonical[31] & 0x7fU);
        // u at least p = 2^255 - 19 (0xed, 0xff * 30, 0x7f, little-endian) is u - p, 0 to 18.
        bool const at_least_p = canonical[31] == 0x7f && canonical[0] >= 0xed &&
                                std::ranges::all_of(std::span(canonical).subspan(1, 30),
                                                    [](std::uint8_t byte) { return byte == 0xff; });
        if (at_least_p) {
            std::uint8_t const low = canonical[0] - 0xed;
            canonical.fill(0);
            canonical[0] = low;
        }
        return canonical;
    }

    /**
     Starts an agreement with a peer's public key, its bytes copied at the call in canonical form
     (`canonical_peer`); webcrypto.js takes the private key at the call, so that the key pair's
     destruction before the agreement settles changes nothing.

     @param engine_state A keyed state. @param peer_public_key The peer's 32 bytes.
     @return The promise's handle; `invalid_state`, `key_on_another_thread`.
    */
    [[nodiscard]] static boost::system::result<std::uint32_t> start_agree(
        state const& engine_state, std::span<std::uint8_t const, 32> peer_public_key) noexcept {
        auto const usable = browser::require_key(engine_state.key);
        if (!usable) {
            return usable.error();
        }
        auto const canonical = canonical_peer(peer_public_key);
        if (browser::subtle_missing()) {
            return make_error_code(boost::system::errc::not_supported);
        }
        return static_cast<std::uint32_t>(webcpp_crypto_x25519_agree(
            static_cast<int>(engine_state.key.handle), canonical.data()));
    }

    /**
     The shared secret into `shared_output`: written only on success; an all-zero one, which a
     runtime that does not refuse it gives, is `weak_public_key`, whose check is public as
     `x25519_operations::agree`'s.

     @param settled The agreement's envelope. @param shared_output 32 bytes.
     @return Nothing; `weak_public_key`, the mapped error, `backend_failure`.
    */
    [[nodiscard]] static boost::system::result<void> finish_agree(
        browser::envelope const& settled, std::span<std::uint8_t, 32> shared_output) noexcept {
        if (!settled.ok()) {
            return browser::map_error(browser::operation_kind::agree_x25519, settled.error_name());
        }
        secure::secret<32> shared_bytes;
        if (settled.size() != shared_output.size() ||
            settled.copy_bytes(shared_bytes.writable()) != shared_output.size()) {
            return error::backend_failure;
        }
        // NOLINTNEXTLINE(misc-const-correctness): declassify marks it, the branch reads it after
        bool all_zero = is_all_zero(shared_bytes.bytes());
        secure::declassify(all_zero);
        if (all_zero) {
            return error::weak_public_key;
        }
        std::ranges::copy(shared_bytes.bytes(), shared_output.begin());
        return {};
    }

    /**
     The shared secret with a peer's public key, waiting by suspension (`x25519_agreement`).

     @param engine_state A keyed state. @param peer_public_key The peer's 32 bytes.
     @param shared_output 32 bytes. @return Nothing, or the error.
    */
    [[nodiscard]] static boost::system::result<void> agree(
        state const& engine_state, std::span<std::uint8_t const, 32> peer_public_key,
        std::span<std::uint8_t, 32> shared_output) noexcept {
        auto const allowed = browser::require_suspension();
        if (!allowed) {
            return allowed.error();
        }
        auto const started = start_agree(engine_state, peer_public_key);
        if (!started) {
            return started.error();
        }
        browser::envelope const settled(browser::wait(started.unsafe_value()));
        return finish_agree(settled, shared_output);
    }

    /**
     Moves the key and its public key into an empty state; the source is empty.

     @param target_state An empty state. @param source_state A keyed state, emptied.
    */
    static void move(state& target_state, state& source_state) noexcept {
        target_state.key = std::exchange(source_state.key, browser_key_state{});
        target_state.public_bytes = std::exchange(source_state.public_bytes, {});
    }

    /**
     Deletes the key from the table; the state is empty.

     @param engine_state Any state.
    */
    static void reset(state& engine_state) noexcept {
        browser::reset_key(engine_state.key);
        engine_state.public_bytes = {};
    }
};

/** The browser's X25519 engine by the name design D3 gives it. */
using browser_x25519_engine = x25519_engine<families::x25519, backends::browser>;

static_assert(backend::x25519_import<browser_x25519_engine>);
static_assert(backend::x25519_generate<browser_x25519_engine>);
static_assert(backend::x25519_public<browser_x25519_engine>);
static_assert(backend::x25519_agreement<browser_x25519_engine>);
static_assert(!backend::x25519_export<browser_x25519_engine>);
// The specialisation marker (design D5, R7): a capability of the table.
template <>
inline constexpr bool specialized_engine_v<browser_x25519_engine> = true;

/**
 What a P-256 key pair stores on the browser (design D6, R9): its private key, imported twice from
 one scalar, as an ECDSA key and as an ECDH key, both non-extractable `CryptoKey`s that
 webcrypto.js's table keeps under one handle; and its public point, which `public_key()` and every
 public format read with no WebCrypto call.
*/
template <>
struct p_curve_state<families::p256, backends::browser> {
    /** The handle of the private key's two `CryptoKey`s and the thread that made them. */
    browser_key_state key;
    /** The public point d * G, SEC 1's uncompressed form, computed by BearSSL. */
    std::array<std::uint8_t, 65> point{};
};

/**
 P-256 on WebCrypto (design D2, D6, D7, D8, D10, R8, R9, owner decision 10): `from_secret`
 imports the scalar's PKCS#8, written into secure memory with the public point BearSSL computed
 (owner decision 8), twice, as `ECDSA` and as `ECDH`; no generation of its own, so that
 `generate()` draws the scalar as the key pair does on every backend (its `drawn_scalar`) and
 imports it (backend-concepts' path); the message forms of ECDSA with SHA-256, as WebCrypto
 hashes inside (`sign_message`, `verify_message`), the signature made low S by the key pair;
 `verify_message` on a public point imported at its first use and cached by its bytes (R8);
 ECDH's x by `deriveBits` of 256 bits. A public point is checked and decompressed by BearSSL,
 on public data. Each operation is `start_*` and `finish_*`, as the other engines'; the
 synchronous functions wait by suspension, `async_engine<backends::browser>` through
 `async_settle`.
*/
template <>
struct p_curve_engine<families::p256, backends::browser> {
    /** The state it works on. */
    using state = p_curve_state<families::p256, backends::browser>;

    /**
     The public point of a scalar, which an import keeps.

     @tparam Default The family's native default backend (design D6): a parameter, so that its
     refusal speaks only where a key pair is imported.
     @param scalar_bytes The scalar, 0 < d < n. @return The point; `backend_failure`.
    */
    template <class Default = default_backend_t<families::p256>>
    [[nodiscard]] static boost::system::result<std::array<std::uint8_t, 65>> public_of_scalar(
        std::span<std::uint8_t const, 32> scalar_bytes) noexcept {
        return browser::p256_public_from_scalar<Default>(scalar_bytes);
    }

    /**
     Starts the import of a scalar's PKCS#8 with its point (webcrypto.js copies it, and zeroes its
     copy when both imports settle).

     @param der_secret The PKCS#8. @return The promise's handle.
    */
    [[nodiscard]] static boost::system::result<std::uint32_t> start_import_pkcs8(
        secure::secret<p256_pkcs8_size> const& der_secret) noexcept {
        auto const der_bytes = der_secret.bytes();
        if (browser::subtle_missing()) {
            return make_error_code(boost::system::errc::not_supported);
        }
        return static_cast<std::uint32_t>(
            webcpp_crypto_p256_import(der_bytes.data(), static_cast<int>(der_bytes.size())));
    }

    /**
     The imported keys and the public point, kept in `engine_state`.

     @param settled The import's envelope. @param engine_state An empty state, keyed after.
     @param point_bytes The point `public_of_scalar` gave.
     @return Nothing; `errc::not_supported`, `invalid_secret_key`, `backend_failure`.
    */
    [[nodiscard]] static boost::system::result<void> finish_import(
        browser::envelope const& settled, state& engine_state,
        std::array<std::uint8_t, 65> const& point_bytes) noexcept {
        if (!settled.ok()) {
            return browser::map_error(browser::operation_kind::import_secret, settled.error_name());
        }
        std::uint32_t const key_handle = settled.key_handle();
        if (key_handle == 0) {
            return error::backend_failure;
        }
        engine_state.key = browser::adopt_key(key_handle);
        engine_state.point = point_bytes;
        return {};
    }

    /**
     Imports a scalar, waiting by suspension (`p256_import`): its point computed, then its PKCS#8
     written once into secure memory and imported twice.

     @tparam Default The family's native default backend, which computes the point.
     @param engine_state An empty state. @param scalar_bytes The scalar, 0 < d < n (the family's
     header has checked it).
     @return Nothing; `cannot_suspend`, BearSSL's `backend_failure`, or `finish_import`'s errors.
    */
    template <class Default = default_backend_t<families::p256>>
    [[nodiscard]] static boost::system::result<void> import_secret(
        state& engine_state, std::span<std::uint8_t const, 32> scalar_bytes) noexcept {
        auto const allowed = browser::require_suspension();
        if (!allowed) {
            return allowed.error();
        }
        auto const point_bytes = public_of_scalar<Default>(scalar_bytes);
        if (!point_bytes) {
            return point_bytes.error();
        }
        secure::secret<p256_pkcs8_size> der_secret;
        write_p256_pkcs8(scalar_bytes, point_bytes.unsafe_value(), der_secret.writable());
        auto const started = start_import_pkcs8(der_secret);
        if (!started) {
            return started.error();
        }
        browser::envelope const settled(browser::wait(started.unsafe_value()));
        return finish_import(settled, engine_state, point_bytes.unsafe_value());
    }

    /**
     Whether an uncompressed point is on the curve (`p256_point`), by BearSSL, on public data.

     @tparam Default The family's native default backend.
     @param point_bytes 65 bytes whose first is 04. @return Whether the point is valid.
    */
    template <class Default = default_backend_t<families::p256>>
    [[nodiscard]] static bool valid_point(std::span<std::uint8_t const, 65> point_bytes) noexcept {
        return browser::p256_valid_point<Default>(point_bytes);
    }

    /**
     The y of a compressed point (`p256_point`), by BearSSL, on public data.

     @tparam Default The family's native default backend.
     @param parity_prefix 02 or 03. @param x_bytes x. @param y_output y, written on success.
     @return Whether x is a point's of that parity.
    */
    template <class Default = default_backend_t<families::p256>>
    [[nodiscard]] static bool decompress(std::uint8_t parity_prefix,
                                         std::span<std::uint8_t const, 32> x_bytes,
                                         std::span<std::uint8_t, 32> y_output) noexcept {
        return browser::p256_decompress<Default>(parity_prefix, x_bytes, y_output);
    }

    /**
     The public point (`p256_public`), kept in C++: no WebCrypto call.

     @param engine_state A keyed state. @param output_bytes 65 bytes. @return Nothing.
    */
    [[nodiscard]] static boost::system::result<void> public_key(
        state const& engine_state, std::span<std::uint8_t, 65> output_bytes) noexcept {
        std::ranges::copy(engine_state.point, output_bytes.begin());
        return {};
    }

    /**
     Starts an ECDSA signature of the whole message with SHA-256, its bytes copied at the call.

     @param engine_state A keyed state. @param message_bytes The message.
     @return The promise's handle; `invalid_state`, `key_on_another_thread`, `message_too_long`.
    */
    [[nodiscard]] static boost::system::result<std::uint32_t> start_sign(
        state const& engine_state, std::span<std::uint8_t const> message_bytes) noexcept {
        auto const usable = browser::require_key(engine_state.key);
        if (!usable) {
            return usable.error();
        }
        if (!browser::fits_int(message_bytes.size())) {
            return error::message_too_long;
        }
        if (browser::subtle_missing()) {
            return make_error_code(boost::system::errc::not_supported);
        }
        return static_cast<std::uint32_t>(
            webcpp_crypto_p256_sign(static_cast<int>(engine_state.key.handle), message_bytes.data(),
                                    static_cast<int>(message_bytes.size())));
    }

    /**
     WebCrypto's signature, r then s (IEEE P1363), into `signature_output`, as it gave it: the key
     pair makes S low.

     @param settled The signature's envelope. @param signature_output 64 bytes.
     @return Nothing; the mapped error, `backend_failure`.
    */
    [[nodiscard]] static boost::system::result<void> finish_sign(
        browser::envelope const& settled, std::span<std::uint8_t, 64> signature_output) noexcept {
        if (!settled.ok()) {
            return browser::map_error(browser::operation_kind::sign, settled.error_name());
        }
        if (settled.size() != signature_output.size() ||
            settled.copy_bytes(signature_output) != signature_output.size()) {
            return error::backend_failure;
        }
        return {};
    }

    /**
     Signs the whole message with SHA-256, waiting by suspension (`p256_ecdsa_message_signing`).

     @param engine_state A keyed state. @param message_bytes The message.
     @param signature_output 64 bytes, r then s. @return Nothing, or the error.
    */
    [[nodiscard]] static boost::system::result<void> sign_message(
        state const& engine_state, std::span<std::uint8_t const> message_bytes,
        std::span<std::uint8_t, 64> signature_output) noexcept {
        auto const allowed = browser::require_suspension();
        if (!allowed) {
            return allowed.error();
        }
        auto const started = start_sign(engine_state, message_bytes);
        if (!started) {
            return started.error();
        }
        browser::envelope const settled(browser::wait(started.unsafe_value()));
        return finish_sign(settled, signature_output);
    }

    /**
     Starts an ECDSA verification of the whole message with SHA-256, the bytes copied at the
     call; the policy's checks are the family's, made before (design D7).

     @param point_bytes The public point, valid. @param message_bytes The message.
     @param signature_bytes r then s, each in range.
     @return The promise's handle; `message_too_long`.
    */
    [[nodiscard]] static boost::system::result<std::uint32_t> start_verify(
        std::span<std::uint8_t const, 65> point_bytes, std::span<std::uint8_t const> message_bytes,
        std::span<std::uint8_t const, 64> signature_bytes) noexcept {
        if (!browser::fits_int(message_bytes.size())) {
            return error::message_too_long;
        }
        if (browser::subtle_missing()) {
            return make_error_code(boost::system::errc::not_supported);
        }
        return static_cast<std::uint32_t>(webcpp_crypto_p256_verify(
            point_bytes.data(), message_bytes.data(), static_cast<int>(message_bytes.size()),
            signature_bytes.data()));
    }

    /**
     WebCrypto's verdict.

     @param settled The verification's envelope.
     @return Nothing for a signature that verifies; `invalid_signature`, the mapped error.
    */
    [[nodiscard]] static boost::system::result<void> finish_verify(
        browser::envelope const& settled) noexcept {
        if (!settled.ok()) {
            return browser::map_error(browser::operation_kind::verify, settled.error_name());
        }
        std::array<std::uint8_t, 1> verdict{};
        if (settled.size() != verdict.size() || settled.copy_bytes(verdict) != verdict.size()) {
            return error::backend_failure;
        }
        if (verdict[0] != 1) {
            return error::invalid_signature;
        }
        return {};
    }

    /**
     Verifies a signature of the whole message, waiting by suspension
     (`p256_ecdsa_message_verifying`).

     @param point_bytes The public point. @param message_bytes The message.
     @param signature_bytes r then s.
     @return Nothing; `cannot_suspend`, `invalid_signature`, or the mapped error.
    */
    [[nodiscard]] static boost::system::result<void> verify_message(
        std::span<std::uint8_t const, 65> point_bytes, std::span<std::uint8_t const> message_bytes,
        std::span<std::uint8_t const, 64> signature_bytes) noexcept {
        auto const allowed = browser::require_suspension();
        if (!allowed) {
            return allowed.error();
        }
        auto const started = start_verify(point_bytes, message_bytes, signature_bytes);
        if (!started) {
            return started.error();
        }
        browser::envelope const settled(browser::wait(started.unsafe_value()));
        return finish_verify(settled);
    }

    /**
     Starts ECDH with a peer's point, its bytes copied at the call; webcrypto.js takes the private
     key at the call, so that the key pair's destruction before the agreement settles changes
     nothing.

     @param engine_state A keyed state. @param peer_point The peer's valid point.
     @return The promise's handle; `invalid_state`, `key_on_another_thread`.
    */
    [[nodiscard]] static boost::system::result<std::uint32_t> start_agree(
        state const& engine_state, std::span<std::uint8_t const, 65> peer_point) noexcept {
        auto const usable = browser::require_key(engine_state.key);
        if (!usable) {
            return usable.error();
        }
        if (browser::subtle_missing()) {
            return make_error_code(boost::system::errc::not_supported);
        }
        return static_cast<std::uint32_t>(
            webcpp_crypto_p256_agree(static_cast<int>(engine_state.key.handle), peer_point.data()));
    }

    /**
     The shared point's x into `shared_output`, written only on success.

     @param settled The agreement's envelope. @param shared_output 32 bytes.
     @return Nothing; the mapped error (`invalid_public_key`, `backend_failure`).
    */
    [[nodiscard]] static boost::system::result<void> finish_agree(
        browser::envelope const& settled, std::span<std::uint8_t, 32> shared_output) noexcept {
        if (!settled.ok()) {
            return browser::map_error(browser::operation_kind::agree_p256, settled.error_name());
        }
        secure::secret<32> shared_bytes;
        if (settled.size() != shared_output.size() ||
            settled.copy_bytes(shared_bytes.writable()) != shared_output.size()) {
            return error::backend_failure;
        }
        std::ranges::copy(shared_bytes.bytes(), shared_output.begin());
        return {};
    }

    /**
     ECDH's x with a peer's point, waiting by suspension (`p256_ecdh`).

     @param engine_state A keyed state. @param peer_point The peer's valid point.
     @param shared_output 32 bytes. @return Nothing, or the error.
    */
    [[nodiscard]] static boost::system::result<void> ecdh_x(
        state const& engine_state, std::span<std::uint8_t const, 65> peer_point,
        std::span<std::uint8_t, 32> shared_output) noexcept {
        auto const allowed = browser::require_suspension();
        if (!allowed) {
            return allowed.error();
        }
        auto const started = start_agree(engine_state, peer_point);
        if (!started) {
            return started.error();
        }
        browser::envelope const settled(browser::wait(started.unsafe_value()));
        return finish_agree(settled, shared_output);
    }

    /**
     Moves the keys and the point into an empty state; the source is empty.

     @param target_state An empty state. @param source_state A keyed state, emptied.
    */
    static void move(state& target_state, state& source_state) noexcept {
        target_state.key = std::exchange(source_state.key, browser_key_state{});
        target_state.point = std::exchange(source_state.point, {});
    }

    /**
     Deletes the keys from the table; the state is empty.

     @param engine_state Any state.
    */
    static void reset(state& engine_state) noexcept {
        browser::reset_key(engine_state.key);
        engine_state.point = {};
    }
};

/** The browser's P-256 engine by the name design D3 gives it. */
using browser_p256_engine = p_curve_engine<families::p256, backends::browser>;

static_assert(backend::p256_import<browser_p256_engine>);
static_assert(!backend::p256_generate<browser_p256_engine>);
static_assert(backend::p256_public<browser_p256_engine>);
static_assert(backend::p256_point<browser_p256_engine>);
static_assert(backend::p256_ecdsa_message_signing<browser_p256_engine>);
static_assert(backend::p256_ecdsa_message_verifying<browser_p256_engine>);
static_assert(!backend::p256_ecdsa_signing<browser_p256_engine>);
static_assert(!backend::p256_ecdsa_verifying<browser_p256_engine>);
static_assert(backend::p256_ecdh<browser_p256_engine>);
static_assert(!backend::p256_export<browser_p256_engine>);
// The specialisation marker (design D5, R7): a capability of the table.
template <>
inline constexpr bool specialized_engine_v<browser_p256_engine> = true;

/**
 The operations of the browser backend that complete by themselves (`async.hpp`'s shapes), each
 `browser::async_settle` over its engine's `start_*` and `finish_*` (design D3, D9): AES-GCM's,
 Ed25519's, X25519's and P-256's.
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

    /**
     Ed25519's key pair of a seed, imported: at the call, under the public function's guard, the
     seed's size, its PKCS#8 written into secure memory the operation owns, and the public key of
     that PKCS#8's seed, computed by the family's native default backend (design D6, owner decision
     8); the PKCS#8's import at the initiation. The seed is read once, at the call: a deferred
     operation launched after its buffer changed imports the seed it was given.

     @tparam Keypair `curves::ed25519::basic_keypair<backends::browser>`.
     @param completion_executor An io_context's executor. @param secret_bytes The seed, read at
     the call. @param completion_token The completion token, `void(error_code, Keypair)`.
     @return What the completion token's `async_result` gives.
    */
    template <class Keypair, class Executor, class CompletionToken>
        requires is_ed25519_keypair_v<Keypair>
    static auto from_secret(Executor const& completion_executor,
                            std::span<std::uint8_t const> secret_bytes,
                            CompletionToken&& completion_token) {
        using engine = browser_ed25519_engine;
        secure::secret<engine::pkcs8_size> der_secret;
        boost::system::result<std::array<std::uint8_t, 32>> public_bytes = error::invalid_key_size;
        if (secret_bytes.size() == Keypair::seed_size) {
            engine::write_pkcs8(secret_bytes.template first<32>(), der_secret);
            public_bytes = engine::public_of_seed(engine::seed_of(der_secret));
        }
        return browser::async_settle<Keypair>(
            completion_executor,
            [der = std::move(der_secret),
             public_bytes]() noexcept -> boost::system::result<std::uint32_t> {
                if (!public_bytes) {
                    return public_bytes.error();
                }
                return engine::start_import_pkcs8(der);
            },
            [public_bytes](browser::envelope const& settled, Keypair& made) noexcept {
                if (!public_bytes) {
                    // Never reached: start refused, and no envelope settled.
                    return boost::system::result<void>(public_bytes.error());
                }
                auto const imported = engine::finish_import(
                    settled, async_access::engine_state(made), public_bytes.unsafe_value());
                if (imported) {
                    async_access::mark_keyed(made);
                }
                return imported;
            },
            std::forward<CompletionToken>(completion_token));
    }

    /**
     Ed25519's key pair WebCrypto draws, `generateKey`, its public key read once.

     @tparam Keypair `curves::ed25519::basic_keypair<backends::browser>`.
     @param completion_executor An io_context's executor. @param completion_token The completion
     token, `void(error_code, Keypair)`.
     @return What the completion token's `async_result` gives.
    */
    template <class Keypair, class Executor, class CompletionToken>
        requires is_ed25519_keypair_v<Keypair>
    static auto generate(Executor const& completion_executor, CompletionToken&& completion_token) {
        using engine = browser_ed25519_engine;
        return browser::async_settle<Keypair>(
            completion_executor, []() noexcept { return engine::start_generate(); },
            [](browser::envelope const& settled, Keypair& made) noexcept {
                auto const generated =
                    engine::finish_generate(settled, async_access::engine_state(made));
                if (generated) {
                    async_access::mark_keyed(made);
                }
                return generated;
            },
            std::forward<CompletionToken>(completion_token));
    }

    /**
     X25519's key pair of a secret key, imported: at the call, under the public function's guard,
     the key's size, its PKCS#8 written into secure memory the operation owns, and the public key of
     that PKCS#8's secret key, computed by the family's native default backend (design D6, owner
     decision 8); the PKCS#8's import at the initiation. The secret key is read once, at the call.

     @tparam Keypair `curves::x25519::basic_keypair<backends::browser>`.
     @param completion_executor An io_context's executor. @param secret_bytes The secret key, read
     at the call. @param completion_token The completion token, `void(error_code, Keypair)`.
     @return What the completion token's `async_result` gives.
    */
    template <class Keypair, class Executor, class CompletionToken>
        requires is_x25519_keypair_v<Keypair>
    static auto from_secret(Executor const& completion_executor,
                            std::span<std::uint8_t const> secret_bytes,
                            CompletionToken&& completion_token) {
        using engine = browser_x25519_engine;
        secure::secret<engine::pkcs8_size> der_secret;
        boost::system::result<std::array<std::uint8_t, 32>> public_bytes = error::invalid_key_size;
        if (secret_bytes.size() == Keypair::secret_key_size) {
            engine::write_pkcs8(secret_bytes.template first<32>(), der_secret);
            public_bytes = engine::public_of_secret(engine::secret_of(der_secret));
        }
        return browser::async_settle<Keypair>(
            completion_executor,
            [der = std::move(der_secret),
             public_bytes]() noexcept -> boost::system::result<std::uint32_t> {
                if (!public_bytes) {
                    return public_bytes.error();
                }
                return engine::start_import_pkcs8(der);
            },
            [public_bytes](browser::envelope const& settled, Keypair& made) noexcept {
                if (!public_bytes) {
                    // Never reached: start refused, and no envelope settled.
                    return boost::system::result<void>(public_bytes.error());
                }
                auto const imported = engine::finish_import(
                    settled, async_access::engine_state(made), public_bytes.unsafe_value());
                if (!imported) {
                    return imported;
                }
                return async_access::mark_keyed_with_public(made);
            },
            std::forward<CompletionToken>(completion_token));
    }

    /**
     X25519's key pair WebCrypto draws, `generateKey`, its public key read once.

     @tparam Keypair `curves::x25519::basic_keypair<backends::browser>`.
     @param completion_executor An io_context's executor. @param completion_token The completion
     token, `void(error_code, Keypair)`.
     @return What the completion token's `async_result` gives.
    */
    template <class Keypair, class Executor, class CompletionToken>
        requires is_x25519_keypair_v<Keypair>
    static auto generate(Executor const& completion_executor, CompletionToken&& completion_token) {
        using engine = browser_x25519_engine;
        return browser::async_settle<Keypair>(
            completion_executor, []() noexcept { return engine::start_generate(); },
            [](browser::envelope const& settled, Keypair& made) noexcept {
                auto const generated =
                    engine::finish_generate(settled, async_access::engine_state(made));
                if (!generated) {
                    return generated;
                }
                return async_access::mark_keyed_with_public(made);
            },
            std::forward<CompletionToken>(completion_token));
    }

    /**
     X25519's shared secret with a peer's public key: the key and its thread at the initiation, the
     peer's bytes copied there; `weak_public_key` for an all-zero result, as the synchronous form.

     @param completion_executor An io_context's executor. @param key_pair The key pair, the
     caller's until the completion. @param peer_key The peer's public key, read at the initiation.
     @param completion_token The completion token, `void(error_code, secure::secret<32>)`.
     @return What the completion token's `async_result` gives.
    */
    template <class Executor, class CompletionToken>
    static auto agree(Executor const& completion_executor,
                      curves::x25519::basic_keypair<backends::browser> const& key_pair,
                      curves::x25519::public_key const& peer_key,
                      CompletionToken&& completion_token) {
        using engine = browser_x25519_engine;
        using shared_type = secure::secret<32>;
        return browser::async_settle<shared_type>(
            completion_executor,
            [&key_pair, &peer_key]() noexcept {
                return engine::start_agree(async_access::engine_state(key_pair), peer_key.bytes());
            },
            [](browser::envelope const& settled, shared_type& shared_output) noexcept {
                return engine::finish_agree(settled, shared_output.writable());
            },
            std::forward<CompletionToken>(completion_token));
    }

    /**
     P-256's key pair of a scalar, imported twice (design R9): at the call, under the public
     function's guard, the scalar's size and range, its point, computed by the family's native
     default backend (owner decision 8), and its PKCS#8, written into secure memory the operation
     owns; the PKCS#8's imports at the initiation. The scalar is read once, at the call.

     @tparam Keypair `curves::p256::basic_keypair<backends::browser>`.
     @param completion_executor An io_context's executor. @param secret_bytes The scalar, read at
     the call. @param completion_token The completion token, `void(error_code, Keypair)`.
     @return What the completion token's `async_result` gives.
    */
    template <class Keypair, class Executor, class CompletionToken>
        requires is_p256_keypair_v<Keypair>
    static auto from_secret(Executor const& completion_executor,
                            std::span<std::uint8_t const> secret_bytes,
                            CompletionToken&& completion_token) {
        return import_p256<Keypair>(completion_executor, prepared_p256<Keypair>(secret_bytes),
                                    std::forward<CompletionToken>(completion_token));
    }

    /**
     P-256's key pair of a fresh scalar (owner decision 10): at the call, the scalar drawn by the
     key pair's own draw (`drawn_scalar`), as the synchronous `generate` draws it, then imported
     as `from_secret` imports it; the scalar's copy is wiped once its PKCS#8 is written. A runtime
     without WebCrypto refuses before the draw (`drawable`), as the synchronous form does.

     @tparam Keypair `curves::p256::basic_keypair<backends::browser>`.
     @param completion_executor An io_context's executor. @param completion_token The completion
     token, `void(error_code, Keypair)`.
     @return What the completion token's `async_result` gives.
    */
    template <class Keypair, class Executor, class CompletionToken>
        requires is_p256_keypair_v<Keypair>
    static auto generate(Executor const& completion_executor, CompletionToken&& completion_token) {
        secure::secret<Keypair::secret_key_size> scalar_bytes;
        auto const drawable = synchronous_wait<backends::browser>::drawable();
        auto const drawn = drawable ? async_access::drawn_scalar<Keypair>(scalar_bytes) : drawable;
        return import_p256<Keypair>(
            completion_executor,
            drawn ? prepared_p256<Keypair>(scalar_bytes.bytes()) : refused_p256(drawn.error()),
            std::forward<CompletionToken>(completion_token));
    }

    /**
     P-256's ECDSA signature of the whole message with SHA-256: the key and its thread at the
     initiation; the signature made low S at the completion, as the synchronous form makes it.

     @param completion_executor An io_context's executor. @param key_pair The key pair, the
     caller's until the completion. @param message_bytes The message, read at the initiation.
     @param completion_token The completion token, `void(error_code, ecdsa_signature)`.
     @return What the completion token's `async_result` gives.
    */
    template <class Executor, class CompletionToken>
    static auto sign(Executor const& completion_executor,
                     curves::p256::basic_keypair<backends::browser> const& key_pair,
                     signing_schemes::ecdsa_sha256_t /*signing_scheme*/,
                     std::span<std::uint8_t const> message_bytes,
                     CompletionToken&& completion_token) {
        using engine = browser_p256_engine;
        using keypair_type = curves::p256::basic_keypair<backends::browser>;
        using signature_type = curves::p256::ecdsa_signature;
        return browser::async_settle<signature_type>(
            completion_executor,
            [&key_pair, message_bytes]() noexcept {
                return engine::start_sign(async_access::engine_state(key_pair), message_bytes);
            },
            [](browser::envelope const& settled, signature_type& signature_output) noexcept {
                std::array<std::uint8_t, 64> signature_bytes{};
                auto const signed_bytes = engine::finish_sign(settled, signature_bytes);
                if (signed_bytes) {
                    signature_output = async_access::low_s_signature<keypair_type>(signature_bytes);
                }
                return signed_bytes;
            },
            std::forward<CompletionToken>(completion_token));
    }

    /**
     P-256's ECDSA verification of the whole message with SHA-256, the policy applied before by
     `async.hpp` (`p256_engine_verify_initiation`, design D7): the bytes copied at the
     initiation, then WebCrypto's verification of the public point, imported once and cached (R8).

     @tparam Policy `verification_policies::low_s_only_t` or `any_s_t`.
     @param completion_executor An io_context's executor. @param signature_value The signature,
     copied. @param message_bytes The message, read at the initiation. @param public_key The
     public key, copied. @param completion_token The completion token, `void(error_code)`.
     @return What the completion token's `async_result` gives.
    */
    template <class Executor, class Policy, class CompletionToken>
    static auto verify(Executor const& completion_executor,
                       signing_schemes::ecdsa_sha256_t /*signing_scheme*/,
                       Policy /*verification_policy*/,
                       curves::p256::ecdsa_signature const& signature_value,
                       std::span<std::uint8_t const> message_bytes,
                       curves::p256::basic_public_key<backends::browser> const& public_key,
                       CompletionToken&& completion_token) {
        using engine = browser_p256_engine;
        return browser::async_settle<void>(
            completion_executor,
            [signature_value, message_bytes, public_key]() noexcept {
                return engine::start_verify(p_curve_access::point(public_key), message_bytes,
                                            signature_value.bytes());
            },
            [](browser::envelope const& settled) noexcept {
                return engine::finish_verify(settled);
            },
            std::forward<CompletionToken>(completion_token));
    }

    /**
     P-256's ECDH x with a peer's public key: the key and its thread at the initiation, the
     peer's point copied there.

     @param completion_executor An io_context's executor. @param key_pair The key pair, the
     caller's until the completion. @param peer_key The peer's public key, read at the
     initiation. @param completion_token The completion token, `void(error_code,
     secure::secret<32>)`.
     @return What the completion token's `async_result` gives.
    */
    template <class Executor, class CompletionToken>
    static auto agree(Executor const& completion_executor,
                      curves::p256::basic_keypair<backends::browser> const& key_pair,
                      curves::p256::basic_public_key<backends::browser> const& peer_key,
                      CompletionToken&& completion_token) {
        using engine = browser_p256_engine;
        using shared_type = secure::secret<32>;
        return browser::async_settle<shared_type>(
            completion_executor,
            [&key_pair, &peer_key]() noexcept {
                return engine::start_agree(async_access::engine_state(key_pair),
                                           p_curve_access::point(peer_key));
            },
            [](browser::envelope const& settled, shared_type& shared_output) noexcept {
                return engine::finish_agree(settled, shared_output.writable());
            },
            std::forward<CompletionToken>(completion_token));
    }

    /**
     Ed25519's signature of the whole message: the key and its thread at the initiation.

     @param completion_executor An io_context's executor. @param key_pair The key pair, the
     caller's until the completion. @param message_bytes The message, read at the initiation.
     @param completion_token The completion token, `void(error_code, signature)`.
     @return What the completion token's `async_result` gives.
    */
    template <class Executor, class CompletionToken>
    static auto sign(Executor const& completion_executor,
                     curves::ed25519::basic_keypair<backends::browser> const& key_pair,
                     signing_schemes::eddsa_t /*signing_scheme*/,
                     std::span<std::uint8_t const> message_bytes,
                     CompletionToken&& completion_token) {
        using engine = browser_ed25519_engine;
        using signature_type = curves::ed25519::signature;
        return browser::async_settle<signature_type>(
            completion_executor,
            [&key_pair, message_bytes]() noexcept {
                return engine::start_sign(async_access::engine_state(key_pair), message_bytes);
            },
            [](browser::envelope const& settled, signature_type& signature_output) noexcept {
                std::array<std::uint8_t, 64> signature_bytes{};
                auto const signed_bytes = engine::finish_sign(settled, signature_bytes);
                if (signed_bytes) {
                    signature_output = signature_access::of<signature_type>(signature_bytes);
                }
                return signed_bytes;
            },
            std::forward<CompletionToken>(completion_token));
    }

    /**
     Ed25519's verification under the policy `canonical`: its checks at the initiation, a failure
     `invalid_signature` without a WebCrypto call (design D7), then WebCrypto's.

     @param completion_executor An io_context's executor. @param signature_value The signature,
     copied. @param message_bytes The message, read at the initiation. @param public_key The
     public key, copied. @param completion_token The completion token, `void(error_code)`.
     @return What the completion token's `async_result` gives.
    */
    template <class Executor, class CompletionToken>
    static auto verify(Executor const& completion_executor,
                       signing_schemes::eddsa_t /*signing_scheme*/,
                       verification_policies::canonical_t /*verification_policy*/,
                       curves::ed25519::signature const& signature_value,
                       std::span<std::uint8_t const> message_bytes,
                       curves::ed25519::public_key const& public_key,
                       CompletionToken&& completion_token) {
        using engine = browser_ed25519_engine;
        return browser::async_settle<void>(
            completion_executor,
            [signature_value, message_bytes, public_key]() noexcept {
                auto const key_bytes = public_key.bytes();
                return engine::start_verify(key_bytes, message_bytes, signature_value.bytes());
            },
            [](browser::envelope const& settled) noexcept {
                return engine::finish_verify(settled);
            },
            std::forward<CompletionToken>(completion_token));
    }

private:
    /** What an asynchronous P-256 import owns from the call: the point, or the refusal, and the
     * DER. */
    struct p256_import_material {
        /** The public point, or the error that refuses the import before WebCrypto. */
        boost::system::result<std::array<std::uint8_t, 65>> point = error::backend_failure;
        /** The PKCS#8, written when `point` holds a value. */
        secure::secret<p256_pkcs8_size> der;
    };

    /**
     The material of an import refused before WebCrypto.

     @param refusal The error. @return The material, which holds no PKCS#8.
    */
    [[nodiscard]] static p256_import_material refused_p256(
        boost::system::error_code refusal) noexcept {
        p256_import_material refused;
        refused.point = refusal;
        return refused;
    }

    /**
     The material of a P-256 import of `secret_bytes`, under the public function's guard: the
     size (`invalid_key_size`) and the range (`invalid_secret_key`) as `from_secret` checks them,
     the point computed and the PKCS#8 written.

     @tparam Keypair `curves::p256::basic_keypair<backends::browser>`: a parameter, so that the
     native default's refusal speaks only where a key pair is imported.
     @param secret_bytes The scalar. @return The material, or its refusal.
    */
    template <class Keypair>
    [[nodiscard]] static p256_import_material prepared_p256(
        std::span<std::uint8_t const> secret_bytes) noexcept {
        using engine = browser_p256_engine;
        if (secret_bytes.size() != Keypair::secret_key_size) {
            return refused_p256(error::invalid_key_size);
        }
        auto const scalar_bytes = secret_bytes.first<Keypair::secret_key_size>();
        if (!p_curve_scalar_valid(scalar_bytes, p_curve_traits<families::p256>::order)) {
            return refused_p256(error::invalid_secret_key);
        }
        p256_import_material prepared;
        prepared.point = engine::public_of_scalar(scalar_bytes);
        if (prepared.point) {
            write_p256_pkcs8(scalar_bytes, prepared.point.unsafe_value(), prepared.der.writable());
        }
        return prepared;
    }

    /**
     The import of prepared material at the initiation: its refusal posted, before any WebCrypto
     call, or the PKCS#8's two imports, the key pair keyed when they settle.

     @tparam Keypair `curves::p256::basic_keypair<backends::browser>`.
     @param completion_executor An io_context's executor. @param prepared The material, which the
     operation owns. @param completion_token The completion token, `void(error_code, Keypair)`.
     @return What the completion token's `async_result` gives.
    */
    template <class Keypair, class Executor, class CompletionToken>
    static auto import_p256(Executor const& completion_executor, p256_import_material prepared,
                            CompletionToken&& completion_token) {
        using engine = browser_p256_engine;
        auto const point_bytes = prepared.point;
        return browser::async_settle<Keypair>(
            completion_executor,
            [der = std::move(prepared.der),
             point_bytes]() noexcept -> boost::system::result<std::uint32_t> {
                if (!point_bytes) {
                    return point_bytes.error();
                }
                return engine::start_import_pkcs8(der);
            },
            [point_bytes](browser::envelope const& settled, Keypair& made) noexcept {
                if (!point_bytes) {
                    // Never reached: start refused, and no envelope settled.
                    return boost::system::result<void>(point_bytes.error());
                }
                auto const imported = engine::finish_import(
                    settled, async_access::engine_state(made), point_bytes.unsafe_value());
                if (imported) {
                    async_access::mark_keyed(made);
                }
                return imported;
            },
            std::forward<CompletionToken>(completion_token));
    }
};

}  // namespace webcpp::crypto::detail

#endif

#endif
