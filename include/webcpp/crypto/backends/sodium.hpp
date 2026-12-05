// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The backend libsodium: libsodium 1.0.22's own C code, built from its sources by
 `/third_party//sodium`, the one copy webcpp::hash and webcpp::crypto share.

 @see "The backends", in the guide.
*/
#ifndef WEBCPP_CRYPTO_BACKENDS_SODIUM_HPP
#define WEBCPP_CRYPTO_BACKENDS_SODIUM_HPP

#include <webcpp/crypto/config.hpp>

#ifndef WEBCPP_CRYPTO_HAS_SODIUM
// clang-format off
#error "webcpp::crypto: the backend libsodium is used and not linked. In the program's Jamfile, add /third_party//sodium beside /webcpp/crypto//crypto, as in: exe app : app.cpp /webcpp/crypto//crypto /third_party//sodium ; (without b2: define WEBCPP_CRYPTO_HAS_SODIUM=1 and link libsodium built with webcpp's src/canary_sodium.c)"
// clang-format on
#else

#include <webcpp/crypto/detail/canary.h>
#include <webcpp/crypto/detail/backend/symmetric.hpp>
#include <webcpp/crypto/detail/capabilities.hpp>
#include <webcpp/crypto/detail/engines.hpp>
#include <webcpp/crypto/detail/families.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/secure/declassify.hpp>
#include <webcpp/secure/erase_secret.hpp>

#include <sodium/core.h>  // through /third_party//sodium, as webcpp::hash's header does
#include <sodium/crypto_aead_chacha20poly1305.h>
#include <sodium/crypto_aead_xchacha20poly1305.h>
#include <sodium/crypto_onetimeauth_poly1305.h>
#include <sodium/crypto_secretbox.h>
#include <sodium/crypto_secretbox_xchacha20poly1305.h>
#include <sodium/crypto_stream_chacha20.h>
#include <boost/hash2/digest.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <string_view>

#ifdef __EMSCRIPTEN__  // crypto's entropy, libsodium's generator there
#include <webcpp/crypto/detail/entropy.hpp>

#include <sodium/randombytes.h>

#include <atomic>
#include <bit>
#include <cstddef>
#include <mutex>
#endif

/** The canary's name, which every libsodium function of webcpp::crypto reads. */
#define WEBCPP_CRYPTO_DETAIL_SODIUM_CANARY \
    WEBCPP_CRYPTO_DETAIL_CANARY(sodium, WEBCPP_CRYPTO_SODIUM_COMMIT, portable)

#ifdef _MSC_VER
#pragma detect_mismatch(            \
    "webcpp_crypto_backend_sodium", \
    WEBCPP_CRYPTO_DETAIL_MISMATCH_VALUE(sodium, WEBCPP_CRYPTO_SODIUM_COMMIT, portable))
#endif

// src/canary_sodium.c defines the canary with a constant, so its initialisation is static, never
// dynamic; constinit, on this declaration, states it.
extern "C" constinit const char WEBCPP_CRYPTO_DETAIL_SODIUM_CANARY;

namespace webcpp::crypto::backends {

/**
 * The backend libsodium (design D7).
 *
 * On Emscripten libsodium draws from crypto's entropy, `crypto.getRandomValues`. Until crypto
 * has initialised libsodium, every function on libsodium first draws a few bytes from it, and
 * returns `entropy_unavailable` when the draw fails, or `errc::not_supported` where there is no
 * generator at all, libsodium then left uninitialised for the next call; a function that draws
 * nothing (a signature, a key pair from its secret) then runs whatever the generator does. A sealed
 * box returns the same errors whenever its ephemeral key cannot be drawn.
 */
struct sodium {
    /** The backend's name, which the examples print. */
    static constexpr std::string_view name = "sodium";
};

}  // namespace webcpp::crypto::backends

namespace webcpp::crypto::detail {

#ifdef __EMSCRIPTEN__
// On Emscripten libsodium draws through its own JavaScript (randombytes.c): its stir, which
// sodium_init runs, throws "No secure random number generator found" when
// crypto.getRandomValues and node's randomBytes throw, and the throw unwinds through
// WebAssembly. crypto installs its own implementation instead, before the first sodium_init,
// which reads crypto's entropy (detail/entropy.hpp). Its buf returns void, so a failed draw is
// reported through the watch's state.

/** The state of the watches of one thread. */
struct sodium_draw_state {
    /** How many calls crypto observes are running: the depth of the watches. */
    int watched_depth = 0;
    /**
     * The error of a draw that failed inside the innermost watch that is running, or none:
     * `entropy_unavailable`, or `errc::not_supported` where there is no generator at all.
     */
    boost::system::error_code draw_error{};
};

/**
 * The state of this thread's watches, constant-initialised.
 *
 * @return This thread's state.
 */
[[nodiscard]] inline sodium_draw_state& sodium_draws() noexcept {
    thread_local sodium_draw_state thread_state;
    return thread_state;
}

/**
 * Watches the libsodium draws of one call crypto makes: while it lives, a failed draw is recorded
 * rather than fatal. A watch inside another keeps the outer one's failure.
 */
class sodium_draw_watch {
public:
    /** Starts watching, with no failure seen yet. */
    sodium_draw_watch() noexcept : state_(&sodium_draws()), outer_error_(state_->draw_error) {
        ++state_->watched_depth;
        state_->draw_error = {};
    }

    sodium_draw_watch(sodium_draw_watch const&) = delete;
    sodium_draw_watch& operator=(sodium_draw_watch const&) = delete;
    sodium_draw_watch(sodium_draw_watch&&) = delete;
    sodium_draw_watch& operator=(sodium_draw_watch&&) = delete;

    /** Stops watching; an outer watch still sees its own failure, and this one's. */
    ~sodium_draw_watch() {
        --state_->watched_depth;
        if (outer_error_) {
            state_->draw_error = outer_error_;
        }
    }

    /**
     * The error of a draw that failed since the watch started.
     *
     * @return The source's error, or none.
     */
    [[nodiscard]] boost::system::error_code draw_error() const noexcept {
        return state_->draw_error;
    }

private:
    sodium_draw_state* state_;
    boost::system::error_code outer_error_;
};

/**
 * Fills `output_data` from crypto's entropy: libsodium's `randombytes_buf`. When the draw fails
 * the bytes are zeroed; inside a watched call the failure is recorded for its caller, outside one
 * no caller could see it, so it ends the program through `sodium_misuse`, libsodium's own
 * reaction to a draw that cannot be made, rather than hand zeros on.
 *
 * @param output_data Where to write.
 * @param byte_count How many bytes.
 */
inline void sodium_entropy_buf(void* const output_data, std::size_t const byte_count) noexcept {
    auto const drawn = fill_from_system({static_cast<std::uint8_t*>(output_data), byte_count});
    if (!drawn) {
        sodium_draw_state& thread_state = sodium_draws();
        if (thread_state.watched_depth == 0) {
            sodium_misuse();
        }
        thread_state.draw_error = drawn.error();
    }
}

/**
 * libsodium's `randombytes_random`, which draws 4 bytes through @ref sodium_entropy_buf; their
 * copy on the stack is wiped before it returns.
 *
 * @return The bytes, read in the machine's order.
 */
inline std::uint32_t sodium_entropy_random() noexcept {
    std::array<std::uint8_t, sizeof(std::uint32_t)> drawn_bytes{};
    sodium_entropy_buf(drawn_bytes.data(), drawn_bytes.size());
    auto const drawn_value = std::bit_cast<std::uint32_t>(drawn_bytes);
    secure::erase_secret(drawn_bytes);
    return drawn_value;
}

/** Does nothing: crypto's entropy has no state to stir. libsodium's `randombytes_stir`. */
inline void sodium_entropy_stir() noexcept {}

/**
 * The implementation's name, libsodium's `randombytes_implementation_name`.
 *
 * @return "webcpp-crypto".
 */
inline char const* sodium_entropy_name() noexcept {
    return "webcpp-crypto";
}

/**
 * crypto's entropy as libsodium's generator. `uniform` and `close` are null: libsodium derives
 * `randombytes_uniform` from `random`, and there is nothing to close.
 *
 * Tip: no call crypto watches reaches `randombytes_uniform` (crypto_box_seal and sodium_init
 * draw through `buf` alone). libsodium's derived `uniform` draws until a value is not below
 * 2^32 mod its bound, so inside a watch, where a failed draw returns 0, it would loop for as long
 * as draws fail; outside one, the first failed draw ends the program before it loops.
 */
inline randombytes_implementation const sodium_entropy{
    .implementation_name = &sodium_entropy_name,
    .random = &sodium_entropy_random,
    .stir = &sodium_entropy_stir,
    .uniform = nullptr,
    .buf = &sodium_entropy_buf,
    .close = nullptr,
};
#else
/**
 * Off Emscripten libsodium draws from the system's generator itself, which ends the program when
 * it cannot: a watch sees no failure. No thread-local state either, whose first access on a
 * thread allocates on some platforms (macOS).
 */
class sodium_draw_watch {
public:
    /**
     * The error of a draw that failed since the watch started.
     *
     * @return None.
     */
    [[nodiscard]] boost::system::error_code draw_error() const noexcept { return draw_error_; }

private:
    boost::system::error_code draw_error_{};
};
#endif

/**
 Reads libsodium's canary and initialises libsodium, which every engine calls first.
 `sodium_init` is idempotent and takes libsodium's own lock; its state is libsodium's.

 On Emscripten, it first installs crypto's entropy as libsodium's generator, once. Then, until
 crypto has seen `sodium_init` succeed, it probes crypto's entropy with a small draw and, when
 the probe fails, returns its error without calling `sodium_init`: libsodium stays uninitialised
 and the next call tries again, so that libsodium never keeps a zero canary for the program's own
 `sodium_malloc` allocations (`sodium_init` draws that canary). In the narrow case where the probe
 succeeds and the canary's draw then fails, the watch around `sodium_init` returns that draw's
 error; libsodium is then initialised with a zero canary.

 @return Nothing; `backend_failure` when `sodium_init` returns -1; on Emscripten,
 `entropy_unavailable`, or `errc::not_supported` where there is no generator, when the probe or
 `sodium_init`'s draw failed.
*/
[[nodiscard]] inline boost::system::result<void> sodium_ready() noexcept {
    read_canary(WEBCPP_CRYPTO_DETAIL_SODIUM_CANARY);
#ifdef __EMSCRIPTEN__
    // Before the first sodium_init, whose stir would otherwise run libsodium's JavaScript; a
    // once_flag is constant-initialised, and a second thread waits until the first has set it.
    // Inside noexcept: libc++'s call_once throws only what its callable throws (it reports no
    // error of its own lock), and the callable, a C function that stores a pointer, throws
    // nothing.
    static std::once_flag installed_once;
    std::call_once(installed_once,
                   [] { static_cast<void>(randombytes_set_implementation(&sodium_entropy)); });
    // Whether crypto has seen sodium_init succeed, after which no probe is needed: a call that
    // draws nothing (a signature, a key pair from its secret) then runs whatever the source does.
    static std::atomic<bool> initialised_seen{false};
    if (!initialised_seen.load(std::memory_order_acquire)) {
        std::array<std::uint8_t, 4> probe_bytes{};
        auto const probed = fill_from_system(probe_bytes);
        secure::erase_secret(probe_bytes);
        if (!probed) {
            return probed.error();
        }
    }
#endif
    sodium_draw_watch const init_draws;
    if (sodium_init() < 0) {
        return error::backend_failure;
    }
    if (auto const init_error = init_draws.draw_error()) {
        return init_error;
    }
#ifdef __EMSCRIPTEN__
    initialised_seen.store(true, std::memory_order_release);
#endif
    return {};
}

/**
 Whether a libsodium function that checks a secret refused: its verdict, a tag that does not
 match or an all-zero shared secret, which webcpp reports and so branches on, here, where it is
 marked public for the constant-time checks (`secure::declassify`).

 @param returned_code What the function returned: 0, or -1 when it refused.
 @return Whether it refused.
*/
[[nodiscard]] inline bool sodium_refused(int returned_code) noexcept {
    // Not const: the comparison reads it again after the mark (secure::declassify's tip).
    // NOLINTNEXTLINE(misc-const-correctness): see above
    int call_verdict = returned_code;
    secure::declassify(call_verdict);
    return call_verdict != 0;
}

/** libsodium's detached functions of an AEAD family, which differ only by name. */
template <class Family>
struct sodium_aead_calls;

/** RFC 8439's ChaCha20-Poly1305: libsodium's `_ietf` functions. */
template <>
struct sodium_aead_calls<families::chacha20_poly1305> {
    /** Encrypts and computes the tag apart. */
    static constexpr auto encrypt_call = &crypto_aead_chacha20poly1305_ietf_encrypt_detached;
    /** Checks the tag apart, then decrypts. */
    static constexpr auto decrypt_call = &crypto_aead_chacha20poly1305_ietf_decrypt_detached;
};

/** The original ChaCha20-Poly1305: libsodium's functions without a suffix. */
template <>
struct sodium_aead_calls<families::chacha20_poly1305_original> {
    /** Encrypts and computes the tag apart. */
    static constexpr auto encrypt_call = &crypto_aead_chacha20poly1305_encrypt_detached;
    /** Checks the tag apart, then decrypts. */
    static constexpr auto decrypt_call = &crypto_aead_chacha20poly1305_decrypt_detached;
};

/** XChaCha20-Poly1305: libsodium's `xchacha20poly1305_ietf` functions. */
template <>
struct sodium_aead_calls<families::xchacha20_poly1305> {
    /** Encrypts and computes the tag apart. */
    static constexpr auto encrypt_call = &crypto_aead_xchacha20poly1305_ietf_encrypt_detached;
    /** Checks the tag apart, then decrypts. */
    static constexpr auto decrypt_call = &crypto_aead_xchacha20poly1305_ietf_decrypt_detached;
};

/** An AEAD's state on libsodium: the key, in the object, since libsodium takes it per call. */
template <class Family>
    requires requires { sodium_aead_calls<Family>::encrypt_call; }
struct aead_state<Family, backends::sodium> {
    /** The key. */
    std::array<unsigned char, 32> key{};
};

/**
 * An AEAD on libsodium, one template for the three ChaCha20-Poly1305 families. libsodium's
 * detached decryption checks the tag before it writes a byte, and zeroes the data when it
 * does not match; `aead` zeroes it too.
 */
template <class Family>
    requires requires { sodium_aead_calls<Family>::encrypt_call; }
struct aead_engine<Family, backends::sodium> {
    /** The state. */
    using state = aead_state<Family, backends::sodium>;
    /** libsodium's functions of the family. */
    using calls = sodium_aead_calls<Family>;

    /**
     * Initialises libsodium and keeps the key.
     *
     * @param engine_state The state.
     * @param key_bytes The key, 32 bytes (`aead` has checked its size).
     * @return Nothing; `backend_failure` when libsodium cannot start.
     */
    [[nodiscard]] static boost::system::result<void> init(
        state& engine_state, std::span<std::uint8_t const> key_bytes) noexcept {
        auto const library_ready = sodium_ready();
        if (!library_ready) {
            return library_ready;
        }
        std::ranges::copy(key_bytes, engine_state.key.begin());
        return {};
    }

    /**
     * Encrypts `data_bytes` in place and writes the tag; libsodium reads the nonce and the
     * associated data before it writes a byte of the ciphertext.
     *
     * @return Nothing; `backend_failure` when libsodium fails.
     */
    [[nodiscard]] static boost::system::result<void> seal(
        state& engine_state, std::span<std::uint8_t const> nonce_bytes,
        std::span<std::uint8_t const> associated_data, std::span<std::uint8_t> data_bytes,
        boost::hash2::digest<16>& tag_bytes) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SODIUM_CANARY);
        unsigned long long tag_length = 0;
        // libsodium encrypts in place when the output is the input (its documented contract);
        // an empty span's null data() is never read or written, since every stream of
        // ChaCha20 returns at once on no byte.
        if (calls::encrypt_call(data_bytes.data(), tag_bytes.data(), &tag_length, data_bytes.data(),
                                data_bytes.size(), associated_data.data(), associated_data.size(),
                                nullptr, nonce_bytes.data(), engine_state.key.data()) != 0) {
            return error::backend_failure;
        }
        return {};
    }

    /**
     * Checks the tag, then decrypts `data_bytes` in place.
     *
     * @return Nothing; `authentication_failed` when the tag does not match.
     */
    [[nodiscard]] static boost::system::result<void> open(
        state& engine_state, std::span<std::uint8_t const> nonce_bytes,
        std::span<std::uint8_t const> associated_data, std::span<std::uint8_t> data_bytes,
        std::array<std::uint8_t, 16> const& tag_bytes) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SODIUM_CANARY);
        // An empty span's null data() makes libsodium check the tag alone: its detached
        // decryptions return the verdict when the output is null, before clearing or decrypting
        // it.
        if (sodium_refused(calls::decrypt_call(data_bytes.data(), nullptr, data_bytes.data(),
                                               data_bytes.size(), tag_bytes.data(),
                                               associated_data.data(), associated_data.size(),
                                               nonce_bytes.data(), engine_state.key.data()))) {
            return error::authentication_failed;
        }
        return {};
    }

    /** Moves the key; the source is wiped. */
    static void move(state& target_state, state& source_state) noexcept {
        target_state.key = source_state.key;
        secure::erase_secret(source_state.key);
    }

    /** Wipes the key. */
    static void reset(state& engine_state) noexcept { secure::erase_secret(engine_state.key); }
};

static_assert(backend::aead<aead_engine<families::chacha20_poly1305, backends::sodium>,
                            families::chacha20_poly1305>);
static_assert(backend::aead<aead_engine<families::chacha20_poly1305_original, backends::sodium>,
                            families::chacha20_poly1305_original>);
static_assert(backend::aead<aead_engine<families::xchacha20_poly1305, backends::sodium>,
                            families::xchacha20_poly1305>);
// The specialisation marker (design D5, R7): a capability of the table, counted by
// capabilities_test.
template <>
inline constexpr bool
    specialized_engine_v<aead_engine<families::chacha20_poly1305, backends::sodium>> = true;
template <>
inline constexpr bool
    specialized_engine_v<aead_engine<families::chacha20_poly1305_original, backends::sodium>> =
        true;
template <>
inline constexpr bool
    specialized_engine_v<aead_engine<families::xchacha20_poly1305, backends::sodium>> = true;

/** ChaCha20's state on libsodium: the key, in the object, since libsodium takes it per call. */
template <>
struct stream_state<families::chacha20, backends::sodium> {
    /** The key. */
    std::array<unsigned char, 32> key{};
};

/**
 * RFC 8439's raw ChaCha20 on libsodium, `crypto_stream_chacha20_ietf_xor_ic`, in place.
 * libsodium's own bound on the counter, past which it aborts the program (`sodium_misuse`), is
 * the bound `basic_chacha20` checks before it calls `apply`, so it is never reached (design R6).
 */
template <>
struct stream_engine<families::chacha20, backends::sodium> {
    /** The state. */
    using state = stream_state<families::chacha20, backends::sodium>;

    /**
     * Initialises libsodium and keeps the key.
     *
     * @param engine_state The state.
     * @param key_bytes The key, 32 bytes (`basic_chacha20` has checked its size).
     * @return Nothing; `backend_failure` when libsodium cannot start.
     */
    [[nodiscard]] static boost::system::result<void> init(
        state& engine_state, std::span<std::uint8_t const> key_bytes) noexcept {
        auto const library_ready = sodium_ready();
        if (!library_ready) {
            return library_ready;
        }
        std::ranges::copy(key_bytes, engine_state.key.begin());
        return {};
    }

    /**
     * XORs the keystream from the block `initial_counter` into `data_bytes`, in place: libsodium's
     * xor functions take the output equal to the input.
     *
     * @param engine_state The state.
     * @param nonce_bytes The nonce, a copy of the caller's.
     * @param initial_counter The block counter of the first block.
     * @param data_bytes The data, not empty, within the counter.
     * @return Nothing; `backend_failure` when libsodium fails.
     */
    [[nodiscard]] static boost::system::result<void> apply(
        state& engine_state, std::span<std::uint8_t const, 12> nonce_bytes,
        std::uint32_t initial_counter, std::span<std::uint8_t> data_bytes) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SODIUM_CANARY);
        if (crypto_stream_chacha20_ietf_xor_ic(data_bytes.data(), data_bytes.data(),
                                               data_bytes.size(), nonce_bytes.data(),
                                               initial_counter, engine_state.key.data()) != 0) {
            return error::backend_failure;
        }
        return {};
    }

    /**
     * Moves the key into an empty state, and wipes the source.
     *
     * @param target_state An empty state.
     * @param source_state A keyed state, wiped.
     */
    static void move(state& target_state, state& source_state) noexcept {
        target_state.key = source_state.key;
        secure::erase_secret(source_state.key);
    }

    /**
     * Wipes the key; the state is empty.
     *
     * @param engine_state Any state.
     */
    static void reset(state& engine_state) noexcept { secure::erase_secret(engine_state.key); }
};

static_assert(backend::stream_cipher<stream_engine<families::chacha20, backends::sodium>,
                                     families::chacha20>);
// The specialisation marker (design D5, R7): a capability of the table, counted by
// capabilities_test.
template <>
inline constexpr bool specialized_engine_v<stream_engine<families::chacha20, backends::sodium>> =
    true;

/**
 * RFC 8439's Poly1305 on libsodium, `crypto_onetimeauth_poly1305`, one call per tag: libsodium
 * reads the key from the caller's bytes and wipes its own state (design D14).
 */
template <>
struct authenticator_engine<families::poly1305, backends::sodium> {
    /**
     * Writes the tag of `message_bytes` under `key_bytes`. An empty message, whose `data()` may be
     * null, is passed as a pointer to a byte of the engine's own with length 0 (R24).
     *
     * @param key_bytes The one-time key, 32 bytes.
     * @param message_bytes The message, of any length.
     * @param tag_bytes The tag's 16 bytes, written.
     * @return Nothing; `sodium_ready`'s error when libsodium cannot start (`backend_failure`; on
     * Emscripten `entropy_unavailable` or `errc::not_supported`); `backend_failure` when it fails.
     */
    [[nodiscard]] static boost::system::result<void> authenticate(
        std::span<std::uint8_t const, 32> key_bytes, std::span<std::uint8_t const> message_bytes,
        std::span<std::uint8_t, 16> tag_bytes) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SODIUM_CANARY);
        auto const library_ready = sodium_ready();
        if (!library_ready) {
            return library_ready;
        }
        static constexpr unsigned char empty_byte = 0;
        unsigned char const* const message_start =
            message_bytes.empty() ? &empty_byte : message_bytes.data();
        if (crypto_onetimeauth_poly1305(tag_bytes.data(), message_start, message_bytes.size(),
                                        key_bytes.data()) != 0) {
            return error::backend_failure;
        }
        return {};
    }
};

static_assert(backend::authenticator<authenticator_engine<families::poly1305, backends::sodium>,
                                     families::poly1305>);
// The specialisation marker (design D5, R7): a capability of the table, counted by
// capabilities_test.
template <>
inline constexpr bool
    specialized_engine_v<authenticator_engine<families::poly1305, backends::sodium>> = true;

/** libsodium's detached functions of a secret box family, which differ only by name. */
template <class Family>
struct sodium_secretbox_calls;

/** `crypto_secretbox`, XSalsa20-Poly1305. */
template <>
struct sodium_secretbox_calls<families::secretbox_xsalsa20poly1305> {
    /** Encrypts and computes the tag apart. */
    static constexpr auto encrypt_call = &crypto_secretbox_detached;
    /** Checks the tag apart, then decrypts. */
    static constexpr auto decrypt_call = &crypto_secretbox_open_detached;
};

/** `crypto_secretbox_xchacha20poly1305`. */
template <>
struct sodium_secretbox_calls<families::secretbox_xchacha20poly1305> {
    /** Encrypts and computes the tag apart. */
    static constexpr auto encrypt_call = &crypto_secretbox_xchacha20poly1305_detached;
    /** Checks the tag apart, then decrypts. */
    static constexpr auto decrypt_call = &crypto_secretbox_xchacha20poly1305_open_detached;
};

/**
 * Seals `data_bytes` in place with a secret box's detached function under a 32-byte key. libsodium
 * reads the nonce again after it writes the first bytes of the ciphertext, so a nonce that
 * lies in `data_bytes` is copied first; an empty span's null data() is never read or written.
 *
 * @return Nothing; `backend_failure` when libsodium fails.
 */
template <class Encrypt>
[[nodiscard]] boost::system::result<void> sodium_secretbox_seal(
    Encrypt encrypt_call, std::span<unsigned char const, 32> key_bytes,
    std::span<std::uint8_t const, 24> nonce_bytes, std::span<std::uint8_t> data_bytes,
    boost::hash2::digest<16>& tag_bytes) noexcept {
    std::array<unsigned char, 24> nonce_copy{};
    std::ranges::copy(nonce_bytes, nonce_copy.begin());
    if (encrypt_call(data_bytes.data(), tag_bytes.data(), data_bytes.data(), data_bytes.size(),
                     nonce_copy.data(), key_bytes.data()) != 0) {
        return error::backend_failure;
    }
    return {};
}

/**
 * Checks the tag, then decrypts `data_bytes` in place, with a secret box's detached function; the
 * nonce is copied first, as `sodium_secretbox_seal` says. An empty span's null data() makes
 * libsodium check the tag alone.
 *
 * @return Nothing; `authentication_failed` when the tag does not match.
 */
template <class Decrypt>
[[nodiscard]] boost::system::result<void> sodium_secretbox_open(
    Decrypt decrypt_call, std::span<unsigned char const, 32> key_bytes,
    std::span<std::uint8_t const, 24> nonce_bytes, std::span<std::uint8_t> data_bytes,
    std::array<std::uint8_t, 16> const& tag_bytes) noexcept {
    std::array<unsigned char, 24> nonce_copy{};
    std::ranges::copy(nonce_bytes, nonce_copy.begin());
    if (sodium_refused(decrypt_call(data_bytes.data(), data_bytes.data(), tag_bytes.data(),
                                    data_bytes.size(), nonce_copy.data(), key_bytes.data()))) {
        return error::authentication_failed;
    }
    return {};
}

/** A secret box's state on libsodium: the key, in the object, since libsodium takes it per call. */
template <class Family>
    requires requires { sodium_secretbox_calls<Family>::encrypt_call; }
struct secretbox_state<Family, backends::sodium> {
    /** The key. */
    std::array<unsigned char, 32> key{};
};

/**
 * A secret box on libsodium, `crypto_secretbox` and its XChaCha20 twin, without associated data.
 * libsodium's detached decryption checks the tag before it writes a byte; `basic_secretbox`
 * zeroes the data when it does not match.
 */
template <class Family>
    requires requires { sodium_secretbox_calls<Family>::encrypt_call; }
struct secretbox_engine<Family, backends::sodium> {
    /** The state. */
    using state = secretbox_state<Family, backends::sodium>;
    /** libsodium's functions of the family. */
    using calls = sodium_secretbox_calls<Family>;

    /**
     * Initialises libsodium and keeps the key.
     *
     * @return Nothing; `backend_failure` when libsodium cannot start.
     */
    [[nodiscard]] static boost::system::result<void> init(
        state& engine_state, std::span<std::uint8_t const> key_bytes) noexcept {
        auto const library_ready = sodium_ready();
        if (!library_ready) {
            return library_ready;
        }
        std::ranges::copy(key_bytes, engine_state.key.begin());
        return {};
    }

    /**
     * Encrypts `data_bytes` in place and writes the tag.
     *
     * @return Nothing; `backend_failure` when libsodium fails.
     */
    [[nodiscard]] static boost::system::result<void> seal(
        state& engine_state, std::span<std::uint8_t const, 24> nonce_bytes,
        std::span<std::uint8_t> data_bytes, boost::hash2::digest<16>& tag_bytes) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SODIUM_CANARY);
        return sodium_secretbox_seal(calls::encrypt_call,
                                     std::span<unsigned char const, 32>(engine_state.key),
                                     nonce_bytes, data_bytes, tag_bytes);
    }

    /**
     * Checks the tag, then decrypts `data_bytes` in place.
     *
     * @return Nothing; `authentication_failed` when the tag does not match.
     */
    [[nodiscard]] static boost::system::result<void> open(
        state& engine_state, std::span<std::uint8_t const, 24> nonce_bytes,
        std::span<std::uint8_t> data_bytes,
        std::array<std::uint8_t, 16> const& tag_bytes) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SODIUM_CANARY);
        return sodium_secretbox_open(calls::decrypt_call,
                                     std::span<unsigned char const, 32>(engine_state.key),
                                     nonce_bytes, data_bytes, tag_bytes);
    }

    /** Moves the key; the source is wiped. */
    static void move(state& target_state, state& source_state) noexcept {
        target_state.key = source_state.key;
        secure::erase_secret(source_state.key);
    }

    /** Wipes the key. */
    static void reset(state& engine_state) noexcept { secure::erase_secret(engine_state.key); }
};

static_assert(backend::authenticated_box<
              secretbox_engine<families::secretbox_xsalsa20poly1305, backends::sodium>,
              families::secretbox_xsalsa20poly1305>);
static_assert(backend::authenticated_box<
              secretbox_engine<families::secretbox_xchacha20poly1305, backends::sodium>,
              families::secretbox_xchacha20poly1305>);
// The specialisation marker (design D5, R7): a capability of the table, counted by
// capabilities_test.
template <>
inline constexpr bool
    specialized_engine_v<secretbox_engine<families::secretbox_xsalsa20poly1305, backends::sodium>> =
        true;
template <>
inline constexpr bool specialized_engine_v<
    secretbox_engine<families::secretbox_xchacha20poly1305, backends::sodium>> = true;

}  // namespace webcpp::crypto::detail

#endif  // WEBCPP_CRYPTO_HAS_SODIUM
#endif  // WEBCPP_CRYPTO_BACKENDS_SODIUM_HPP

// Ed25519 and Ed25519ph on libsodium, for a program that includes curves/ed25519.hpp, before
// this header or after it: outside the guard above, so that curves/ed25519.hpp, which includes
// this header last, gets them either way; a program that does not include it pays nothing.
// curves/ed25519.hpp defines WEBCPP_CRYPTO_DETAIL_ED25519_DECLARED once its declarations are,
// since it includes curves/x25519.hpp, which may include this header, before them.
#if defined(WEBCPP_CRYPTO_DETAIL_ED25519_DECLARED) && defined(WEBCPP_CRYPTO_HAS_SODIUM) && \
    !defined(WEBCPP_CRYPTO_BACKENDS_SODIUM_ED25519)
/** Defined once libsodium's Ed25519 engines are. */
#define WEBCPP_CRYPTO_BACKENDS_SODIUM_ED25519

#include <webcpp/crypto/detail/backend/ed25519.hpp>

#include <sodium/crypto_sign_ed25519.h>

#include <array>
#include <cstdint>
#include <span>

// libsodium's internal Ed25519, which its Ed25519ph calls with `prehashed` 1 once its own SHA-512
// state is final (crypto_sign/ed25519/sign_ed25519.c's crypto_sign_ed25519ph_final_create and
// _final_verify): declared with the signatures libsodium's private
// crypto_sign/ed25519/ref10/sign_ed25519_ref10.h gives them, since its public API cannot sign a
// digest the program already has (design D9, ruling P27). They link because webcpp builds libsodium
// from its sources, a static library, on every target; a libsodium that renamed them, or a prebuilt
// one that hid them, fails at the link, and RFC 8032's Ed25519ph vectors
// (test/ed25519ph_sodium_test.cpp) check what they compute.
extern "C" {
// libsodium's own names, which it reserves for itself and which no C++ name of webcpp's style
// spells:
// NOLINTBEGIN(bugprone-reserved-identifier,readability-identifier-naming)
int _crypto_sign_ed25519_detached(unsigned char* signature_bytes,
                                  unsigned long long* signature_size,
                                  unsigned char const* message_bytes,
                                  unsigned long long message_size, unsigned char const* secret_key,
                                  int prehashed_flag);
int _crypto_sign_ed25519_verify_detached(unsigned char const* signature_bytes,
                                         unsigned char const* message_bytes,
                                         unsigned long long message_size,
                                         unsigned char const* public_key, int prehashed_flag);
// NOLINTEND(bugprone-reserved-identifier,readability-identifier-naming)
}

namespace webcpp::crypto::detail {

/** What an Ed25519 key pair stores on libsodium. */
template <>
struct ed25519_state<families::ed25519, backends::sodium> {
    /** libsodium's secret key: the seed, then the public key. */
    std::array<unsigned char, crypto_sign_ed25519_SECRETKEYBYTES> secret_key{};
};

/** Ed25519 on libsodium: the policy `canonical`, `crypto_sign_ed25519_verify_detached`. */
template <>
struct ed25519_engine<families::ed25519, backends::sodium> {
    /** The key pair's state. */
    using state = ed25519_state<families::ed25519, backends::sodium>;

    /**
     * Makes the secret key of a seed, `crypto_sign_ed25519_seed_keypair` (`ed25519_import`).
     *
     * @return Nothing; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> import_secret(
        state& keyed_state, std::span<std::uint8_t const, 32> seed_bytes) noexcept {
        auto const library_ready = sodium_ready();
        if (!library_ready) {
            return library_ready;
        }
        std::array<unsigned char, crypto_sign_ed25519_PUBLICKEYBYTES> public_key{};
        if (crypto_sign_ed25519_seed_keypair(public_key.data(), keyed_state.secret_key.data(),
                                             seed_bytes.data()) != 0) {
            return error::backend_failure;
        }
        return {};
    }

    /**
     * The public key, the secret key's second half (`ed25519_public`).
     *
     * @return Nothing; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> public_key(
        state const& keyed_state, std::span<std::uint8_t, 32> output_bytes) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SODIUM_CANARY);
        if (crypto_sign_ed25519_sk_to_pk(output_bytes.data(), keyed_state.secret_key.data()) != 0) {
            return error::backend_failure;
        }
        return {};
    }

    /**
     * The seed, the secret key's first half, `crypto_sign_ed25519_sk_to_seed`
     * (`ed25519_export`).
     *
     * @return Nothing; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> export_secret(
        state const& keyed_state, std::span<std::uint8_t, 32> output_bytes) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SODIUM_CANARY);
        if (crypto_sign_ed25519_sk_to_seed(output_bytes.data(), keyed_state.secret_key.data()) !=
            0) {
            return error::backend_failure;
        }
        return {};
    }

    /**
     * Signs a message, `crypto_sign_ed25519_detached`.
     *
     * @return Nothing; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> sign(
        state const& keyed_state, std::span<std::uint8_t const> message_bytes,
        std::span<std::uint8_t, 64> output_bytes) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SODIUM_CANARY);
        if (crypto_sign_ed25519_detached(output_bytes.data(), nullptr, message_bytes.data(),
                                         message_bytes.size(),
                                         keyed_state.secret_key.data()) != 0) {
            return error::backend_failure;
        }
        return {};
    }

    /**
     * Verifies a signature, `crypto_sign_ed25519_verify_detached`: the policy `canonical`.
     *
     * @return Nothing; `invalid_signature`; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> verify(
        std::span<std::uint8_t const, 32> public_key, std::span<std::uint8_t const> message_bytes,
        std::span<std::uint8_t const, 64> signature_bytes) noexcept {
        auto const library_ready = sodium_ready();
        if (!library_ready) {
            return library_ready;
        }
        if (crypto_sign_ed25519_verify_detached(signature_bytes.data(), message_bytes.data(),
                                                message_bytes.size(), public_key.data()) != 0) {
            return error::invalid_signature;
        }
        return {};
    }

    /**
     * The X25519 secret key, `crypto_sign_ed25519_sk_to_curve25519`.
     *
     * @return Nothing; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> x25519_secret(
        state const& keyed_state, std::span<std::uint8_t, 32> output_bytes) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SODIUM_CANARY);
        if (crypto_sign_ed25519_sk_to_curve25519(output_bytes.data(),
                                                 keyed_state.secret_key.data()) != 0) {
            return error::backend_failure;
        }
        return {};
    }

    /**
     * The X25519 public key of an Ed25519 public key, `crypto_sign_ed25519_pk_to_curve25519`,
     * which refuses a key of small order, not on the curve or outside the main subgroup.
     *
     * @return Nothing; `invalid_public_key`; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> to_x25519_public(
        std::span<std::uint8_t const, 32> public_key,
        std::span<std::uint8_t, 32> output_bytes) noexcept {
        auto const library_ready = sodium_ready();
        if (!library_ready) {
            return library_ready;
        }
        if (crypto_sign_ed25519_pk_to_curve25519(output_bytes.data(), public_key.data()) != 0) {
            return error::invalid_public_key;
        }
        return {};
    }

    /** Moves a key: the target takes the source's secret key, and the source is wiped. */
    static void move(state& target_state, state& source_state) noexcept {
        target_state.secret_key = source_state.secret_key;
        secure::erase_secret(source_state.secret_key);
    }

    /** Wipes the secret key. */
    static void reset(state& keyed_state) noexcept { secure::erase_secret(keyed_state.secret_key); }
};

static_assert(backend::ed25519_import<ed25519_engine<families::ed25519, backends::sodium>>);
static_assert(backend::ed25519_public<ed25519_engine<families::ed25519, backends::sodium>>);
static_assert(backend::ed25519_export<ed25519_engine<families::ed25519, backends::sodium>>);
static_assert(backend::ed25519_signing<ed25519_engine<families::ed25519, backends::sodium>>);
static_assert(backend::ed25519_verifying<ed25519_engine<families::ed25519, backends::sodium>>);
static_assert(backend::ed25519_to_x25519<ed25519_engine<families::ed25519, backends::sodium>>);
// The specialisation marker (design D5, R7): a capability of the table, counted by
// capabilities_test.
template <>
inline constexpr bool specialized_engine_v<ed25519_engine<families::ed25519, backends::sodium>> =
    true;

/** What an Ed25519ph signer stores on libsodium: the message's SHA-512 state. */
template <>
struct ed25519ph_state<tags::ed25519ph, backends::sodium> {
    /** libsodium's state. */
    crypto_sign_ed25519ph_state hashing{};
};

/**
 * Ed25519ph on libsodium: a message given in pieces through `crypto_sign_ed25519ph_*`, and a
 * digest the program has through the internal Ed25519 those functions end in.
 */
template <>
struct ed25519ph_engine<tags::ed25519ph, backends::sodium> {
    /** The signer's state. */
    using state = ed25519ph_state<tags::ed25519ph, backends::sodium>;

    /**
     * Begins a message, `crypto_sign_ed25519ph_init`.
     *
     * @return Nothing; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> begin(state& begun_state) noexcept {
        auto const library_ready = sodium_ready();
        if (!library_ready) {
            return library_ready;
        }
        if (crypto_sign_ed25519ph_init(&begun_state.hashing) != 0) {
            return error::backend_failure;
        }
        return {};
    }

    /** Adds a piece, `crypto_sign_ed25519ph_update`, which cannot fail. */
    static void update(state& begun_state, std::span<std::uint8_t const> piece_bytes) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SODIUM_CANARY);
        static_cast<void>(crypto_sign_ed25519ph_update(&begun_state.hashing, piece_bytes.data(),
                                                       piece_bytes.size()));
    }

    /**
     * Signs the message, `crypto_sign_ed25519ph_final_create`.
     *
     * @return Nothing; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> sign(
        state& begun_state, ed25519_state<families::ed25519, backends::sodium> const& keyed_state,
        std::span<std::uint8_t, 64> output_bytes) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SODIUM_CANARY);
        if (crypto_sign_ed25519ph_final_create(&begun_state.hashing, output_bytes.data(), nullptr,
                                               keyed_state.secret_key.data()) != 0) {
            return error::backend_failure;
        }
        return {};
    }

    /**
     * Verifies a signature of the message, `crypto_sign_ed25519ph_final_verify`, the policy
     * `canonical`.
     *
     * @return Nothing; `invalid_signature`.
     */
    [[nodiscard]] static boost::system::result<void> verify(
        state& begun_state, std::span<std::uint8_t const, 32> public_key,
        std::span<std::uint8_t const, 64> signature_bytes) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SODIUM_CANARY);
        if (crypto_sign_ed25519ph_final_verify(&begun_state.hashing, signature_bytes.data(),
                                               public_key.data()) != 0) {
            return error::invalid_signature;
        }
        return {};
    }

    /**
     * Signs a message's SHA-512, Ed25519ph's digest, with a key pair: libsodium's internal
     * `_crypto_sign_ed25519_detached` with `prehashed` 1, the call
     * `crypto_sign_ed25519ph_final_create` makes with its state's digest (ruling P27; RFC 8032's
     * Ed25519ph vectors guard this dependency on libsodium's internals).
     *
     * @return Nothing; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> sign_digest(
        ed25519_state<families::ed25519, backends::sodium> const& keyed_state,
        std::span<std::uint8_t const, 64> digest_bytes,
        std::span<std::uint8_t, 64> output_bytes) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SODIUM_CANARY);
        // libsodium's internal function (ruling P27); the RFC 8032 Ed25519ph vectors guard it.
        if (_crypto_sign_ed25519_detached(output_bytes.data(), nullptr, digest_bytes.data(),
                                          digest_bytes.size(), keyed_state.secret_key.data(),
                                          1) != 0) {
            return error::backend_failure;
        }
        return {};
    }

    /**
     * Verifies Ed25519ph's signature of a message's SHA-512, `canonical`: libsodium's internal
     * `_crypto_sign_ed25519_verify_detached` with `prehashed` 1, the call
     * `crypto_sign_ed25519ph_final_verify` makes with its state's digest (ruling P27; RFC 8032's
     * Ed25519ph vectors guard this dependency on libsodium's internals).
     *
     * @return Nothing; `invalid_signature`; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> verify_digest(
        std::span<std::uint8_t const, 32> public_key,
        std::span<std::uint8_t const, 64> digest_bytes,
        std::span<std::uint8_t const, 64> signature_bytes) noexcept {
        auto const library_ready = sodium_ready();
        if (!library_ready) {
            return library_ready;
        }
        // libsodium's internal function (ruling P27); the RFC 8032 Ed25519ph vectors guard it.
        if (_crypto_sign_ed25519_verify_detached(signature_bytes.data(), digest_bytes.data(),
                                                 digest_bytes.size(), public_key.data(), 1) != 0) {
            return error::invalid_signature;
        }
        return {};
    }

    /** Wipes the message's state. */
    static void reset(state& begun_state) noexcept {
        secure::erase_secret(std::span(&begun_state.hashing, 1));
    }
};

static_assert(backend::ed25519ph<ed25519ph_engine<tags::ed25519ph, backends::sodium>,
                                 ed25519_engine<families::ed25519, backends::sodium>>);
// The specialisation marker (design D5, R7): a capability of the table, counted by
// capabilities_test.
template <>
inline constexpr bool specialized_engine_v<ed25519ph_engine<tags::ed25519ph, backends::sodium>> =
    true;

}  // namespace webcpp::crypto::detail

#endif  // Ed25519 on libsodium

// X25519 on libsodium, for a program that includes curves/x25519.hpp, before this header or
// after it, as Ed25519's above.
#if defined(WEBCPP_CRYPTO_CURVES_X25519_HPP) && defined(WEBCPP_CRYPTO_HAS_SODIUM) && \
    !defined(WEBCPP_CRYPTO_BACKENDS_SODIUM_X25519)
/** Defined once libsodium's X25519 engine is. */
#define WEBCPP_CRYPTO_BACKENDS_SODIUM_X25519

#include <webcpp/crypto/detail/backend/x25519.hpp>

#include <sodium/crypto_scalarmult_curve25519.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>

namespace webcpp::crypto::detail {

/** What an X25519 key pair stores on libsodium: its secret key. */
template <>
struct x25519_state<families::x25519, backends::sodium> {
    /** The secret key, as libsodium takes it. */
    std::array<std::uint8_t, 32> secret_key{};
};

/** X25519 on libsodium, `crypto_scalarmult_curve25519`. */
template <>
struct x25519_engine<families::x25519, backends::sodium> {
    /** The key pair's state. */
    using state = x25519_state<families::x25519, backends::sodium>;

    /**
     * Keeps a secret key (`x25519_import`): any 32 bytes are one, RFC 7748 clamping them where they
     * are used.
     *
     * @return Nothing; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> import_secret(
        state& keyed_state, std::span<std::uint8_t const, 32> secret_bytes) noexcept {
        auto const library_ready = sodium_ready();
        if (!library_ready) {
            return library_ready;
        }
        std::ranges::copy(secret_bytes, keyed_state.secret_key.begin());
        return {};
    }

    /**
     * The public key, `crypto_scalarmult_curve25519_base` (`x25519_public`).
     *
     * @return Nothing; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> public_key(
        state const& keyed_state, std::span<std::uint8_t, 32> output_bytes) noexcept {
        auto const library_ready = sodium_ready();
        if (!library_ready) {
            return library_ready;
        }
        if (crypto_scalarmult_curve25519_base(output_bytes.data(), keyed_state.secret_key.data()) !=
            0) {
            return error::backend_failure;
        }
        return {};
    }

    /**
     * The secret key back (`x25519_export`).
     *
     * @return Nothing.
     */
    [[nodiscard]] static boost::system::result<void> export_secret(
        state const& keyed_state, std::span<std::uint8_t, 32> output_bytes) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SODIUM_CANARY);
        std::ranges::copy(keyed_state.secret_key, output_bytes.begin());
        return {};
    }

    /**
     * The shared secret, `crypto_scalarmult_curve25519`, which returns -1 for an all-zero
     * result (`x25519_agreement`).
     *
     * @return Nothing; `weak_public_key`; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> agree(
        state const& keyed_state, std::span<std::uint8_t const, 32> peer_public_key,
        std::span<std::uint8_t, 32> output_bytes) noexcept {
        auto const library_ready = sodium_ready();
        if (!library_ready) {
            return library_ready;
        }
        if (sodium_refused(crypto_scalarmult_curve25519(
                output_bytes.data(), keyed_state.secret_key.data(), peer_public_key.data()))) {
            return error::weak_public_key;
        }
        return {};
    }

    /** Moves a key: the target takes the source's secret key, and the source is wiped. */
    static void move(state& target_state, state& source_state) noexcept {
        target_state.secret_key = source_state.secret_key;
        secure::erase_secret(source_state.secret_key);
    }

    /** Wipes the secret key. */
    static void reset(state& keyed_state) noexcept { secure::erase_secret(keyed_state.secret_key); }
};

static_assert(backend::x25519_import<x25519_engine<families::x25519, backends::sodium>>);
static_assert(backend::x25519_public<x25519_engine<families::x25519, backends::sodium>>);
static_assert(backend::x25519_export<x25519_engine<families::x25519, backends::sodium>>);
static_assert(backend::x25519_agreement<x25519_engine<families::x25519, backends::sodium>>);
// The specialisation marker (design D5, R7): a capability of the table, counted by
// capabilities_test.
template <>
inline constexpr bool specialized_engine_v<x25519_engine<families::x25519, backends::sodium>> =
    true;

}  // namespace webcpp::crypto::detail

#endif  // X25519 on libsodium

// The boxes on libsodium, for a program that includes public_key_encryption/box.hpp, before this
// header or after it: box.hpp defines WEBCPP_CRYPTO_DETAIL_BOX_DECLARED once its declarations
// are, since it includes curves/x25519.hpp, which may include this header, before them.
#if defined(WEBCPP_CRYPTO_DETAIL_BOX_DECLARED) && defined(WEBCPP_CRYPTO_HAS_SODIUM) && \
    !defined(WEBCPP_CRYPTO_BACKENDS_SODIUM_BOX)
/** Defined once libsodium's box engines are. */
#define WEBCPP_CRYPTO_BACKENDS_SODIUM_BOX

#include <webcpp/crypto/detail/backend/boxes.hpp>

#include <sodium/crypto_box.h>
#include <sodium/crypto_box_curve25519xchacha20poly1305.h>

#include <array>
#include <cstdint>
#include <span>

namespace webcpp::crypto::detail {

/** libsodium's functions of a box family, which differ only by name. */
template <class Family>
struct sodium_box_calls;

/** `crypto_box`, X25519-XSalsa20-Poly1305. */
template <>
struct sodium_box_calls<families::box_xsalsa20poly1305> {
    /** Agrees the key. */
    static constexpr auto beforenm_call = &crypto_box_beforenm;
    /** Encrypts and computes the tag apart. */
    static constexpr auto encrypt_call = &crypto_box_detached_afternm;
    /** Checks the tag apart, then decrypts. */
    static constexpr auto decrypt_call = &crypto_box_open_detached_afternm;
};

/** `crypto_box_curve25519xchacha20poly1305`, X25519-XChaCha20-Poly1305. */
template <>
struct sodium_box_calls<families::box_xchacha20poly1305> {
    /** Agrees the key. */
    static constexpr auto beforenm_call = &crypto_box_curve25519xchacha20poly1305_beforenm;
    /** Encrypts and computes the tag apart. */
    static constexpr auto encrypt_call = &crypto_box_curve25519xchacha20poly1305_detached_afternm;
    /** Checks the tag apart, then decrypts. */
    static constexpr auto decrypt_call =
        &crypto_box_curve25519xchacha20poly1305_open_detached_afternm;
};

/** What a box stores on libsodium: the key `beforenm` agreed. */
template <class Family>
    requires requires { sodium_box_calls<Family>::beforenm_call; }
struct box_state<Family, backends::sodium> {
    /** The agreed key. */
    std::array<unsigned char, 32> key{};
};

/** A box on libsodium: `beforenm` once, then the `afternm` functions per message. */
template <class Family>
    requires requires { sodium_box_calls<Family>::beforenm_call; }
struct box_engine<Family, backends::sodium> {
    /** The state. */
    using state = box_state<Family, backends::sodium>;
    /** libsodium's functions of the family. */
    using calls = sodium_box_calls<Family>;

    /**
     * Agrees the key: X25519 of the secret key and the peer's public key, which libsodium
     * refuses for a peer key of small order, then the family's key derivation.
     *
     * @return Nothing; `weak_public_key`; `backend_failure` when libsodium cannot start.
     */
    [[nodiscard]] static boost::system::result<void> init(
        state& engine_state, std::span<std::uint8_t const, 32> secret_key,
        std::span<std::uint8_t const, 32> peer_public_key) noexcept {
        auto const library_ready = sodium_ready();
        if (!library_ready) {
            return library_ready;
        }
        if (sodium_refused(calls::beforenm_call(engine_state.key.data(), peer_public_key.data(),
                                                secret_key.data()))) {
            secure::erase_secret(engine_state.key);
            return error::weak_public_key;
        }
        return {};
    }

    /**
     * Encrypts `data_bytes` in place and writes the tag.
     *
     * @return Nothing; `backend_failure` when libsodium fails.
     */
    [[nodiscard]] static boost::system::result<void> seal(
        state& engine_state, std::span<std::uint8_t const, 24> nonce_bytes,
        std::span<std::uint8_t> data_bytes, boost::hash2::digest<16>& tag_bytes) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SODIUM_CANARY);
        return sodium_secretbox_seal(calls::encrypt_call,
                                     std::span<unsigned char const, 32>(engine_state.key),
                                     nonce_bytes, data_bytes, tag_bytes);
    }

    /**
     * Checks the tag, then decrypts `data_bytes` in place.
     *
     * @return Nothing; `authentication_failed` when the tag does not match.
     */
    [[nodiscard]] static boost::system::result<void> open(
        state& engine_state, std::span<std::uint8_t const, 24> nonce_bytes,
        std::span<std::uint8_t> data_bytes,
        std::array<std::uint8_t, 16> const& tag_bytes) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SODIUM_CANARY);
        return sodium_secretbox_open(calls::decrypt_call,
                                     std::span<unsigned char const, 32>(engine_state.key),
                                     nonce_bytes, data_bytes, tag_bytes);
    }

    /** Moves the key; the source is wiped. */
    static void move(state& target_state, state& source_state) noexcept {
        target_state.key = source_state.key;
        secure::erase_secret(source_state.key);
    }

    /** Wipes the key. */
    static void reset(state& engine_state) noexcept { secure::erase_secret(engine_state.key); }
};

static_assert(backend::box<box_engine<families::box_xsalsa20poly1305, backends::sodium>>);
static_assert(backend::box<box_engine<families::box_xchacha20poly1305, backends::sodium>>);
// The specialisation marker (design D5, R7): a capability of the table, counted by
// capabilities_test.
template <>
inline constexpr bool
    specialized_engine_v<box_engine<families::box_xsalsa20poly1305, backends::sodium>> = true;
template <>
inline constexpr bool
    specialized_engine_v<box_engine<families::box_xchacha20poly1305, backends::sodium>> = true;

}  // namespace webcpp::crypto::detail

#endif  // the boxes on libsodium

// Sealed boxes on libsodium, for a program that includes public_key_encryption/sealed_box.hpp,
// before this header or after it, as the boxes above: sealed_box.hpp defines
// WEBCPP_CRYPTO_DETAIL_SEALED_BOX_DECLARED once its declarations are.
#if defined(WEBCPP_CRYPTO_DETAIL_SEALED_BOX_DECLARED) && defined(WEBCPP_CRYPTO_HAS_SODIUM) && \
    !defined(WEBCPP_CRYPTO_BACKENDS_SODIUM_SEALED_BOX)
/** Defined once libsodium's sealed box engine is. */
#define WEBCPP_CRYPTO_BACKENDS_SODIUM_SEALED_BOX

#include <webcpp/crypto/detail/backend/boxes.hpp>

#include <sodium/crypto_box.h>

#include <cstdint>
#include <span>

namespace webcpp::crypto::detail {

/** Sealed boxes on libsodium, `crypto_box_seal` and `crypto_box_seal_open`. */
template <>
struct sealed_box_engine<families::sealed_box, backends::sodium> {
    /**
     * Seals `message_bytes` into `output_bytes` (`basic_sealed_box` has checked the sizes):
     * libsodium draws the key pair from its generator, crypto's entropy on Emscripten, and wipes
     * its secret key. When that draw failed, `output_bytes` is zeroed.
     *
     * @return Nothing; `weak_public_key` for a recipient key of small order, which libsodium's
     * box refuses; `entropy_unavailable`, or `errc::not_supported` where there is no generator,
     * when the draw failed; `backend_failure` when libsodium cannot start.
     */
    [[nodiscard]] static boost::system::result<void> seal(
        std::span<std::uint8_t const, 32> recipient_public_key,
        std::span<std::uint8_t const> message_bytes,
        std::span<std::uint8_t> output_bytes) noexcept {
        auto const library_ready = sodium_ready();
        if (!library_ready) {
            return library_ready;
        }
        sodium_draw_watch const seal_draws;
        int const seal_code = crypto_box_seal(output_bytes.data(), message_bytes.data(),
                                              message_bytes.size(), recipient_public_key.data());
        if (auto const draw_error = seal_draws.draw_error()) {
            secure::erase_secret(output_bytes);
            return draw_error;
        }
        if (seal_code != 0) {
            return error::weak_public_key;
        }
        return {};
    }

    /**
     * Opens `sealed_bytes` into `output_bytes` (`basic_sealed_box` has checked the sizes).
     *
     * @return Nothing; `authentication_failed`; `backend_failure` when libsodium cannot start.
     */
    [[nodiscard]] static boost::system::result<void> open(
        std::span<std::uint8_t const, 32> recipient_public_key,
        std::span<std::uint8_t const, 32> recipient_secret_key,
        std::span<std::uint8_t const> sealed_bytes, std::span<std::uint8_t> output_bytes) noexcept {
        auto const library_ready = sodium_ready();
        if (!library_ready) {
            return library_ready;
        }
        if (sodium_refused(crypto_box_seal_open(output_bytes.data(), sealed_bytes.data(),
                                                sealed_bytes.size(), recipient_public_key.data(),
                                                recipient_secret_key.data()))) {
            return error::authentication_failed;
        }
        return {};
    }
};

static_assert(backend::sealed_box<sealed_box_engine<families::sealed_box, backends::sodium>>);
// The specialisation marker (design D5, R7): a capability of the table, counted by
// capabilities_test.
template <>
inline constexpr bool
    specialized_engine_v<sealed_box_engine<families::sealed_box, backends::sodium>> = true;

}  // namespace webcpp::crypto::detail

#endif  // sealed boxes on libsodium

// crypto_kx on libsodium, for a program that includes key_exchange/kx.hpp, before this header or
// after it, as the boxes above: kx.hpp defines WEBCPP_CRYPTO_DETAIL_KX_DECLARED once its
// declarations are.
#if defined(WEBCPP_CRYPTO_DETAIL_KX_DECLARED) && defined(WEBCPP_CRYPTO_HAS_SODIUM) && \
    !defined(WEBCPP_CRYPTO_BACKENDS_SODIUM_KX)
/** Defined once libsodium's crypto_kx engine is. */
#define WEBCPP_CRYPTO_BACKENDS_SODIUM_KX

#include <webcpp/crypto/detail/backend/boxes.hpp>

#include <sodium/crypto_kx.h>

#include <array>
#include <cstdint>
#include <span>

namespace webcpp::crypto::detail {

/**
 * crypto_kx on libsodium, `crypto_kx_*`, over the bytes of the X25519 key pair that
 * `key_exchange::kx_keypair` holds.
 */
template <>
struct kx_engine<families::kx, backends::sodium> {
    /**
     * The secret key of a seed, `crypto_kx_seed_keypair`: BLAKE2b-256 of the seed. The public
     * key libsodium computes beside it is wiped: the X25519 key pair made from the secret
     * computes it again.
     *
     * @return Nothing; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> seed_keypair(
        std::span<std::uint8_t const, crypto_kx_SEEDBYTES> seed_bytes,
        std::span<std::uint8_t, crypto_kx_SECRETKEYBYTES> secret_key) noexcept {
        auto const library_ready = sodium_ready();
        if (!library_ready) {
            return library_ready;
        }
        std::array<unsigned char, crypto_kx_PUBLICKEYBYTES> public_key{};
        int const seed_result =
            crypto_kx_seed_keypair(public_key.data(), secret_key.data(), seed_bytes.data());
        secure::erase_secret(public_key);
        if (seed_result != 0) {
            return error::backend_failure;
        }
        return {};
    }

    /**
     * The client's session keys, `crypto_kx_client_session_keys`, which returns -1 for a server
     * key whose X25519 shared secret is all zero.
     *
     * @return Nothing; `weak_public_key`.
     */
    [[nodiscard]] static boost::system::result<void> client(
        std::span<std::uint8_t const, crypto_kx_SECRETKEYBYTES> secret_key,
        std::span<std::uint8_t const, crypto_kx_PUBLICKEYBYTES> public_key,
        std::span<std::uint8_t const, crypto_kx_PUBLICKEYBYTES> server_key,
        std::span<std::uint8_t, crypto_kx_SESSIONKEYBYTES> receive_key,
        std::span<std::uint8_t, crypto_kx_SESSIONKEYBYTES> transmit_key) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SODIUM_CANARY);
        if (sodium_refused(crypto_kx_client_session_keys(receive_key.data(), transmit_key.data(),
                                                         public_key.data(), secret_key.data(),
                                                         server_key.data()))) {
            return error::weak_public_key;
        }
        return {};
    }

    /**
     * The server's session keys, `crypto_kx_server_session_keys`, which returns -1 for a client
     * key whose X25519 shared secret is all zero.
     *
     * @return Nothing; `weak_public_key`.
     */
    [[nodiscard]] static boost::system::result<void> server(
        std::span<std::uint8_t const, crypto_kx_SECRETKEYBYTES> secret_key,
        std::span<std::uint8_t const, crypto_kx_PUBLICKEYBYTES> public_key,
        std::span<std::uint8_t const, crypto_kx_PUBLICKEYBYTES> client_key,
        std::span<std::uint8_t, crypto_kx_SESSIONKEYBYTES> receive_key,
        std::span<std::uint8_t, crypto_kx_SESSIONKEYBYTES> transmit_key) noexcept {
        read_canary(WEBCPP_CRYPTO_DETAIL_SODIUM_CANARY);
        if (sodium_refused(crypto_kx_server_session_keys(receive_key.data(), transmit_key.data(),
                                                         public_key.data(), secret_key.data(),
                                                         client_key.data()))) {
            return error::weak_public_key;
        }
        return {};
    }
};

static_assert(backend::kx<kx_engine<families::kx, backends::sodium>>);
// The specialisation marker (design D5, R7): a capability of the table, counted by
// capabilities_test.
template <>
inline constexpr bool specialized_engine_v<kx_engine<families::kx, backends::sodium>> = true;

}  // namespace webcpp::crypto::detail

#endif  // crypto_kx on libsodium
