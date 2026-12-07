// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 `basic_chacha20<Family, Backend>`, RFC 8439's raw stream cipher, and the family it takes,
 `families::chacha20`: the keystream XORed into the data in place from a block counter the caller
 names, with no authentication (design D1, D2). It is an
 `unauthenticated_encryption::stream_cipher`, whose header, which this one includes, holds its free
 form, `unauthenticated_encryption::apply_keystream(cipher, nonce, data, initial_counter)`.

 It authenticates nothing: a program's own messages are sealed by `ciphers::chacha20_poly1305`,
 and this cipher is for a protocol that fixes its own construction, as NIP-44 does with
 HMAC-SHA256 over the nonce and the ciphertext.

 @see "ChaCha20, the raw stream cipher", in the guide.
*/
#ifndef WEBCPP_CRYPTO_CIPHERS_STREAM_CIPHER_HPP
#define WEBCPP_CRYPTO_CIPHERS_STREAM_CIPHER_HPP

#include <webcpp/crypto/config.hpp>

#include <webcpp/crypto/detail/async_access.hpp>
#include <webcpp/crypto/detail/asynchronous.hpp>
#include <webcpp/crypto/detail/backend/symmetric.hpp>
#include <webcpp/crypto/detail/capabilities.hpp>
#include <webcpp/crypto/detail/engines.hpp>
#include <webcpp/crypto/detail/families.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/factories.hpp>  // crypto::from_key, which serves its from_key
#include <webcpp/crypto/unauthenticated_encryption/stream_cipher.hpp>  // its free form (design D3)
#include <webcpp/secure/erase_secret.hpp>
#include <webcpp/secure/timing_guard.hpp>

#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>

namespace webcpp::crypto::detail {

/**
 * What a `ciphers::basic_chacha20` stores on a backend whose header does not specialise it:
 * nothing, since its engine refuses the backend where the family is called.
 */
template <class Family, class Backend>
struct stream_state {};

/** Whether `Family` is one of the stream families `ciphers::basic_chacha20` takes. */
template <class Family>
inline constexpr bool stream_family = false;

/** ChaCha20 is a stream family. */
template <>
inline constexpr bool stream_family<families::chacha20> = true;

/**
 * The sizes `ciphers::basic_chacha20` reads from its family: the family's own.
 *
 * @tparam Family A stream family.
 */
template <class Family, bool = stream_family<Family>>
struct stream_sizes : Family {};

/**
 * The sizes of a type that is no stream family, which `ciphers::basic_chacha20` refuses first:
 * placeholders, so that the compiler adds no error of its own after the refusal.
 */
template <class Family>
struct stream_sizes<Family, false> {
    /** A placeholder. */
    static constexpr std::size_t key_size = 1;
    /** A placeholder. */
    static constexpr std::size_t nonce_size = 1;
    /** A placeholder. */
    static constexpr std::size_t block_size = 1;
    /** A placeholder. */
    using counter_type = std::uint32_t;
    /** A placeholder. */
    static constexpr std::uint64_t max_message_size = 0;
};

/**
 * The refusal of a stream family on a backend whose header does not specialise its engine. A type
 * that is no stream family has none here: `ciphers::basic_chacha20` refuses it first.
 *
 * A backend that completes by itself has none here either: every member of the type refuses it
 * first (`detail/asynchronous.hpp`), and that text is the build's one message, while the object's
 * destructor, which a kept `from_key` result names, reaches this engine after it.
 */
template <class Family, class Backend, bool = asynchronous_backend_v<Backend>>
struct stream_refusal {};

/** ChaCha20's refusal, which names what the program needs (`detail/capabilities.hpp`). */
template <class Backend>
struct stream_refusal<families::chacha20, Backend, false> {
    WEBCPP_CRYPTO_DETAIL_REFUSE_CHACHA20(Backend);
};

/**
 * A stream cipher's engine on a backend whose header does not specialise it: the family's
 * refusal. Its functions are never called: the refusal stops the build where the class is
 * instantiated, and they keep the compiler from adding errors of their own after it; those that
 * return report `backend_failure`, so that a path the refusal missed fails closed.
 */
template <class Family, class Backend>
struct stream_engine : stream_refusal<Family, Backend> {
    /** Never called; fails closed. */
    template <class... Arguments>
    [[nodiscard]] static boost::system::result<void> init(Arguments&&... /*arguments*/) noexcept {
        return error::backend_failure;
    }

    /** Never called; fails closed. */
    template <class... Arguments>
    [[nodiscard]] static boost::system::result<void> apply(Arguments&&... /*arguments*/) noexcept {
        return error::backend_failure;
    }

    /** Never called. */
    template <class... Arguments>
    static void move(Arguments&&... /*arguments*/) noexcept {}

    /** Never called. */
    template <class... Arguments>
    static void reset(Arguments&&... /*arguments*/) noexcept {}
};

/**
 * Whether the engine of a stream cipher family on a backend has its capability (design D9): true
 * for the family's primary engine, whose generated refusal speaks, and for a test's unmarked
 * stand-in, taken at its word; for an engine a backend's header specialises
 * (`specialized_engine_v`), the capability, asserted by a message that names it. Each public member
 * that calls the engine asks it first.
 *
 * @tparam Family The stream cipher's family.
 * @tparam Engine Its engine on the backend.
 * @return Whether the member may call the engine.
 */
template <class Family, class Engine>
constexpr bool stream_capability_checked() noexcept {
    if constexpr (!specialized_engine_v<Engine>) {
        return true;
    } else {
        static_assert(backend::stream_cipher<Engine, Family>,
                      "webcpp::crypto: this backend has ChaCha20 but not "
                      "crypto::capabilities::chacha20: the stream cipher is not available on it.");
        return backend::stream_cipher<Engine, Family>;
    }
}

}  // namespace webcpp::crypto::detail

namespace webcpp::crypto::ciphers {

/**
 * A raw stream cipher of the family `Family` on `Backend`: RFC 8439's ChaCha20, its keystream
 * XORed into the data in place from the block counter the caller names.
 *
 * It authenticates nothing. An object holds a key: it is used by one thread at a time. A nonce is
 * never repeated under one key: two messages under one key and one nonce reveal the XOR of their
 * plaintexts. A program that needs authenticated encryption uses `chacha20_poly1305`; this cipher
 * is for a protocol that fixes its own construction and its own authentication, as NIP-44 does.
 *
 * @tparam Family `families::chacha20`.
 * @tparam Backend The backend; `ciphers::chacha20<>` names the family's default.
 */
template <class Family, class Backend>
class basic_chacha20 {
    // The first error a program that names another type sees, and its only one.
    static_assert(detail::stream_family<Family>,
                  "webcpp::crypto: ciphers::basic_chacha20 takes a stream family: "
                  "families::chacha20.");

    using sizes = detail::stream_sizes<Family>;
    using state_type = detail::stream_state<Family, Backend>;
    using engine = detail::stream_engine<Family, Backend>;

public:
    /** The backend. */
    using backend_type = Backend;
    /** The family of the capability table, which `supports_v` reads. */
    using family_type = Family;
    /** The algorithm of the capability table: the family's own tag, its one algorithm. */
    using name_type = Family;
    /** The block counter's type, RFC 8439's 32 bits. */
    using counter_type = sizes::counter_type;
    /** The key's size. */
    static constexpr std::size_t key_size = sizes::key_size;
    /** The nonce's size, exactly. */
    static constexpr std::size_t nonce_size = sizes::nonce_size;
    /** The block's size. */
    static constexpr std::size_t block_size = sizes::block_size;
    /** The longest data from counter 0. */
    static constexpr std::uint64_t max_message_size = sizes::max_message_size;

    /**
     * Makes an object under a key.
     *
     * @param key_bytes `key_size` bytes; a `secure::secret<32>` gives them by `bytes()`.
     * @return The object; `invalid_key_size`; `backend_failure` when the backend cannot start.
     */
    [[nodiscard]] static boost::system::result<basic_chacha20> from_key(
        std::span<std::uint8_t const> key_bytes) noexcept {
        secure::timing_guard const timing_scope;
        if constexpr (!detail::stream_capability_checked<Family, engine>()) {
            // Never compiled into a program: the capability's assertion stopped the build.
            return error::backend_failure;
        } else {
            if constexpr (detail::asynchronous_backend_v<Backend>) {
                // WebCrypto has no ChaCha20: the refusal names the backends that have it (design
                // D6).
                detail::refuse_on_asynchronous_backend<Family, Backend>();
                return error::backend_failure;
            } else {
                if (key_bytes.size() != key_size) {
                    return error::invalid_key_size;
                }
                basic_chacha20 made_object;
                auto const key_result = engine::init(made_object.state_, key_bytes);
                if (!key_result) {
                    return key_result.error();
                }
                made_object.keyed_ = true;
                return made_object;
            }
        }
    }

    /**
     * Makes an object under a key, asynchronously: `from_key` run when the operation is initiated,
     * its result posted to `completion_executor`; the member form of
     * `crypto::async_from_key<basic_chacha20>(executor, key_bytes, token)`, which calls it.
     *
     * On a native backend only: WebCrypto has no ChaCha20, and on a backend that completes by
     * itself this call stops the build, as every other form does (design D6).
     *
     * Declared here and defined in `<webcpp/crypto/async.hpp>`, which a program includes to call
     * it, with `<library>/webcpp/asio//asio` in its Jamfile; without it, the call is the compiler's
     * "deduced return type used before it is defined".
     *
     * @tparam Executor The executor's type, an Asio executor (an `io_context`'s or a strand's).
     * @tparam CompletionToken Any completion token for the signature `completion_token` states.
     * @param completion_executor The executor the completion is posted to.
     * @param key_bytes `key_size` bytes, the caller's until the completion.
     * @param completion_token The completion token, of signature
     * `void(boost::system::error_code, basic_chacha20)`; on an error the object is empty, and
     * `apply_keystream` refuses with `invalid_state` (`invalid_key_size`, `backend_failure`).
     * @return What the completion token's `async_result` gives.
     */
    template <class Executor, class CompletionToken>
    static auto async_from_key(Executor const& completion_executor,
                               std::span<std::uint8_t const> key_bytes,
                               CompletionToken&& completion_token);

    /**
     * Moves the key; the source is wiped and empty.
     *
     * Moving an empty object gives an empty one.
     *
     * @param moved_source The source, empty afterwards.
     */
    basic_chacha20(basic_chacha20&& moved_source) noexcept
        : keyed_(std::exchange(moved_source.keyed_, false)) {
        if (keyed_) {
            engine::move(state_, moved_source.state_);
        }
    }

    /**
     * Moves the key over this one, which is wiped first; an empty source gives an empty object.
     *
     * @param moved_source The source, empty afterwards.
     * @return This object.
     */
    basic_chacha20& operator=(basic_chacha20&& moved_source) noexcept {
        if (this != &moved_source) {
            engine::reset(state_);
            keyed_ = std::exchange(moved_source.keyed_, false);
            if (keyed_) {
                engine::move(state_, moved_source.state_);
            }
        }
        return *this;
    }

    /** Not copyable: a key has one owner, which wipes it. */
    basic_chacha20(basic_chacha20 const&) = delete;
    /** Not copyable: a key has one owner, which wipes it. */
    basic_chacha20& operator=(basic_chacha20 const&) = delete;

    /** Wipes the key. */
    ~basic_chacha20() { engine::reset(state_); }

    /**
     * XORs RFC 8439 section 2.4's keystream into `data_bytes`, in place, its first block the block
     * of counter `initial_counter`: encryption and decryption are this one call.
     *
     * It authenticates nothing. The guards come first, in this order, and none reads a byte of the
     * spans: `invalid_state` (moved from), `invalid_nonce_size`, then `counter_overflow` when the
     * data needs more blocks than the counter has left from `initial_counter`, so that no backend
     * wraps the counter (64 bytes at `2^32 - 1` are accepted, 65 refused); a refusal leaves
     * `data_bytes` untouched. Empty data then succeeds with no backend call. The nonce is copied
     * before the first byte of `data_bytes` is written, so it may lie in `data_bytes`.
     *
     * Two calls continue one keystream by the counter: `n` whole blocks from `c`, then data from
     * `c + n`, give the bytes of one call from `c`.
     *
     * When the backend fails, `data_bytes` is zeroed: neither the input nor a partial output is
     * left.
     *
     * @param nonce_bytes The nonce, `nonce_size` bytes, never repeated under this key.
     * @param data_bytes The data, the plaintext or the ciphertext.
     * @param initial_counter The block counter of the first block: 0 for NIP-44, 1 for the
     * encryption inside RFC 8439's AEAD.
     * @return Nothing; `invalid_state` moved from; `invalid_nonce_size`; `counter_overflow`;
     * `backend_failure`.
     */
    [[nodiscard]] boost::system::result<void> apply_keystream(
        std::span<std::uint8_t const> nonce_bytes, std::span<std::uint8_t> data_bytes,
        counter_type initial_counter) noexcept {
        secure::timing_guard const timing_scope;
        if constexpr (!detail::stream_capability_checked<Family, engine>()) {
            // Never compiled into a program: the capability's assertion stopped the build.
            return error::backend_failure;
        } else {
            if constexpr (detail::asynchronous_backend_v<Backend>) {
                // WebCrypto has no ChaCha20: the refusal names the backends that have it (design
                // D6).
                detail::refuse_on_asynchronous_backend<Family, Backend>();
                return error::backend_failure;
            } else {
                if (!keyed_) {
                    return error::invalid_state;
                }
                if (nonce_bytes.size() != nonce_size) {
                    return error::invalid_nonce_size;
                }
                if (detail::counter_overflows<block_size>(data_bytes.size(), initial_counter)) {
                    return error::counter_overflow;
                }
                if (data_bytes.empty()) {
                    return {};
                }
                // The nonce may lie in the data, which the backend overwrites: a copy is used.
                std::array<std::uint8_t, nonce_size> nonce_copy{};
                std::ranges::copy(nonce_bytes, nonce_copy.begin());
                auto const applied =
                    engine::apply(state_, std::span<std::uint8_t const, nonce_size>(nonce_copy),
                                  initial_counter, data_bytes);
                if (!applied) {
                    secure::erase_secret(data_bytes);
                    return applied.error();
                }
                return {};
            }
        }
    }

    /**
     * XORs the keystream into `data_bytes`, in place, asynchronously: `apply_keystream` run when
     * the operation is initiated, its result posted to `completion_executor`; the member form of
     * `unauthenticated_encryption::async_apply_keystream(executor, cipher, nonce_bytes,
     * data_bytes, initial_counter, token)`, which calls it.
     *
     * The object and the spans are the caller's until the completion. On a native backend only:
     * on a backend that completes by itself the call stops the build (design D6).
     *
     * Declared here and defined in `<webcpp/crypto/async.hpp>`, which a program includes to call
     * it, with `<library>/webcpp/asio//asio` in its Jamfile.
     *
     * @tparam Executor The executor's type, an Asio executor (an `io_context`'s or a strand's).
     * @tparam CompletionToken Any completion token for the signature `completion_token` states.
     * @param completion_executor The executor the completion is posted to.
     * @param nonce_bytes The nonce, `nonce_size` bytes, never repeated under this key.
     * @param data_bytes The data, the plaintext or the ciphertext.
     * @param initial_counter The block counter of the first block.
     * @param completion_token The completion token, of signature
     * `void(boost::system::error_code)` (`apply_keystream`'s errors).
     * @return What the completion token's `async_result` gives.
     */
    template <class Executor, class CompletionToken>
    auto async_apply_keystream(Executor const& completion_executor,
                               std::span<std::uint8_t const> nonce_bytes,
                               std::span<std::uint8_t> data_bytes, counter_type initial_counter,
                               CompletionToken&& completion_token);

private:
    // The asynchronous family's error completions make the empty object a move leaves.
    friend struct detail::async_access;

    basic_chacha20() noexcept = default;

    state_type state_{};
    bool keyed_ = false;
};

}  // namespace webcpp::crypto::ciphers

#endif  // WEBCPP_CRYPTO_CIPHERS_STREAM_CIPHER_HPP
