// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The test-only opaque backend (backend-concepts design D3, R6, R9): P-256 and X25519 whose keys
// never leave it, so that the opaque shape is proven before part B's browser backend exists.
//
// - A key pair's state is a handle into a table of keys the backend owns; every use reads the key
//   through the engine, by its handle. The keys are real: the table holds BearSSL's P-256 states
//   and libsodium's X25519 states, so that a signature verifies, and an agreement agrees, against
//   the shipped backends.
// - Its engines implement `*_generate` (the backend draws the key), `*_public` and the uses, never
//   `*_import` nor `*_export`: `from_secret` and `secret()` are not available on it. P-256's
//   synchronous engine signs and verifies a digest (`p256_ecdsa_signing`, `p256_ecdsa_verifying`),
//   never a message: the message form is the asynchronous engine's, which hashes it.
// - `opaque` is synchronous; `opaque_async` completes by itself (`asynchronous_backend_v`), its
//   `async_engine` running the same engines and posting each completion through `asio::post`, so
//   that the `async_*` concepts are tested on an engine of this change.
// - It is a test tool, not a shipped backend: outside `crypto.json`, `supports_v` and the two-way
//   check of the table against the concepts (R6). Not thread-safe: one test drives it.

#ifndef WEBCPP_TEST_CRYPTO_BACKENDS_OPAQUE_HPP
#define WEBCPP_TEST_CRYPTO_BACKENDS_OPAQUE_HPP

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/detail/async_access.hpp>
#include <webcpp/crypto/detail/backend/p256.hpp>
#include <webcpp/crypto/detail/backend/x25519.hpp>
#include <webcpp/crypto/detail/engines.hpp>
#include <webcpp/crypto/detail/p_curves.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/random_device.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/secure/secret.hpp>

#include <boost/system/result.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace webcpp::test::opaque_backend {

/** The synchronous opaque backend. */
struct opaque {};

/** The opaque backend that completes by itself. */
struct opaque_async {};

/** A key pair's state on the opaque backend: a handle into its table, 0 for none. */
struct handle_state {
    /** The slot's index plus one; 0 when the state holds no key. */
    std::uint32_t handle = 0;
};

/** How many keys of each curve the table holds at once. */
inline constexpr std::size_t table_capacity = 8;

template <class Backend>
struct p256_engine;

template <class Backend>
struct x25519_engine;

/**
 * The keys of one curve the backend owns, each a shipped backend's state, and what the tests read
 * of it: how many keys it holds and how many it drew.
 *
 * @tparam KeyEngine The shipped engine whose states the table holds.
 */
template <class KeyEngine>
class key_table {
public:
    /** The shipped engine's state. */
    using state = KeyEngine::state;

    /**
     * Takes a free slot.
     *
     * @return Its handle, or 0 when the table is full.
     */
    [[nodiscard]] std::uint32_t acquire() noexcept {
        for (std::size_t slot_index = 0; slot_index < table_capacity; ++slot_index) {
            if (!used_[slot_index]) {
                used_[slot_index] = true;
                ++held_;
                ++drawn_;
                return static_cast<std::uint32_t>(slot_index + 1);
            }
        }
        return 0;
    }

    /**
     * Wipes and frees a handle's slot; nothing for the handle 0.
     *
     * @param key_handle A handle `acquire` gave, or 0.
     */
    void release(std::uint32_t key_handle) noexcept {
        if (key_handle == 0) {
            return;
        }
        KeyEngine::reset(states_[key_handle - 1]);
        used_[key_handle - 1] = false;
        --held_;
    }

    /** How many keys the table holds now. */
    [[nodiscard]] std::size_t held() const noexcept { return held_; }

    /** How many keys the table has drawn since the program started. */
    [[nodiscard]] std::size_t drawn() const noexcept { return drawn_; }

private:
    // The engines alone read a key, by its handle: a test reads what the table counts, never a
    // key's secret state.
    template <class Backend>
    friend struct p256_engine;
    template <class Backend>
    friend struct x25519_engine;

    /**
     * The key of a handle.
     *
     * @param key_handle A handle `acquire` gave.
     * @return Its shipped state.
     */
    [[nodiscard]] state& at(std::uint32_t key_handle) noexcept { return states_[key_handle - 1]; }

    std::array<state, table_capacity> states_{};
    std::array<bool, table_capacity> used_{};
    std::size_t held_ = 0;
    std::size_t drawn_ = 0;
};

/** BearSSL's P-256 engine, whose states hold the backend's P-256 keys. */
using p256_key_engine =
    crypto::detail::p_curve_engine<crypto::families::p256, crypto::backends::bearssl>;
/** libsodium's X25519 engine, whose states hold the backend's X25519 keys. */
using x25519_key_engine =
    crypto::detail::x25519_engine<crypto::families::x25519, crypto::backends::sodium>;

/** The backend's P-256 keys, shared by both forms. */
inline key_table<p256_key_engine>& p256_table() noexcept {
    static key_table<p256_key_engine> keys;
    return keys;
}

/** The backend's X25519 keys, shared by both forms. */
inline key_table<x25519_key_engine>& x25519_table() noexcept {
    static key_table<x25519_key_engine> keys;
    return keys;
}

/**
 * P-256 on the opaque backend: `p256_generate`, `p256_public`, the digest forms of signing and
 * verifying, ECDH, the point's and DER's operations; no import, no export.
 *
 * @tparam Backend `opaque` or `opaque_async`.
 */
template <class Backend>
struct p256_engine {
    /** The key pair's state, a handle. */
    using state = crypto::detail::p_curve_state<crypto::families::p256, Backend>;

    /**
     * Draws a key in the backend: a scalar from the system's generator, below the group order,
     * kept in a slot of the table and never given out.
     *
     * @param engine_state The key pair's state, which holds no key.
     * @return Nothing; `entropy_unavailable`; `backend_failure` when the table is full.
     */
    [[nodiscard]] static boost::system::result<void> generate(state& engine_state) noexcept {
        secure::secret<32> scalar_bytes;
        crypto::random_device random_source;  // lint-world: the backend's own key
        do {
            if (!random_source.fill(scalar_bytes.writable())) {
                return crypto::error::entropy_unavailable;
            }
        } while (!crypto::detail::p_curve_scalar_valid(
            scalar_bytes.bytes(), crypto::detail::p_curve_traits<crypto::families::p256>::order));
        auto const key_handle = p256_table().acquire();
        if (key_handle == 0) {
            return crypto::error::backend_failure;
        }
        auto const imported =
            p256_key_engine::import_secret(p256_table().at(key_handle), scalar_bytes.bytes());
        if (!imported) {
            p256_table().release(key_handle);
            return imported.error();
        }
        engine_state.handle = key_handle;
        return {};
    }

    /** The key's public point, uncompressed. */
    [[nodiscard]] static boost::system::result<void> public_key(
        state const& engine_state, std::span<std::uint8_t, 65> point_output) noexcept {
        return p256_key_engine::public_key(p256_table().at(engine_state.handle), point_output);
    }

    /** ECDSA over a digest with the key, by its handle. */
    [[nodiscard]] static boost::system::result<void> sign(
        state const& engine_state, std::span<std::uint8_t const, 32> digest_bytes,
        std::span<std::uint8_t, 64> signature_output) noexcept {
        return p256_key_engine::sign(p256_table().at(engine_state.handle), digest_bytes,
                                     signature_output);
    }

    /** ECDH's shared x with the key, by its handle. */
    [[nodiscard]] static boost::system::result<void> ecdh_x(
        state const& engine_state, std::span<std::uint8_t const, 65> peer_point,
        std::span<std::uint8_t, 32> shared_output) noexcept {
        return p256_key_engine::ecdh_x(p256_table().at(engine_state.handle), peer_point,
                                       shared_output);
    }

    /** On public data: whether a point is on the curve. */
    [[nodiscard]] static bool valid_point(std::span<std::uint8_t const, 65> point_bytes) noexcept {
        return p256_key_engine::valid_point(point_bytes);
    }

    /** On public data: a compressed point's y. */
    [[nodiscard]] static bool decompress(std::uint8_t parity_prefix,
                                         std::span<std::uint8_t const, 32> x_bytes,
                                         std::span<std::uint8_t, 32> y_output) noexcept {
        return p256_key_engine::decompress(parity_prefix, x_bytes, y_output);
    }

    /** On public data: ECDSA's verification of a digest. */
    [[nodiscard]] static bool verify(std::span<std::uint8_t const, 65> point_bytes,
                                     std::span<std::uint8_t const, 32> digest_bytes,
                                     std::span<std::uint8_t const, 64> signature_bytes) noexcept {
        return p256_key_engine::verify(point_bytes, digest_bytes, signature_bytes);
    }

    /** On public data: a signature's DER. */
    [[nodiscard]] static std::size_t to_der(std::span<std::uint8_t const, 64> signature_bytes,
                                            std::span<std::uint8_t, 72> der_output) noexcept {
        return p256_key_engine::to_der(signature_bytes, der_output);
    }

    /** On public data: a signature from its DER. */
    [[nodiscard]] static bool from_der(std::span<std::uint8_t const> der_bytes,
                                       std::span<std::uint8_t, 64> signature_output) noexcept {
        return p256_key_engine::from_der(der_bytes, signature_output);
    }

    /** Takes the source's handle; the source holds none after. */
    static void move(state& target_state, state& source_state) noexcept {
        target_state.handle = source_state.handle;
        source_state.handle = 0;
    }

    /** Wipes and frees the key's slot; the state holds no handle after. */
    static void reset(state& engine_state) noexcept {
        p256_table().release(engine_state.handle);
        engine_state.handle = 0;
    }
};

/**
 * X25519 on the opaque backend: `x25519_generate`, `x25519_public` and the agreement; no import,
 * no export.
 *
 * @tparam Backend `opaque` or `opaque_async`.
 */
template <class Backend>
struct x25519_engine {
    /** The key pair's state, a handle. */
    using state = crypto::detail::x25519_state<crypto::families::x25519, Backend>;

    /**
     * Draws a key in the backend: 32 bytes from the system's generator, kept in a slot of the
     * table and never given out.
     *
     * @param engine_state The key pair's state, which holds no key.
     * @return Nothing; `entropy_unavailable`; `backend_failure` when the table is full.
     */
    [[nodiscard]] static boost::system::result<void> generate(state& engine_state) noexcept {
        secure::secret<32> secret_bytes;
        if (!crypto::random_device().fill(  // lint-world: the backend's own key
                secret_bytes.writable())) {
            return crypto::error::entropy_unavailable;
        }
        auto const key_handle = x25519_table().acquire();
        if (key_handle == 0) {
            return crypto::error::backend_failure;
        }
        auto const imported =
            x25519_key_engine::import_secret(x25519_table().at(key_handle), secret_bytes.bytes());
        if (!imported) {
            x25519_table().release(key_handle);
            return imported.error();
        }
        engine_state.handle = key_handle;
        return {};
    }

    /** The key's public key. */
    [[nodiscard]] static boost::system::result<void> public_key(
        state const& engine_state, std::span<std::uint8_t, 32> public_output) noexcept {
        return x25519_key_engine::public_key(x25519_table().at(engine_state.handle), public_output);
    }

    /** The shared secret with the key, by its handle. */
    [[nodiscard]] static boost::system::result<void> agree(
        state const& engine_state, std::span<std::uint8_t const, 32> peer_public_key,
        std::span<std::uint8_t, 32> shared_output) noexcept {
        return x25519_key_engine::agree(x25519_table().at(engine_state.handle), peer_public_key,
                                        shared_output);
    }

    /** Takes the source's handle; the source holds none after. */
    static void move(state& target_state, state& source_state) noexcept {
        target_state.handle = source_state.handle;
        source_state.handle = 0;
    }

    /** Wipes and frees the key's slot; the state holds no handle after. */
    static void reset(state& engine_state) noexcept {
        x25519_table().release(engine_state.handle);
        engine_state.handle = 0;
    }
};

}  // namespace webcpp::test::opaque_backend

namespace webcpp::crypto::detail {

/** P-256's state on the synchronous opaque backend: a handle. */
template <>
struct p_curve_state<families::p256, test::opaque_backend::opaque>
    : test::opaque_backend::handle_state {};

/** P-256's state on the opaque backend that completes by itself: a handle. */
template <>
struct p_curve_state<families::p256, test::opaque_backend::opaque_async>
    : test::opaque_backend::handle_state {};

/** P-256's engine on the synchronous opaque backend. */
template <>
struct p_curve_engine<families::p256, test::opaque_backend::opaque>
    : test::opaque_backend::p256_engine<test::opaque_backend::opaque> {};

/** P-256's engine on the opaque backend that completes by itself. */
template <>
struct p_curve_engine<families::p256, test::opaque_backend::opaque_async>
    : test::opaque_backend::p256_engine<test::opaque_backend::opaque_async> {};

/** X25519's state on the synchronous opaque backend: a handle. */
template <>
struct x25519_state<families::x25519, test::opaque_backend::opaque>
    : test::opaque_backend::handle_state {};

/** X25519's state on the opaque backend that completes by itself: a handle. */
template <>
struct x25519_state<families::x25519, test::opaque_backend::opaque_async>
    : test::opaque_backend::handle_state {};

/** X25519's engine on the synchronous opaque backend. */
template <>
struct x25519_engine<families::x25519, test::opaque_backend::opaque>
    : test::opaque_backend::x25519_engine<test::opaque_backend::opaque> {};

/** X25519's engine on the opaque backend that completes by itself. */
template <>
struct x25519_engine<families::x25519, test::opaque_backend::opaque_async>
    : test::opaque_backend::x25519_engine<test::opaque_backend::opaque_async> {};

/**
 * The engines are this header's own, as a shipped backend's are (design D9): a public member
 * refuses, by its message, what they do not implement, and the secret-key traits, false for a
 * backend outside the table, refuse `from_secret` and `secret()` first.
 */
template <>
inline constexpr bool
    specialized_engine_v<p_curve_engine<families::p256, test::opaque_backend::opaque>> = true;

/** As the synchronous form's. */
template <>
inline constexpr bool
    specialized_engine_v<p_curve_engine<families::p256, test::opaque_backend::opaque_async>> = true;

/** As P-256's. */
template <>
inline constexpr bool
    specialized_engine_v<x25519_engine<families::x25519, test::opaque_backend::opaque>> = true;

/** As P-256's. */
template <>
inline constexpr bool
    specialized_engine_v<x25519_engine<families::x25519, test::opaque_backend::opaque_async>> =
        true;

/** The second form completes by itself. */
template <>
inline constexpr bool asynchronous_backend_v<test::opaque_backend::opaque_async> = true;

/**
 * The operations of the opaque backend that completes by itself (`async.hpp`'s shapes): each runs
 * the key pair's work on the opaque engines when the operation is initiated and posts its
 * completion to the executor (`complete_by_post`, through `asio::post`), never inline. P-256 and
 * X25519 alone: generation, P-256's signing and verifying of a message, which it hashes with
 * SHA-256 as WebCrypto's ECDSA does, and both curves' agreement. No `from_secret`: its keys are
 * the backend's own.
 */
template <>
struct async_engine<test::opaque_backend::opaque_async> {
    /**
     * A key pair the backend draws.
     *
     * @tparam Keypair P-256's or X25519's key pair on this backend.
     * @param completion_executor The executor the completion is posted to.
     * @param completion_token The completion token, of signature `void(error_code, Keypair)`.
     * @return What the completion token's `async_result` gives.
     */
    template <class Keypair, class Executor, class CompletionToken>
    static auto generate(Executor const& completion_executor, CompletionToken&& completion_token) {
        return complete_by_post(completion_executor, completion_token,
                                []() noexcept { return async_access::generated<Keypair>(); });
    }

    /**
     * ECDSA over SHA-256 of a message with a P-256 key pair: the message hashed here, its digest
     * signed by the key's handle, S made low as the synchronous `sign` makes it.
     *
     * @param completion_executor The executor the completion is posted to.
     * @param key_pair The key pair, the caller's until the completion.
     * @param message_bytes The message, viewed until the completion.
     * @param completion_token The completion token, of signature `void(error_code, signature)`.
     * @return What the completion token's `async_result` gives.
     */
    template <class Executor, class Keypair, class CompletionToken>
    static auto sign(Executor const& completion_executor, Keypair const& key_pair,
                     signing_schemes::ecdsa_sha256_t /*signing_scheme*/,
                     std::span<std::uint8_t const> message_bytes,
                     CompletionToken&& completion_token) {
        return complete_by_post(
            completion_executor, completion_token, [&key_pair, message_bytes]() noexcept {
                return async_access::signed_digest(key_pair, sha256_of(message_bytes));
            });
    }

    /**
     * ECDSA over SHA-256 of a message against a P-256 public key, under the policy `async.hpp` has
     * already applied.
     *
     * @param completion_executor The executor the completion is posted to.
     * @param signature_value The signature, copied into the operation.
     * @param message_bytes The message, viewed until the completion.
     * @param public_key The public key, copied into the operation.
     * @param completion_token The completion token, of signature `void(error_code)`.
     * @return What the completion token's `async_result` gives.
     */
    template <class Executor, class Policy, class CompletionToken>
    static auto verify(
        Executor const& completion_executor, signing_schemes::ecdsa_sha256_t /*signing_scheme*/,
        Policy /*verification_policy*/, curves::p256::ecdsa_signature const& signature_value,
        std::span<std::uint8_t const> message_bytes,
        curves::p256::basic_public_key<test::opaque_backend::opaque_async> const& public_key,
        CompletionToken&& completion_token) {
        return complete_by_post(completion_executor, completion_token,
                                [signature_value, message_bytes, public_key]() noexcept {
                                    return p256_verify<test::opaque_backend::opaque_async, Policy>(
                                        signature_value.bytes(), message_bytes,
                                        p_curve_access::point(public_key));
                                });
    }

    /**
     * The agreement of a P-256 or an X25519 key pair with a peer's public key.
     *
     * @param completion_executor The executor the completion is posted to.
     * @param key_pair The key pair, the caller's until the completion.
     * @param peer_key The peer's public key, copied into the operation.
     * @param completion_token The completion token, of signature `void(error_code, secret<32>)`.
     * @return What the completion token's `async_result` gives.
     */
    template <class Executor, class Keypair, class PeerKey, class CompletionToken>
    static auto agree(Executor const& completion_executor, Keypair const& key_pair,
                      PeerKey const& peer_key, CompletionToken&& completion_token) {
        return complete_by_post(
            completion_executor, completion_token,
            [&key_pair, peer_key]() noexcept { return async_access::agreed(key_pair, peer_key); });
    }
};

}  // namespace webcpp::crypto::detail

#endif  // WEBCPP_TEST_CRYPTO_BACKENDS_OPAQUE_HPP
