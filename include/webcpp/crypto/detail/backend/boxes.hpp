// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_CRYPTO_DETAIL_BACKEND_BOXES_HPP
#define WEBCPP_CRYPTO_DETAIL_BACKEND_BOXES_HPP

#include <webcpp/crypto/detail/backend/common.hpp>

#include <boost/hash2/digest.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

/**
 * The public-key boxes and the key exchange (design D4): crypto_box, the sealed box and
 * crypto_kx, over X25519 keys of 32 bytes.
 */
namespace webcpp::crypto::detail::backend {

/** The size of an X25519 key, secret or public. */
inline constexpr std::size_t x25519_key_size = 32;

/**
 * The nonce and tag sizes of both crypto_box families (XSalsa20-Poly1305 and
 * XChaCha20-Poly1305), whose family types are tags without sizes.
 */
inline constexpr std::size_t box_nonce_size = 24;
/** See @ref box_nonce_size. */
inline constexpr std::size_t box_tag_size = 16;

/** crypto_kx's seed, an X25519 secret's size. */
inline constexpr std::size_t kx_seed_size = x25519_key_size;
/** crypto_kx's session keys' size, each. */
inline constexpr std::size_t kx_session_key_size = 32;

/**
 * crypto_box: `init(state, own_secret_key, peer_public_key)` precomputes the shared key, then
 * `seal` and `open` as a secret box's, with a nonce of `box_nonce_size` bytes. Both families
 * (XSalsa20-Poly1305, XChaCha20-Poly1305) share the sizes and their family types are tags without
 * them, so the concept takes no family (D4 wrote `box<E, Family>`; STATUS.md ruling 1.1-M1).
 */
template <class Engine>
concept box =
    stateful_engine<Engine> &&
    requires(Engine::state& engine_state,
             std::span<std::uint8_t const, x25519_key_size> own_secret_key,
             std::span<std::uint8_t const, x25519_key_size> peer_public_key,
             std::span<std::uint8_t const, box_nonce_size> nonce_bytes,
             std::span<std::uint8_t> data_bytes, boost::hash2::digest<box_tag_size>& tag_output,
             std::array<std::uint8_t, box_tag_size> const& expected_tag) {
        { Engine::init(engine_state, own_secret_key, peer_public_key) } noexcept -> fallible;
        { Engine::seal(engine_state, nonce_bytes, data_bytes, tag_output) } noexcept -> fallible;
        { Engine::open(engine_state, nonce_bytes, data_bytes, expected_tag) } noexcept -> fallible;
    };

/**
 * The sealed box: static `seal(recipient_public_key, message, output)` with a fresh ephemeral key,
 * and `open(recipient_public_key, recipient_secret_key, sealed, output)`; no state. D4's text had
 * `open(recipient, sealed, out)`; the concept follows the engine, which takes the recipient's two
 * keys (STATUS.md ruling 1.1-M2).
 */
template <class Engine>
concept sealed_box =
    requires(std::span<std::uint8_t const, x25519_key_size> recipient_public_key,
             std::span<std::uint8_t const, x25519_key_size> recipient_secret_key,
             std::span<std::uint8_t const> input_bytes, std::span<std::uint8_t> output_bytes) {
        { Engine::seal(recipient_public_key, input_bytes, output_bytes) } noexcept -> fallible;
        {
            Engine::open(recipient_public_key, recipient_secret_key, input_bytes, output_bytes)
        } noexcept -> fallible;
    };

/**
 * crypto_kx: `seed_keypair(seed, secret_key)` derives a key pair from a seed, and `client` and
 * `server` derive the two session keys from the own key pair and the peer's public key; no state.
 * D4's text named them `derive_from_seed`, `client_session_keys` and `server_session_keys`; the
 * concept follows the engine's names (STATUS.md ruling 1.1-M2).
 */
template <class Engine>
concept kx = requires(std::span<std::uint8_t const, kx_seed_size> seed_bytes,
                      std::span<std::uint8_t, x25519_key_size> secret_key_output,
                      std::span<std::uint8_t const, x25519_key_size> secret_key,
                      std::span<std::uint8_t const, x25519_key_size> public_key,
                      std::span<std::uint8_t const, x25519_key_size> peer_public_key,
                      std::span<std::uint8_t, kx_session_key_size> receive_key,
                      std::span<std::uint8_t, kx_session_key_size> transmit_key) {
    { Engine::seed_keypair(seed_bytes, secret_key_output) } noexcept -> fallible;
    {
        Engine::client(secret_key, public_key, peer_public_key, receive_key, transmit_key)
    } noexcept -> fallible;
    {
        Engine::server(secret_key, public_key, peer_public_key, receive_key, transmit_key)
    } noexcept -> fallible;
};

}  // namespace webcpp::crypto::detail::backend

#endif  // WEBCPP_CRYPTO_DETAIL_BACKEND_BOXES_HPP
