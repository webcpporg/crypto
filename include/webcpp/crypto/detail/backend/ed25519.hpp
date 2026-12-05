// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_CRYPTO_DETAIL_BACKEND_ED25519_HPP
#define WEBCPP_CRYPTO_DETAIL_BACKEND_ED25519_HPP

#include <webcpp/crypto/detail/backend/common.hpp>
#include <webcpp/crypto/detail/backend/keys.hpp>

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <span>

/**
 * Ed25519's capabilities (design D4), the key ones per @ref key_import and its siblings, over the
 * shared @ref secret_key_size.
 */
namespace webcpp::crypto::detail::backend {

/** Ed25519's public key size. */
inline constexpr std::size_t ed25519_public_key_size = 32;
/** Ed25519's signature size. */
inline constexpr std::size_t ed25519_signature_size = 64;
/** Ed25519ph's prehash size, a SHA-512 digest. */
inline constexpr std::size_t ed25519ph_digest_size = 64;
/** The size of an X25519 key the birational map gives. */
inline constexpr std::size_t ed25519_x25519_key_size = 32;

/** Ed25519 from its seed, the secret of @ref secret_key_size bytes. */
template <class Engine>
concept ed25519_import = key_import<Engine>;
/** Ed25519 drawn by the backend. */
template <class Engine>
concept ed25519_generate = key_generate<Engine>;
/** Ed25519's public key. */
template <class Engine>
concept ed25519_public = key_public<Engine, ed25519_public_key_size>;
/** Ed25519's seed back. */
template <class Engine>
concept ed25519_export = key_export<Engine>;

/** `sign(state, message, signature)`: RFC 8032's Ed25519 over the whole message. */
template <class Engine>
concept ed25519_signing =
    stateful_engine<Engine> &&
    requires(Engine::state const& engine_state, std::span<std::uint8_t const> message_bytes,
             std::span<std::uint8_t, ed25519_signature_size> signature_output) {
        { Engine::sign(engine_state, message_bytes, signature_output) } noexcept -> fallible;
    };

/**
 * `verify(public_key, message, signature)`: on public data, no state; `invalid_signature` when
 * the signature does not hold.
 */
template <class Engine>
concept ed25519_verifying =
    requires(std::span<std::uint8_t const, ed25519_public_key_size> public_key,
             std::span<std::uint8_t const> message_bytes,
             std::span<std::uint8_t const, ed25519_signature_size> signature_bytes) {
        { Engine::verify(public_key, message_bytes, signature_bytes) } noexcept -> fallible;
    };

/**
 * The birational map to X25519: `x25519_secret(state, out)` from the key pair and
 * `to_x25519_public(public_key, out)` from the public key.
 *
 * `x25519_secret` is an export in all but name: the derived X25519 secret leaves the backend,
 * written only on success. A backend whose Ed25519 keys never leave it has no
 * @ref ed25519_export and has no `x25519_secret` either; `exports_secret_keys_v` governs both
 * (task 3.1).
 */
template <class Engine>
concept ed25519_to_x25519 =
    stateful_engine<Engine> &&
    requires(Engine::state const& engine_state,
             std::span<std::uint8_t const, ed25519_public_key_size> public_key,
             std::span<std::uint8_t, ed25519_x25519_key_size> output_bytes) {
        { Engine::x25519_secret(engine_state, output_bytes) } noexcept -> fallible;
        { Engine::to_x25519_public(public_key, output_bytes) } noexcept -> fallible;
    };

/**
 * Ed25519ph (RFC 8032's prehashed variant) over a key engine `KeyEngine`: `begin(state)`,
 * `update(state, piece)` any number of times, then `sign(state, key_state, signature)` or
 * `verify(state, public_key, signature)`; and the one-shot `sign_digest` and `verify_digest` over
 * a SHA-512 digest the program made; `reset(state)` wipes a message left unfinished. The state is
 * a hashing state with no secret and no handle, so it needs no `move`.
 */
template <class Engine, class KeyEngine>
concept ed25519ph = requires(Engine::state& begun_state, KeyEngine::state const& key_state,
                             std::span<std::uint8_t const> piece_bytes,
                             std::span<std::uint8_t const, ed25519_public_key_size> public_key,
                             std::span<std::uint8_t const, ed25519ph_digest_size> digest_bytes,
                             std::span<std::uint8_t const, ed25519_signature_size> signature_bytes,
                             std::span<std::uint8_t, ed25519_signature_size> signature_output) {
    { Engine::begin(begun_state) } noexcept -> fallible;
    { Engine::update(begun_state, piece_bytes) } noexcept -> std::same_as<void>;
    { Engine::sign(begun_state, key_state, signature_output) } noexcept -> fallible;
    { Engine::verify(begun_state, public_key, signature_bytes) } noexcept -> fallible;
    { Engine::sign_digest(key_state, digest_bytes, signature_output) } noexcept -> fallible;
    { Engine::verify_digest(public_key, digest_bytes, signature_bytes) } noexcept -> fallible;
    { Engine::reset(begun_state) } noexcept -> std::same_as<void>;
};

}  // namespace webcpp::crypto::detail::backend

#endif  // WEBCPP_CRYPTO_DETAIL_BACKEND_ED25519_HPP
