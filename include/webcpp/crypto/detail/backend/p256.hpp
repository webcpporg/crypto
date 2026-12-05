// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_CRYPTO_DETAIL_BACKEND_P256_HPP
#define WEBCPP_CRYPTO_DETAIL_BACKEND_P256_HPP

#include <webcpp/crypto/detail/backend/common.hpp>
#include <webcpp/crypto/detail/backend/keys.hpp>

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <span>

/** P-256's capabilities (design D4), the key ones per @ref key_import and its siblings. */
namespace webcpp::crypto::detail::backend {

/** P-256's uncompressed point size: 0x04, x, y. */
inline constexpr std::size_t p256_point_size = 65;
/** P-256's field element and scalar size: a coordinate, a digest, a shared x. */
inline constexpr std::size_t p256_element_size = 32;
/** P-256's ECDSA signature size, r || s. */
inline constexpr std::size_t p256_signature_size = 64;
/** The longest DER form of a P-256 ECDSA signature. */
inline constexpr std::size_t p256_der_max_size = 72;

/** P-256 from its scalar, `0 < d < n`. */
template <class Engine>
concept p256_import = key_import<Engine>;
/** P-256 drawn by the backend. */
template <class Engine>
concept p256_generate = key_generate<Engine>;
/** P-256's public point, uncompressed. */
template <class Engine>
concept p256_public = key_public<Engine, p256_point_size>;
/** P-256's scalar back. */
template <class Engine>
concept p256_export = key_export<Engine>;

/**
 * P-256's points, on public data and with no state: `valid_point(point)` and
 * `decompress(parity_prefix, x, y)`, each a predicate.
 */
template <class Engine>
concept p256_point =
    requires(std::span<std::uint8_t const, p256_point_size> point_bytes, std::uint8_t parity_prefix,
             std::span<std::uint8_t const, p256_element_size> x_bytes,
             std::span<std::uint8_t, p256_element_size> y_output) {
        { Engine::valid_point(point_bytes) } noexcept -> std::same_as<bool>;
        { Engine::decompress(parity_prefix, x_bytes, y_output) } noexcept -> std::same_as<bool>;
    };

/** `sign(state, digest, signature)`: ECDSA over a 32-byte digest, the signature r || s. */
template <class Engine>
concept p256_ecdsa_signing =
    stateful_engine<Engine> &&
    requires(Engine::state const& engine_state,
             std::span<std::uint8_t const, p256_element_size> digest_bytes,
             std::span<std::uint8_t, p256_signature_size> signature_output) {
        { Engine::sign(engine_state, digest_bytes, signature_output) } noexcept -> fallible;
    };

/** `verify(point, digest, signature)`: on public data, a predicate. */
template <class Engine>
concept p256_ecdsa_verifying =
    requires(std::span<std::uint8_t const, p256_point_size> point_bytes,
             std::span<std::uint8_t const, p256_element_size> digest_bytes,
             std::span<std::uint8_t const, p256_signature_size> signature_bytes) {
        {
            Engine::verify(point_bytes, digest_bytes, signature_bytes)
        } noexcept -> std::same_as<bool>;
    };

/** `ecdh_x(state, peer_point, shared)`: the shared point's x coordinate (WebCrypto's form). */
template <class Engine>
concept p256_ecdh =
    stateful_engine<Engine> && requires(Engine::state const& engine_state,
                                        std::span<std::uint8_t const, p256_point_size> peer_point,
                                        std::span<std::uint8_t, p256_element_size> shared_output) {
        { Engine::ecdh_x(engine_state, peer_point, shared_output) } noexcept -> fallible;
    };

/**
 * ECDSA's DER signature form, on public data: `to_der(signature, out)` gives the DER length (at
 * most @ref p256_der_max_size), `from_der(der, signature)` is a predicate.
 */
template <class Engine>
concept ecdsa_der = requires(std::span<std::uint8_t const, p256_signature_size> signature_bytes,
                             std::span<std::uint8_t, p256_der_max_size> der_output,
                             std::span<std::uint8_t const> der_bytes,
                             std::span<std::uint8_t, p256_signature_size> signature_output) {
    { Engine::to_der(signature_bytes, der_output) } noexcept -> std::same_as<std::size_t>;
    { Engine::from_der(der_bytes, signature_output) } noexcept -> std::same_as<bool>;
};

}  // namespace webcpp::crypto::detail::backend

#endif  // WEBCPP_CRYPTO_DETAIL_BACKEND_P256_HPP
