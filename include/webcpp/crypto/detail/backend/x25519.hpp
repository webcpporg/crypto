// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_CRYPTO_DETAIL_BACKEND_X25519_HPP
#define WEBCPP_CRYPTO_DETAIL_BACKEND_X25519_HPP

#include <webcpp/crypto/detail/backend/common.hpp>
#include <webcpp/crypto/detail/backend/keys.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

/**
 * X25519's capabilities (design D4), the key ones per @ref key_import and its siblings, over the
 * shared @ref secret_key_size.
 */
namespace webcpp::crypto::detail::backend {

/** The size of an X25519 key, secret or public, and of its shared secret. */
inline constexpr std::size_t x25519_key_size = 32;

/** X25519 from its secret bytes. */
template <class Engine>
concept x25519_import = key_import<Engine>;
/** X25519 drawn by the backend. */
template <class Engine>
concept x25519_generate = key_generate<Engine>;
/** X25519's public key, its base-point multiple. */
template <class Engine>
concept x25519_public = key_public<Engine, x25519_key_size>;
/** X25519's secret back. */
template <class Engine>
concept x25519_export = key_export<Engine>;

/** `agree(state, peer_public_key, shared)`: refuses an all-zero shared secret. */
template <class Engine>
concept x25519_agreement = stateful_engine<Engine> &&
                           requires(Engine::state const& engine_state,
                                    std::span<std::uint8_t const, x25519_key_size> peer_public_key,
                                    std::span<std::uint8_t, x25519_key_size> shared_output) {
                               {
                                   Engine::agree(engine_state, peer_public_key, shared_output)
                               } noexcept -> fallible;
                           };

}  // namespace webcpp::crypto::detail::backend

#endif  // WEBCPP_CRYPTO_DETAIL_BACKEND_X25519_HPP
