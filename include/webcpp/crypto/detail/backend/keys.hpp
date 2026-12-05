// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_CRYPTO_DETAIL_BACKEND_KEYS_HPP
#define WEBCPP_CRYPTO_DETAIL_BACKEND_KEYS_HPP

#include <webcpp/crypto/detail/backend/common.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

/**
 * The key capabilities (design D3, D4), split by what each does to the key, with the same
 * operation names on every curve:
 *
 * | Capability | Operation | Needs the secret in memory |
 * | --- | --- | --- |
 * | `*_import` | `import_secret(state, secret)` | yes, briefly |
 * | `*_generate` | `generate(state)`, the backend drawing the secret | no |
 * | `*_public` | `public_key(state, out)` | no |
 * | the uses | `sign`, `agree`, `ecdh_x`, ... on `state const&` | no |
 * | `*_export` | `export_secret(state, out)` | yes |
 *
 * A state may be an opaque handle: every use reads the state only through its engine, so a
 * backend whose keys never leave it implements generate, public and the uses without import or
 * export. Each key engine is a `stateful_engine` (`move`, `reset` releasing a handle). Export may
 * fail at run time (`not_supported`, a key a token holds), so it returns `result<void>`.
 *
 * The four key concepts take no curve: every curve's import, generate and export are the same
 * constraint (`ed25519_import`, `x25519_import` and `p256_import` all name @ref key_import, over
 * the shared @ref secret_key_size), and only `*_public` differs by its size. A concept therefore
 * does not tell an X25519 engine from a P-256 one; the engine's family does, as its table cell
 * carries it (task 3.1).
 */
namespace webcpp::crypto::detail::backend {

/** A curve's secret key size, the same for its three curves here: 32 bytes. */
inline constexpr std::size_t secret_key_size = 32;

/** `import_secret(state, secret)`: a key from its secret bytes, refused when out of range. */
template <class Engine>
concept key_import = stateful_engine<Engine> &&
                     requires(Engine::state& engine_state,
                              std::span<std::uint8_t const, secret_key_size> secret_bytes) {
                         { Engine::import_secret(engine_state, secret_bytes) } noexcept -> fallible;
                     };

/** `generate(state)`: a key whose secret the backend draws itself. */
template <class Engine>
concept key_generate = stateful_engine<Engine> && requires(Engine::state& engine_state) {
    { Engine::generate(engine_state) } noexcept -> fallible;
};

/** `export_secret(state, out)`: the secret bytes back, written only on success. */
template <class Engine>
concept key_export =
    stateful_engine<Engine> && requires(Engine::state const& engine_state,
                                        std::span<std::uint8_t, secret_key_size> secret_output) {
        { Engine::export_secret(engine_state, secret_output) } noexcept -> fallible;
    };

/** `public_key(state, out)`: the public key of a state, of `PublicSize` bytes. */
template <class Engine, std::size_t PublicSize>
concept key_public =
    stateful_engine<Engine> &&
    requires(Engine::state const& engine_state, std::span<std::uint8_t, PublicSize> public_output) {
        { Engine::public_key(engine_state, public_output) } noexcept -> fallible;
    };

}  // namespace webcpp::crypto::detail::backend

#endif  // WEBCPP_CRYPTO_DETAIL_BACKEND_KEYS_HPP
