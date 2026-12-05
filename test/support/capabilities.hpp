// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_TEST_CRYPTO_SUPPORT_CAPABILITIES_HPP
#define WEBCPP_TEST_CRYPTO_SUPPORT_CAPABILITIES_HPP

#include <webcpp/crypto/supports.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <type_traits>

namespace webcpp::test {

/**
 * The size of the key an algorithm's factory takes: its `key_size`, else a secret key's 32.
 */
template <class Algorithm>
constexpr std::size_t key_size_of() {
    if constexpr (requires { Algorithm::key_size; }) {
        return Algorithm::key_size;
    } else {
        return 32;
    }
}

/**
 * Makes an algorithm, through the type a program names, from a key whose bytes are all 1 (its
 * `from_key`, a key pair's `from_secret`, `crypto_kx`'s `derive_from_seed`), or, for one made of
 * an X25519 key pair and a peer's public key (a box, `from_keys`), from the key pair of that key
 * as its secret and that key as the peer's, or, for one keyed by no key of its own (Ed25519ph's
 * signer), begins it, or, for an algorithm that is no object (Poly1305), authenticates the empty
 * message under that key, or, for sealed boxes, seals an empty message to that key as a public key:
 * a cell the capability table marks present whose engine is missing fails to compile here. The type
 * names its family and its algorithm as the table does, and `supports_v` says that the backend has
 * it.
 *
 * @tparam Algorithm The type a program names, on `Backend`.
 * @tparam Family Its family's tag.
 * @tparam Name Its algorithm's tag.
 * @tparam Backend Its backend.
 * @return Whether the factory, `begin`, `authenticate` or `seal` succeeded.
 */
template <class Algorithm, class Family, class Name, class Backend>
[[nodiscard]] bool made() {
    static_assert(std::is_same_v<typename Algorithm::family_type, Family>);
    static_assert(std::is_same_v<typename Algorithm::name_type, Name>);
    static_assert(webcpp::crypto::supports_v<Algorithm, Backend>);
    std::array<std::uint8_t, key_size_of<Algorithm>()> key_bytes{};
    key_bytes.fill(1);
    if constexpr (requires { Algorithm::begin(); }) {
        return Algorithm::begin().has_value();
    } else if constexpr (requires { Algorithm::from_key(key_bytes); }) {
        return Algorithm::from_key(key_bytes).has_value();
    } else if constexpr (requires { Algorithm::from_secret(key_bytes); }) {
        return Algorithm::from_secret(key_bytes).has_value();
    } else if constexpr (requires { Algorithm::derive_from_seed(key_bytes); }) {
        return Algorithm::derive_from_seed(key_bytes).has_value();
    } else if constexpr (requires {
                             Algorithm::authenticate(key_bytes, std::span<std::uint8_t const>());
                         }) {
        return Algorithm::authenticate(key_bytes, std::span<std::uint8_t const>()).has_value();
    } else {
        static_assert(
            requires {
                typename Algorithm::keypair_type;
                Algorithm::key_size;
            }, "an algorithm of the capability table that this helper does not know how to make");
        // A box, made of an X25519 key pair and a peer's public key, or a sealed box, sealing to
        // a public key: both of that key, the key pair's secret and the peer's public key.
        auto const peer_key = Algorithm::public_key_type::from_bytes(key_bytes);
        if (!peer_key) {
            return false;
        }
        if constexpr (requires { Algorithm::overhead; }) {
            std::array<std::uint8_t, Algorithm::overhead> sealed{};
            return Algorithm::seal(*peer_key, {}, sealed).has_value();
        } else {
            auto const own_keypair = Algorithm::keypair_type::from_secret(key_bytes);
            return own_keypair && Algorithm::from_keys(*own_keypair, *peer_key).has_value();
        }
    }
}

}  // namespace webcpp::test

#endif  // WEBCPP_TEST_CRYPTO_SUPPORT_CAPABILITIES_HPP
