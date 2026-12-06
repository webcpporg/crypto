// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The public keys of the browser's imported key pairs, computed by the family's native default
 backend from the secret already in WebAssembly memory (owner decision 8, design D6), never by a
 JavaScript round trip: libsodium for Ed25519 and X25519. A program that imports a browser key pair
 links that backend's line (`/webcpp/crypto//ed25519-default`, `/webcpp/crypto//x25519-default`),
 which the generated refusal names when it does not. Target-independent: each helper builds
 wherever its backend does, so that the native lanes test it. No helper holds a timing guard: the
 engine calls it inside the public function's.
*/
#ifndef WEBCPP_CRYPTO_DETAIL_BROWSER_PUBLIC_KEYS_HPP
#define WEBCPP_CRYPTO_DETAIL_BROWSER_PUBLIC_KEYS_HPP

#include <webcpp/crypto/config.hpp>
#include <webcpp/crypto/detail/capabilities.hpp>
#include <webcpp/crypto/detail/defaults.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/secure/secret.hpp>

#ifdef WEBCPP_CRYPTO_HAS_SODIUM
#include <webcpp/crypto/backends/sodium.hpp>

#include <sodium/crypto_scalarmult_curve25519.h>
#include <sodium/crypto_sign_ed25519.h>
#endif

#include <boost/system/result.hpp>

#include <array>
#include <cstdint>
#include <span>
#include <type_traits>

namespace webcpp::crypto::detail::browser {

/**
 Ed25519's public key of a seed, RFC 8032's A, by `crypto_sign_ed25519_seed_keypair`; libsodium's
 64-byte secret key it writes beside it is wiped.

 @tparam Default The family's native default backend (`default_backend_t<families::ed25519>`,
 libsodium on every target): a parameter so that the generated refusal speaks only where the
 helper is called.
 @param seed_bytes The seed, secret. @return The public key; `backend_failure`, or libsodium's
 initialisation's errors.
*/
template <class Default = default_backend_t<families::ed25519>>
[[nodiscard]] boost::system::result<std::array<std::uint8_t, 32>> ed25519_public_from_seed(
    std::span<std::uint8_t const, 32> seed_bytes) noexcept {
    static_assert(std::is_same_v<Default, backends::sodium>,
                  "webcpp::crypto: the browser computes an imported Ed25519 key pair's public key "
                  "with the family's native default backend, which this helper calls as libsodium: "
                  "a change of Ed25519's default in crypto.json changes this helper with it.");
    if constexpr (!linked<Default>) {
        // The generated refusal of the family's primary engine, whose one failing assertion here
        // names the line to link.
        WEBCPP_CRYPTO_DETAIL_REFUSE_ED25519(Default);
    }
#ifdef WEBCPP_CRYPTO_HAS_SODIUM
    auto const library_ready = sodium_ready();
    if (!library_ready) {
        return library_ready.error();
    }
    std::array<std::uint8_t, crypto_sign_ed25519_PUBLICKEYBYTES> public_key{};
    secure::secret<crypto_sign_ed25519_SECRETKEYBYTES> secret_key;
    if (crypto_sign_ed25519_seed_keypair(public_key.data(), secret_key.writable().data(),
                                         seed_bytes.data()) != 0) {
        return error::backend_failure;
    }
    return public_key;
#else
    // Never compiled into a program: the refusal above stopped the build.
    static_cast<void>(seed_bytes);
    return error::backend_failure;
#endif
}

/**
 X25519's public key of a secret key, RFC 7748's X25519(k, 9), by
 `crypto_scalarmult_curve25519_base`, which clamps the key as RFC 7748 does.

 @tparam Default The family's native default backend (`default_backend_t<families::x25519>`,
 libsodium on every target): a parameter so that the generated refusal speaks only where the
 helper is called.
 @param secret_bytes The secret key, secret. @return The public key; `backend_failure`, or
 libsodium's initialisation's errors.
*/
template <class Default = default_backend_t<families::x25519>>
[[nodiscard]] boost::system::result<std::array<std::uint8_t, 32>> x25519_public_from_secret(
    std::span<std::uint8_t const, 32> secret_bytes) noexcept {
    static_assert(std::is_same_v<Default, backends::sodium>,
                  "webcpp::crypto: the browser computes an imported X25519 key pair's public key "
                  "with the family's native default backend, which this helper calls as libsodium: "
                  "a change of X25519's default in crypto.json changes this helper with it.");
    if constexpr (!linked<Default>) {
        // The generated refusal of the family's primary engine, whose one failing assertion here
        // names the line to link.
        WEBCPP_CRYPTO_DETAIL_REFUSE_X25519(Default);
    }
#ifdef WEBCPP_CRYPTO_HAS_SODIUM
    auto const library_ready = sodium_ready();
    if (!library_ready) {
        return library_ready.error();
    }
    std::array<std::uint8_t, crypto_scalarmult_curve25519_BYTES> public_key{};
    if (crypto_scalarmult_curve25519_base(public_key.data(), secret_bytes.data()) != 0) {
        return error::backend_failure;
    }
    return public_key;
#else
    // Never compiled into a program: the refusal above stopped the build.
    static_cast<void>(secret_bytes);
    return error::backend_failure;
#endif
}

}  // namespace webcpp::crypto::detail::browser

#endif  // WEBCPP_CRYPTO_DETAIL_BROWSER_PUBLIC_KEYS_HPP
