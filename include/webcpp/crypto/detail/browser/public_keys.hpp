// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The public keys of the browser's imported key pairs, computed by the family's native default
 backend from the secret already in WebAssembly memory (owner decision 8, design D6), never by a
 JavaScript round trip: libsodium for Ed25519 and X25519, BearSSL for P-256, whose public points a
 browser public key checks and decompresses with it too (design D10), on public data. A program
 that imports a browser key pair, or makes a browser P-256 public key, links that backend's line
 (`/webcpp/crypto//ed25519-default`, `/webcpp/crypto//x25519-default`,
 `/webcpp/crypto//p256-default`), which the generated refusal names when it does not.
 Target-independent: each helper builds wherever its backend does, so that the native lanes test
 it. No helper holds a timing guard: the engine calls it inside the public function's.
*/
#ifndef WEBCPP_CRYPTO_DETAIL_BROWSER_PUBLIC_KEYS_HPP
#define WEBCPP_CRYPTO_DETAIL_BROWSER_PUBLIC_KEYS_HPP

#include <webcpp/crypto/config.hpp>
#include <webcpp/crypto/detail/capabilities.hpp>
#include <webcpp/crypto/detail/defaults.hpp>
#include <webcpp/crypto/detail/p_curves.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/secure/secret.hpp>

#ifdef WEBCPP_CRYPTO_HAS_BEARSSL
#include <webcpp/crypto/backends/bearssl.hpp>
#endif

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

/**
 Stops the build, naming the line to link, where P-256's native default backend, which a browser
 P-256 key's helpers call as BearSSL, is not linked or is not BearSSL.

 @tparam Default The family's native default backend (`default_backend_t<families::p256>`).
*/
template <class Default>
constexpr void require_p256_default() noexcept {
    static_assert(std::is_same_v<Default, backends::bearssl>,
                  "webcpp::crypto: the browser computes and checks a P-256 key's public point with "
                  "the family's native default backend, which this helper calls as BearSSL: a "
                  "change of P-256's default in crypto.json changes this helper with it.");
    if constexpr (!linked<Default>) {
        // The generated refusal of the family's primary engine, whose one failing assertion here
        // names the line to link.
        WEBCPP_CRYPTO_DETAIL_REFUSE_P256(Default);
    }
}

/**
 P-256's public point of a scalar, d * G, uncompressed, by BearSSL's `mulgen`; the scalar's copy
 in BearSSL's state is wiped.

 @tparam Default The family's native default backend (`default_backend_t<families::p256>`,
 BearSSL on every target): a parameter so that the generated refusal speaks only where the helper
 is called.
 @param scalar_bytes The scalar, secret, 0 < d < n (the family's header has checked it).
 @return The point; `backend_failure`, which a valid scalar cannot cause.
*/
template <class Default = default_backend_t<families::p256>>
[[nodiscard]] boost::system::result<std::array<std::uint8_t, 65>> p256_public_from_scalar(
    std::span<std::uint8_t const, 32> scalar_bytes) noexcept {
    require_p256_default<Default>();
#ifdef WEBCPP_CRYPTO_HAS_BEARSSL
    using engine = p_curve_engine<families::p256, backends::bearssl>;
    engine::state scalar_state;
    auto const imported = engine::import_secret(scalar_state, scalar_bytes);
    if (!imported) {
        return imported.error();
    }
    std::array<std::uint8_t, 65> const point_bytes = scalar_state.point;
    engine::reset(scalar_state);
    return point_bytes;
#else
    // Never compiled into a program: the refusal above stopped the build.
    static_cast<void>(scalar_bytes);
    return error::backend_failure;
#endif
}

/**
 Whether an uncompressed point is on P-256, its coordinates below p, by BearSSL's decoding: the
 check of every P-256 public key, on public data.

 @tparam Default The family's native default backend (`default_backend_t<families::p256>`).
 @param point_bytes 65 bytes whose first is 04 (the family's header has checked it).
 @return Whether the point is valid.
*/
template <class Default = default_backend_t<families::p256>>
[[nodiscard]] bool p256_valid_point(std::span<std::uint8_t const, 65> point_bytes) noexcept {
    require_p256_default<Default>();
#ifdef WEBCPP_CRYPTO_HAS_BEARSSL
    return p_curve_engine<families::p256, backends::bearssl>::valid_point(point_bytes);
#else
    // Never compiled into a program: the refusal above stopped the build.
    static_cast<void>(point_bytes);
    return false;
#endif
}

/**
 The y of a compressed P-256 point, by BearSSL's square root (its engine's `decompress`), on
 public data.

 @tparam Default The family's native default backend (`default_backend_t<families::p256>`).
 @param parity_prefix 02 or 03. @param x_bytes x, big-endian. @param y_output y, written on
 success.
 @return False, with nothing written, for another prefix or an x that is no point's.
*/
template <class Default = default_backend_t<families::p256>>
[[nodiscard]] bool p256_decompress(std::uint8_t parity_prefix,
                                   std::span<std::uint8_t const, 32> x_bytes,
                                   std::span<std::uint8_t, 32> y_output) noexcept {
    require_p256_default<Default>();
#ifdef WEBCPP_CRYPTO_HAS_BEARSSL
    return p_curve_engine<families::p256, backends::bearssl>::decompress(parity_prefix, x_bytes,
                                                                         y_output);
#else
    // Never compiled into a program: the refusal above stopped the build.
    static_cast<void>(parity_prefix);
    static_cast<void>(x_bytes);
    static_cast<void>(y_output);
    return false;
#endif
}

}  // namespace webcpp::crypto::detail::browser

#endif  // WEBCPP_CRYPTO_DETAIL_BROWSER_PUBLIC_KEYS_HPP
