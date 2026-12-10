// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_CRYPTO_DETAIL_RFC5915_HPP
#define WEBCPP_CRYPTO_DETAIL_RFC5915_HPP

#include <webcpp/crypto/config.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

/**
 * P-256's PKCS#8, RFC 5208 around RFC 5915's ECPrivateKey with its public key and no parameters,
 * 138 bytes: a fixed layout of constants around the scalar and the uncompressed point, written by
 * the key pair's `formats::pkcs8` and by the browser's import of a scalar (browser-backend's design
 * D6), which needs no formats header. Writing it is constants rather than cryptography: no backend
 * is called.
 */
namespace webcpp::crypto::detail {

/**
 * PKCS#8 before the scalar: version 0, the AlgorithmIdentifier (id-ecPublicKey 1.2.840.10045.2.1,
 * secp256r1 1.2.840.10045.3.1.7), and an OCTET STRING holding RFC 5915's ECPrivateKey (version 1,
 * then its 32-byte OCTET STRING), with no [0] parameters.
 */
inline constexpr std::array<std::uint8_t, 36> p256_pkcs8_prefix{
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
    0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x03, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02, 0x01, 0x01, 0x04, 0x20,
};

/** PKCS#8 between the scalar and the uncompressed public point: ECPrivateKey's [1] BIT STRING. */
inline constexpr std::array<std::uint8_t, 5> p256_pkcs8_infix{0xa1, 0x44, 0x03, 0x42, 0x00};

/** The size of P-256's scalar in the layout. */
inline constexpr std::size_t p256_pkcs8_scalar_size = 32;

/** The size of P-256's uncompressed point in the layout. */
inline constexpr std::size_t p256_pkcs8_point_size = 65;

/** The size of P-256's PKCS#8: the prefix, the scalar, the infix and the public point. */
inline constexpr std::size_t p256_pkcs8_size = p256_pkcs8_prefix.size() + p256_pkcs8_scalar_size +
                                               p256_pkcs8_infix.size() + p256_pkcs8_point_size;

static_assert(p256_pkcs8_size == 138);

/**
 * Writes P-256's PKCS#8 of a scalar and its public point.
 *
 * @param scalar_bytes The secret scalar, big-endian.
 * @param point_bytes The scalar's uncompressed point, d * G.
 * @param output_bytes The 138 bytes.
 */
inline void write_p256_pkcs8(std::span<std::uint8_t const, p256_pkcs8_scalar_size> scalar_bytes,
                             std::span<std::uint8_t const, p256_pkcs8_point_size> point_bytes,
                             std::span<std::uint8_t, p256_pkcs8_size> output_bytes) noexcept {
    auto write_cursor = std::ranges::copy(p256_pkcs8_prefix, output_bytes.begin()).out;
    write_cursor = std::ranges::copy(scalar_bytes, write_cursor).out;
    write_cursor = std::ranges::copy(p256_pkcs8_infix, write_cursor).out;
    std::ranges::copy(point_bytes, write_cursor);
}

}  // namespace webcpp::crypto::detail

#endif  // WEBCPP_CRYPTO_DETAIL_RFC5915_HPP
