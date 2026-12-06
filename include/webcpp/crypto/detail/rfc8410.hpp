// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_CRYPTO_DETAIL_RFC8410_HPP
#define WEBCPP_CRYPTO_DETAIL_RFC8410_HPP

#include <webcpp/crypto/config.hpp>

#include <webcpp/crypto/error.hpp>
#include <webcpp/secure/constant_time_equal.hpp>
#include <webcpp/secure/declassify.hpp>

#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

/**
 * RFC 8410's fixed layouts for Ed25519's and X25519's SPKI and PKCS#8: a prefix, then the 32 key
 * bytes. RFC 8410 fixes the layout around the key, so writing and reading it is constants rather
 * than cryptography: no backend is called (backend-concepts design D4, the formats engines
 * dissolved), and a key's formats need of its backend only the key capabilities, `*_public`,
 * `*_import` and `*_export`. A decoding is accepted only where its prefix is the one encoding the
 * key gives, compared with `constant_time_equal`, and its size the one size (the callers check it),
 * which is the formats change's re-encoding test for a fixed layout (its D30).
 */
namespace webcpp::crypto::detail::rfc8410 {

/** The size of the key RFC 8410's layouts hold for Ed25519 and X25519. */
inline constexpr std::size_t key_size = 32;

/**
 * Writes the prefix, then the key.
 *
 * @tparam PrefixSize The prefix's size.
 * @param prefix_bytes The format's prefix.
 * @param key_bytes The key.
 * @param output_bytes The prefix's size and the key's.
 */
template <std::size_t PrefixSize>
void encode(std::array<std::uint8_t, PrefixSize> const& prefix_bytes,
            std::span<std::uint8_t const, key_size> key_bytes,
            std::span<std::uint8_t, PrefixSize + key_size> output_bytes) noexcept {
    std::ranges::copy(key_bytes, std::ranges::copy(prefix_bytes, output_bytes.begin()).out);
}

/**
 * Copies the key out of an encoding whose prefix is the format's.
 *
 * Whether the prefix is the format's is public, since it is reported: marked so for the
 * constant-time checks, for an encoding read from a secret text (a PKCS#8's PEM), whose prefix
 * carries the text's secrecy through its base64.
 *
 * @tparam PrefixSize The prefix's size.
 * @param prefix_bytes The format's prefix.
 * @param der_bytes The prefix's size and the key's.
 * @param key_bytes The key, written only when the prefix is the format's.
 * @return Nothing; `invalid_encoding`.
 */
template <std::size_t PrefixSize>
[[nodiscard]] boost::system::result<void> decode(
    std::array<std::uint8_t, PrefixSize> const& prefix_bytes,
    std::span<std::uint8_t const, PrefixSize + key_size> der_bytes,
    std::span<std::uint8_t, key_size> key_bytes) noexcept {
    // Not const: the branch reads it again after the mark (secure::declassify's tip).
    // NOLINTNEXTLINE(misc-const-correctness): see above
    bool prefix_matches =
        secure::constant_time_equal(der_bytes.template first<PrefixSize>(), prefix_bytes);
    secure::declassify(prefix_matches);
    if (!prefix_matches) {
        return error::invalid_encoding;
    }
    std::ranges::copy(der_bytes.template last<key_size>(), key_bytes.begin());
    return {};
}

}  // namespace webcpp::crypto::detail::rfc8410

namespace webcpp::crypto::detail {

/**
 * RFC 8410's SPKI before an Ed25519 public key: SEQUENCE, AlgorithmIdentifier 1.3.101.112,
 * BIT STRING.
 */
inline constexpr std::array<std::uint8_t, 12> ed25519_spki_prefix{
    0x30, 0x2a,                                // SEQUENCE, 42 bytes
    0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,  // AlgorithmIdentifier, OID 1.3.101.112
    0x03, 0x21, 0x00,                          // BIT STRING, 33 bytes, no unused bits
};
/**
 * RFC 8410's PKCS#8 (version 1) before an Ed25519 seed: OneAsymmetricKey, OCTET STRING of an
 * OCTET STRING.
 */
inline constexpr std::array<std::uint8_t, 16> ed25519_pkcs8_prefix{
    0x30, 0x2e,                                // SEQUENCE, 46 bytes
    0x02, 0x01, 0x00,                          // INTEGER 0, version 1
    0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,  // AlgorithmIdentifier, OID 1.3.101.112
    0x04, 0x22, 0x04, 0x20,                    // OCTET STRING, 34 bytes: an OCTET STRING, 32
};
/**
 * RFC 8410's SPKI before an X25519 public key: SEQUENCE, AlgorithmIdentifier 1.3.101.110,
 * BIT STRING.
 */
inline constexpr std::array<std::uint8_t, 12> x25519_spki_prefix{
    0x30, 0x2a,                                // SEQUENCE, 42 bytes
    0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e,  // AlgorithmIdentifier, OID 1.3.101.110
    0x03, 0x21, 0x00,                          // BIT STRING, 33 bytes, no unused bits
};
/**
 * RFC 8410's PKCS#8 (version 1) before an X25519 secret key: OneAsymmetricKey, OCTET STRING of an
 * OCTET STRING.
 */
inline constexpr std::array<std::uint8_t, 16> x25519_pkcs8_prefix{
    0x30, 0x2e,                                // SEQUENCE, 46 bytes
    0x02, 0x01, 0x00,                          // INTEGER 0, version 1
    0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e,  // AlgorithmIdentifier, OID 1.3.101.110
    0x04, 0x22, 0x04, 0x20,                    // OCTET STRING, 34 bytes: an OCTET STRING, 32
};

}  // namespace webcpp::crypto::detail

#endif  // WEBCPP_CRYPTO_DETAIL_RFC8410_HPP
