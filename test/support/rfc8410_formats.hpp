// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The malformed DER of RFC 8410's keys, which Ed25519's and X25519's formats tests share (design
// D4, D30): an SPKI of 44 bytes with a 12-byte prefix and a PKCS#8 of 48 bytes with a 16-byte
// prefix, each refused when its framing changes (support/format_checks.hpp's check_der_framing),
// when it names the curve's 448-bit sibling, and, for the PKCS#8, when it is version 2 (RFC 5958's
// OneAsymmetricKey with the public key: 30 51, 83 bytes, the size design's "Deferred: PKCS#8 v2"
// gives, past today's decode bound, so codecs' input_too_long) or marked version 2 without the
// public key; invalid_encoding within the bound, input_too_long past it. It includes
// support/format_checks.hpp, whose rule it keeps: a program includes it once.

#ifndef WEBCPP_TEST_CRYPTO_SUPPORT_RFC8410_FORMATS_HPP
#define WEBCPP_TEST_CRYPTO_SUPPORT_RFC8410_FORMATS_HPP

#include "format_checks.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/formats.hpp>

#include <boost/core/lightweight_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace webcpp::crypto::test {

/** The size of the prefix of RFC 8410's SPKI, before the key's 32 bytes. */
inline constexpr std::size_t rfc8410_spki_prefix = 12;

/** The size of the prefix of RFC 8410's PKCS#8, before the key's 32 bytes. */
inline constexpr std::size_t rfc8410_pkcs8_prefix = 16;

/**
 * Checks that every malformed DER of a key of RFC 8410 is refused: `spki` and `pkcs8`, a valid
 * SPKI and PKCS#8 of the curve, with a changed framing; with `sibling`, the last byte of the OID
 * of the curve's 448-bit sibling (1.3.101.113 for Ed448, 1.3.101.111 for X448), in place of the
 * curve's; and, for the PKCS#8, version 2 with `public_key` and marked version 2 alone. Each is
 * invalid_encoding within the pair's decode bound and codecs' input_too_long past it
 * (`expected_error`): the version 2 with the public key, 83 bytes, is past the PKCS#8's 48,
 * directly and through `pem(pkcs8)`.
 */
template <class PublicKey, class Keypair>
void check_rfc8410_der(std::span<std::uint8_t const> spki, std::span<std::uint8_t const> pkcs8,
                       std::array<std::uint8_t, 32> const& public_key, std::uint8_t sibling) {
    check_der_framing<PublicKey>(formats::spki, spki, rfc8410_spki_prefix,
                                 crypto::error::invalid_encoding);
    check_der_framing<Keypair>(formats::pkcs8, pkcs8, rfc8410_pkcs8_prefix,
                               crypto::error::invalid_encoding);

    std::vector<std::uint8_t> version2(pkcs8.begin(), pkcs8.end());
    version2[1] = 0x51;
    version2[4] = 0x01;
    version2.insert(version2.end(), {0x81, 0x21, 0x00});
    version2.insert(version2.end(), public_key.begin(), public_key.end());
    BOOST_TEST_EQ(version2.size(), 83U);
    check_refused<Keypair>(
        formats::pkcs8, version2,
        expected_error<formats::pkcs8_t, Keypair>(version2.size(), crypto::error::invalid_encoding),
        "PKCS#8 version 2 with the public key");
    auto const version2_text = codecs::encode(codecs::formats::armor("PRIVATE KEY"), version2,
                                              codecs::tokens::return_string);
    if (BOOST_TEST(version2_text.has_value())) {
        auto const through_pem =
            codecs::decode<Keypair>(formats::pem(formats::pkcs8), std::string_view{*version2_text});
        BOOST_TEST(!through_pem.has_value() &&
                   through_pem.error() == codecs::error::input_too_long);
    }
    std::vector<std::uint8_t> version1_marked_2(pkcs8.begin(), pkcs8.end());
    version1_marked_2[4] = 0x01;
    check_refused<Keypair>(formats::pkcs8, version1_marked_2, crypto::error::invalid_encoding,
                           "PKCS#8 marked version 2 without the public key");

    std::vector<std::uint8_t> sibling_spki(spki.begin(), spki.end());
    sibling_spki[8] = sibling;
    check_refused<PublicKey>(formats::spki, sibling_spki, crypto::error::invalid_encoding,
                             "the 448-bit sibling's OID");
    std::vector<std::uint8_t> sibling_pkcs8(pkcs8.begin(), pkcs8.end());
    sibling_pkcs8[11] = sibling;
    check_refused<Keypair>(formats::pkcs8, sibling_pkcs8, crypto::error::invalid_encoding,
                           "the 448-bit sibling's OID");
}

}  // namespace webcpp::crypto::test

#endif  // WEBCPP_TEST_CRYPTO_SUPPORT_RFC8410_FORMATS_HPP
