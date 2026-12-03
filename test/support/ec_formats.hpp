// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The formats checks P-256's and secp256k1's tests share (design D5, D6, R16): a small DER builder
// that writes RFC 5480's SPKI, RFC 5915's ECPrivateKey inside PKCS#8 and an ECDSA-Sig-Value from
// the ASN.1, so that a curve's constants are checked against something they were not copied from;
// the default point forms taking both sizes (check_default_forms_take_both); a PEM payload larger
// than the type's longest DER, codecs' input_too_long on every path as the same DER given directly
// is (check_pem_payload_refused, one-verb's Review Focus 4); and the DER of an ECDSA signature,
// parameterised by the curve's order (check_der_signature, Review Focus 4): out of range, a short
// span, every length of r and s, a DER past 72 bytes input_too_long. It includes
// support/format_checks.hpp, whose rule it keeps: a program includes it once.

#ifndef WEBCPP_TEST_CRYPTO_SUPPORT_EC_FORMATS_HPP
#define WEBCPP_TEST_CRYPTO_SUPPORT_EC_FORMATS_HPP

#include "format_checks.hpp"
#include "hex.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/formats.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <span>
#include <string_view>
#include <vector>

namespace webcpp::crypto::test {

/** Bytes, as the builder writes them and the malformed cases change them. */
using bytes = std::vector<std::uint8_t>;

/**
 * A 2048-bit RSA public key, whose SubjectPublicKeyInfo is 294 bytes of DER (Review Focus 5,
 * ruling F30), made once with
 * `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 | openssl pkey -pubout`.
 */
inline constexpr std::string_view rsa_pem =
    "-----BEGIN PUBLIC KEY-----\n"
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuvwUCHb9XT/wzf77XdTp\n"
    "2eCF5Hazx0bVEiQ0Y13Xf5HeNdGI4V4MnL6y9ghC8Ovpcw0klhfE/3m2/BZOuPAB\n"
    "G7fYBeprqqQ4rVDdRdV8HLZkBS8k+juYJ1GX8p7F/e7kRJZ92T2OY1yWuerBBOii\n"
    "KhrpDUMLYZ+M2dlWtsNRHkNlCNnFSZIuRLg2Ixugu0ZGWRe7UNMmSQZkCxD7A4LZ\n"
    "8/4OP99+4ujBS2HZjMk2DCLoRnTN8S93/4Kpm5OyYlYnhbeUCSFV/MjGFtUZHrVq\n"
    "zWEOjAxmvrM5R1kT3bAfcq/XH3nMmsXgL+jBrVYzf/KjVBtlWWLWmZ7mM+kO3mho\n"
    "0QIDAQAB\n"
    "-----END PUBLIC KEY-----\n";

/** The parts, one after the other. */
inline bytes cat(std::initializer_list<bytes> parts) {
    bytes out;
    for (auto const& part : parts) {
        out.insert(out.end(), part.begin(), part.end());
    }
    return out;
}

/** A DER element: the tag, the length in its shortest form, the content. */
inline bytes der(std::uint8_t tag, bytes const& content) {
    bytes out{tag};
    if (content.size() < 0x80) {
        out.push_back(static_cast<std::uint8_t>(content.size()));
    } else {
        out.push_back(0x81);
        out.push_back(static_cast<std::uint8_t>(content.size()));
    }
    out.insert(out.end(), content.begin(), content.end());
    return out;
}

/** id-ecPublicKey's OID content, 1.2.840.10045.2.1. */
inline bytes ec_public_key_oid() {
    return webcpp::test::from_hex("2a8648ce3d0201");
}

/** P-256's (secp256r1's) OID content, 1.2.840.10045.3.1.7. */
inline bytes p256_oid() {
    return webcpp::test::from_hex("2a8648ce3d030107");
}

/** secp256k1's OID content, 1.3.132.0.10. */
inline bytes secp256k1_oid() {
    return webcpp::test::from_hex("2b8104000a");
}

/** The AlgorithmIdentifier of an EC key on `curve`. */
inline bytes algorithm(bytes const& curve) {
    return der(0x30, cat({der(0x06, ec_public_key_oid()), der(0x06, curve)}));
}

/** A BIT STRING of whole bytes around `point`. */
inline bytes bit_string(bytes const& point) {
    return der(0x03, cat({{0x00}, point}));
}

/** RFC 5480's SubjectPublicKeyInfo of `point` on `curve`. */
inline bytes spki_of(bytes const& curve, bytes const& point) {
    return der(0x30, cat({algorithm(curve), bit_string(point)}));
}

/** RFC 5915's ECPrivateKey, with its optional fields. */
struct ec_private_key {
    /** Its version, 1 in RFC 5915. */
    std::uint8_t version = 1;
    /** The secret scalar's bytes. */
    bytes secret;
    /** Whether the [0] parameters, the curve's OID, are written. */
    bool parameters = false;
    /** The [1] public key's point; none when empty. */
    bytes point;
};

/** The DER of `key`, its [0] parameters `curve`'s OID. */
inline bytes encoded(ec_private_key const& key, bytes const& curve) {
    bytes content = cat({der(0x02, {key.version}), der(0x04, key.secret)});
    if (key.parameters) {
        content = cat({content, der(0xa0, der(0x06, curve))});
    }
    if (!key.point.empty()) {
        content = cat({content, der(0xa1, bit_string(key.point))});
    }
    return der(0x30, content);
}

/** The PKCS#8 of `key` on `curve`, of the version `version` (0 in RFC 5208). */
inline bytes pkcs8_of(std::uint8_t version, bytes const& curve, ec_private_key const& key) {
    return der(0x30, cat({der(0x02, {version}), algorithm(curve), der(0x04, encoded(key, curve))}));
}

/**
 * An unsigned big-endian number as a DER INTEGER's content: its significant bytes, one at least,
 * with a leading zero when the first has its top bit set.
 */
inline bytes der_integer(std::span<std::uint8_t const> number) {
    auto const first = std::ranges::find_if(number, [](std::uint8_t b) { return b != 0; });
    bytes significant(first, number.end());
    if (significant.empty()) {
        significant.push_back(0);
    }
    if ((significant.front() & 0x80U) != 0) {
        significant.insert(significant.begin(), 0);
    }
    return significant;
}

/** The ECDSA-Sig-Value SEQUENCE of a signature r || s. */
inline bytes der_of(std::span<std::uint8_t const> signature) {
    auto const r = der(0x02, der_integer(signature.first(32)));
    auto const s = der(0x02, der_integer(signature.last(32)));
    return der(0x30, cat({r, s}));
}

/** SEC 1's compressed form of an uncompressed point, by hand: 02 or 03 by y's parity, then x. */
inline bytes compressed_by_hand(bytes const& point) {
    bytes out{static_cast<std::uint8_t>(0x02U | (point[64] & 1U))};
    out.insert(out.end(), point.begin() + 1, point.begin() + 33);
    return out;
}

/** r then s, as one signature's 64 bytes. */
inline bytes joined(std::span<std::uint8_t const> r, std::span<std::uint8_t const> s) {
    bytes out(r.begin(), r.end());
    out.insert(out.end(), s.begin(), s.end());
    return out;
}

/** The signature of the raw bytes r || s; a default one, the failure counted, on a refusal. */
template <class Signature>
Signature signature_of(std::span<std::uint8_t const> signature_bytes) {
    auto made = crypto::decode<Signature>(formats::raw, signature_bytes);
    if (!BOOST_TEST(made.has_value())) {
        return {};
    }
    return *made;
}

/**
 * The default forms decode the compressed point too: raw of 33 bytes, `compressed_spki` (an SPKI
 * around `key`'s compressed point) and the PEM of the compressed form give `key`, through the
 * verbs, `from_bytes` and the member; the named forms take their own size alone, the
 * uncompressed form past the compressed form's decode bound codecs' input_too_long.
 */
template <class PublicKey>
void check_default_forms_take_both(PublicKey const& key, bytes const& compressed_spki) {
    auto const compressed = bytes_of(key.compressed());
    auto const from_raw = crypto::decode<PublicKey>(formats::raw, compressed);
    BOOST_TEST(from_raw.has_value() && *from_raw == key);
    auto const from_bytes = PublicKey::from_bytes(compressed);
    BOOST_TEST(from_bytes.has_value() && *from_bytes == key);
    auto const from_spki = crypto::decode<PublicKey>(formats::spki, compressed_spki);
    BOOST_TEST(from_spki.has_value() && *from_spki == key);
    auto const from_member = PublicKey::decode(formats::spki, compressed_spki);
    BOOST_TEST(from_member.has_value() && *from_member == key);
    auto const from_text = crypto::decode<PublicKey>(
        formats::pem(formats::spki),
        crypto::encode(formats::pem(formats::spki(formats::compressed)), key)->view());
    BOOST_TEST(from_text.has_value() && *from_text == key);

    auto const point = bytes_of(key.uncompressed());
    auto const spki = encoded_bytes(formats::spki, key);
    auto const named_compressed =
        crypto::decode<PublicKey>(formats::raw(formats::compressed), point);
    BOOST_TEST(!named_compressed && named_compressed.error() == codecs::error::input_too_long);
    auto const named_uncompressed =
        crypto::decode<PublicKey>(formats::raw(formats::uncompressed), compressed);
    BOOST_TEST(!named_uncompressed &&
               named_uncompressed.error() == crypto::error::invalid_public_key);
    auto const spki_compressed =
        crypto::decode<PublicKey>(formats::spki(formats::compressed), spki);
    BOOST_TEST(!spki_compressed && spki_compressed.error() == codecs::error::input_too_long);
    auto const spki_uncompressed =
        crypto::decode<PublicKey>(formats::spki(formats::uncompressed), compressed_spki);
    BOOST_TEST(!spki_uncompressed && spki_uncompressed.error() == crypto::error::invalid_encoding);
}

/**
 * A PEM whose payload is larger than the type's longest DER (one-verb's Review Focus 4): an RSA
 * key's SPKI of 294 bytes labelled PUBLIC KEY is codecs' input_too_long through crypto::decode,
 * codecs::decode and the member, with nothing on the heap, and so is the same DER given directly
 * to codecs::decode; no intermediate holds it, so nothing is written past the bound (the fuzz
 * lane's address sanitizer reads that). An armor with no payload reaches the value codec: its
 * invalid_encoding.
 */
template <class PublicKey, class Keypair>
void check_pem_payload_refused() {
    std::size_t const before = webcpp::test::allocations();
    auto const rsa = crypto::decode<PublicKey>(formats::pem(formats::spki), rsa_pem);
    auto const rsa_codecs = codecs::decode<PublicKey>(formats::pem(formats::spki), rsa_pem);
    auto const rsa_member = PublicKey::decode(formats::pem(formats::spki), rsa_pem);
    std::string_view const empty = "-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n";
    auto const nothing = crypto::decode<PublicKey>(formats::pem(formats::spki), empty);
    std::string_view const empty_private =
        "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n";
    auto const no_pair = crypto::decode<Keypair>(formats::pem(formats::pkcs8), empty_private);
    std::size_t const after = webcpp::test::allocations();
    BOOST_TEST_EQ(after, before);
    BOOST_TEST(!rsa.has_value() && rsa.error() == codecs::error::input_too_long);
    BOOST_TEST(!rsa_codecs.has_value() && rsa_codecs.error() == codecs::error::input_too_long);
    BOOST_TEST(!rsa_member.has_value() && rsa_member.error() == codecs::error::input_too_long);
    BOOST_TEST(!nothing.has_value() && nothing.error() == crypto::error::invalid_encoding);
    BOOST_TEST(!no_pair.has_value() && no_pair.error() == crypto::error::invalid_encoding);
    auto const rsa_der = codecs::decode(codecs::formats::armor("PUBLIC KEY"), rsa_pem);
    if (BOOST_TEST(rsa_der.has_value())) {
        BOOST_TEST_EQ(rsa_der->size(), 294U);
        std::span<std::uint8_t const> const der(*rsa_der);
        std::size_t const before_direct = webcpp::test::allocations();
        auto const direct = codecs::decode<PublicKey>(formats::spki, der);
        BOOST_TEST_EQ(webcpp::test::allocations(), before_direct);
        BOOST_TEST(!direct.has_value() && direct.error() == codecs::error::input_too_long);
    }
}

/**
 * The DER of a signature whose r and s both have their high bit set, so that each takes 33 bytes:
 * 72 bytes, the longest strict DER of an ECDSA signature over a 256-bit curve, its `der` pair's
 * decode bound.
 */
template <class Signature>
bytes largest_der() {
    return encoded_bytes(formats::der,
                         signature_of<Signature>(joined(bytes(32, 0x80), bytes(32, 0x80))));
}

/**
 * A signature out of range given to DER (Review Focus 4): r = 0, s = 0, r = n, s = n, r all ones
 * (`valid`'s other half beside each) are invalid_signature from encode, with nothing written, also
 * from the value codec into a span too short for any DER (the value's fault first), and from
 * decode of their DER; their raw form is a signature still.
 */
template <class Signature>
void check_der_out_of_range(Signature const& valid, bytes const& order) {
    auto const r_value = std::span(valid.bytes()).first(32);
    auto const s_value = std::span(valid.bytes()).last(32);
    bytes const zero(32);
    for (auto const& out_of_range : {
             joined(zero, s_value),
             joined(r_value, zero),
             joined(order, s_value),
             joined(r_value, order),
             joined(bytes(32, 0xff), s_value),
         }) {
        auto const signature = signature_of<Signature>(out_of_range);
        std::array<std::uint8_t, 72> out{};
        out.fill(untouched_byte);
        auto const written = crypto::encode(formats::der, signature, std::span(out));
        BOOST_TEST(!written.has_value() && written.error() == crypto::error::invalid_signature);
        BOOST_TEST(all_untouched(out));
        auto const result = crypto::encode(formats::der, signature);
        BOOST_TEST(!result.has_value() && result.error() == crypto::error::invalid_signature);
        auto const member = signature.encode(formats::der);
        BOOST_TEST(!member.has_value() && member.error() == crypto::error::invalid_signature);
        // The value codec gives the value's fault before a short span's, nothing written.
        auto const short_span = codecs::value_codec<formats::der_t, Signature>::encode(
            formats::der, signature, std::span(out).first(1));
        BOOST_TEST(!short_span.has_value() &&
                   short_span.error() == crypto::error::invalid_signature);
        BOOST_TEST(all_untouched(out));
        auto const decoded = crypto::decode<Signature>(formats::der, der_of(out_of_range));
        BOOST_TEST(!decoded.has_value() && decoded.error() == crypto::error::invalid_signature);
        // Its raw form is a signature still: only verification and DER judge the range.
        BOOST_TEST(crypto::encode(formats::raw, signature).has_value());
    }
}

/**
 * A span one byte short of `signature`'s DER is output_too_small, untouched; one of the exact size
 * takes it, and nothing past it is written.
 */
template <class Signature>
void check_der_short_span(Signature const& signature) {
    auto const expected = der_of(signature.bytes());
    std::array<std::uint8_t, 72> out{};
    out.fill(untouched_byte);
    auto const short_span =
        crypto::encode(formats::der, signature, std::span(out).first(expected.size() - 1));
    BOOST_TEST(!short_span.has_value() && short_span.error() == codecs::error::output_too_small);
    BOOST_TEST(all_untouched(out));
    auto const exact =
        crypto::encode(formats::der, signature, std::span(out).first(expected.size()));
    BOOST_TEST(exact.has_value() && *exact == expected.size() &&
               std::ranges::equal(std::span(out).first(expected.size()), expected));
    BOOST_TEST(all_untouched(std::span(out).subspan(expected.size())));
}

/**
 * A signature whose r and s both have `significant` bytes, the first `top`, below n (the order of
 * P-256 and of secp256k1 both start with ff ff).
 */
inline bytes signature_of_length(std::size_t significant, std::uint8_t top) {
    bytes number(32);
    number[32 - significant] = top;
    number[31] |= 0x01U;
    if (significant == 32 && top == 0x80) {
        number[0] = 0x7f;  // below n, whose top byte is ff
        number[1] = 0xff;
    }
    return joined(number, number);
}

/**
 * Every length of r and s, from 1 byte to 33 with the leading zero: the exact size is 6 + len(r)
 * + len(s), from 8 to 72, and the DER the builder's; nothing, a needless zero byte and a byte
 * after the SEQUENCE are refused with invalid_signature, more than 72 bytes with codecs'
 * input_too_long.
 */
template <class Signature>
void check_der_lengths() {
    for (std::size_t significant = 1; significant <= 32; ++significant) {
        for (std::uint8_t const top : {
                 std::uint8_t{0x01},
                 std::uint8_t{0x7f},
                 std::uint8_t{0x80},
             }) {
            auto const both = signature_of_length(significant, top);
            auto const typed = signature_of<Signature>(both);
            auto const der_bytes = der_of(both);
            BOOST_TEST_EQ(codecs::encoded_size(formats::der, typed), der_bytes.size());
            BOOST_TEST_EQ(webcpp::test::to_hex(encoded_bytes(formats::der, typed)),
                          webcpp::test::to_hex(der_bytes));
            auto const decoded = crypto::decode<Signature>(formats::der, der_bytes);
            BOOST_TEST(decoded.has_value() && std::ranges::equal(decoded->bytes(), both));
        }
    }
    auto const largest = joined(bytes(32, 0x80), bytes(32, 0x80));
    BOOST_TEST_EQ(encoded_bytes(formats::der, signature_of<Signature>(largest)).size(), 72U);
    bytes one(32);
    one[31] = 1;
    BOOST_TEST_EQ(encoded_bytes(formats::der, signature_of<Signature>(joined(one, one))).size(),
                  8U);
    BOOST_TEST(crypto::decode<Signature>(formats::der, bytes{}).error() ==
               crypto::error::invalid_signature);
    BOOST_TEST(crypto::decode<Signature>(formats::der, bytes(73, 0x30)).error() ==
               codecs::error::input_too_long);
    auto padded = der_of(joined(one, one));
    padded = cat({{0x30, 0x07, 0x02, 0x02, 0x00, 0x01}, bytes(padded.begin() + 4, padded.end())});
    BOOST_TEST(crypto::decode<Signature>(formats::der, padded).error() ==
               crypto::error::invalid_signature);
    // A byte after the SEQUENCE: DER (and BIP66) takes nothing after it.
    BOOST_TEST(
        crypto::decode<Signature>(formats::der, cat({der_of(joined(one, one)), {0}})).error() ==
        crypto::error::invalid_signature);
}

/**
 * The DER of an ECDSA signature (Review Focus 4): `valid`, a signature in range, and `order`, the
 * curve's n, through check_der_out_of_range, check_der_short_span and check_der_lengths.
 */
template <class Signature>
void check_der_signature(Signature const& valid, bytes const& order) {
    check_der_out_of_range(valid, order);
    check_der_short_span(valid);
    check_der_lengths<Signature>();
}

}  // namespace webcpp::crypto::test

#endif  // WEBCPP_TEST_CRYPTO_SUPPORT_EC_FORMATS_HPP
