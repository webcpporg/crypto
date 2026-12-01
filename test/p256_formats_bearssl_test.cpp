// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// P-256's formats on BearSSL (design D4, D5, D6, D11, D30, R16): RFC 5480's SPKI, around the
// uncompressed and the compressed point, PKCS#8 with RFC 5915's ECPrivateKey, PEM around both
// through codecs' armor, the public key's raw point in both forms, the key pair's raw scalar, the
// signature's raw r || s and its strict DER. The header's constants equal the DER a small builder
// writes here from the ASN.1; RFC 6979's key through every form, its compressed() the prefix of
// y's parity and x; both bounds of every pair; every form of every pair
// (support/format_checks.hpp), no heap, strictness, the secret results; BearSSL's square root of
// the compressed point on its own (x not below p, x^3 - 3x + b no square, both parities, 64
// generated keys of each parity) and through raw and spki (Review Focus 2); BearSSL's own PKCS#8
// encoder an oracle of the layout; every malformed input refused; Wycheproof's
// ecdh_secp256r1_ecpoint_test.json (its compressed points: tcId 2 decodes to tcId 1's point and
// agrees on its shared x, the 7 others are invalid_public_key, ruling F23),
// ecdh_secp256r1_test.json (its SPKIs, decoded then derived, each refusal of an acceptable case
// listed with its reason), ecdh_secp256r1_pem_test.json (its public PEMs through pem(spki)) and
// ecdsa_secp256r1_sha256_test.json (each DER through der: a valid case parses and encodes again to
// the same bytes, a case flagged for BER, a missing or needless zero or another encoding fault is
// invalid_signature, and an invalid case that parses does not verify); PEM with CRLF lines and
// without its final line feed decoded, with text before BEGIN refused (Review Focus 1); an RSA
// key's PEM and an empty armor refused (Review Focus 5); a moved-from key pair refused by every
// private format with nothing written (Review Focus 3); DER of r or s 0 or not below n refused,
// and a span one byte short refused untouched (Review Focus 4); the private formats refused on a
// backend whose key pairs live in WebCrypto (design D7).

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/p256/formats.hpp>
#include <webcpp/crypto/detail/p_curves.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/asynchronous_stand_in.hpp"
#include "support/format_checks.hpp"
#include "support/hex.hpp"
#include "support/p256_data.hpp"
#include "support/test_data.hpp"

#include <boost/core/lightweight_test.hpp>
#include <boost/json.hpp>
#include <boost/system/error_code.hpp>

#include <bearssl.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <initializer_list>
#include <iostream>
#include <map>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

namespace crypto = webcpp::crypto;
namespace codecs = webcpp::codecs;
namespace formats = webcpp::crypto::formats;
namespace p256 = webcpp::crypto::curves::p256;
namespace data = webcpp::test::p256;
namespace test = webcpp::test;
namespace json = boost::json;

using crypto::error;
using p256::ecdsa_signature;
using p256::keypair;
using p256::public_key;
using bytes = std::vector<std::uint8_t>;

// The byte an output is filled with before a call, which a refusal must leave in every place.
constexpr std::uint8_t untouched_byte = 0xa5;
constexpr char untouched_char = '#';

// A 2048-bit RSA public key, whose SubjectPublicKeyInfo is 294 bytes of DER (Review Focus 5,
// ruling F30), made once with
//   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 | openssl pkey -pubout
constexpr std::string_view rsa_pem =
    "-----BEGIN PUBLIC KEY-----\n"
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuvwUCHb9XT/wzf77XdTp\n"
    "2eCF5Hazx0bVEiQ0Y13Xf5HeNdGI4V4MnL6y9ghC8Ovpcw0klhfE/3m2/BZOuPAB\n"
    "G7fYBeprqqQ4rVDdRdV8HLZkBS8k+juYJ1GX8p7F/e7kRJZ92T2OY1yWuerBBOii\n"
    "KhrpDUMLYZ+M2dlWtsNRHkNlCNnFSZIuRLg2Ixugu0ZGWRe7UNMmSQZkCxD7A4LZ\n"
    "8/4OP99+4ujBS2HZjMk2DCLoRnTN8S93/4Kpm5OyYlYnhbeUCSFV/MjGFtUZHrVq\n"
    "zWEOjAxmvrM5R1kT3bAfcq/XH3nMmsXgL+jBrVYzf/KjVBtlWWLWmZ7mM+kO3mho\n"
    "0QIDAQAB\n"
    "-----END PUBLIC KEY-----\n";

// The ASN.1 of the formats, written by hand here so that the header's constants are checked
// against something they were not copied from.
bytes cat(std::initializer_list<bytes> parts) {
    bytes out;
    for (auto const& part : parts) {
        out.insert(out.end(), part.begin(), part.end());
    }
    return out;
}

// A DER element: the tag, the length in its shortest form, the content.
bytes der(std::uint8_t tag, bytes const& content) {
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

// The OIDs' contents: id-ecPublicKey (1.2.840.10045.2.1), secp256r1 (1.2.840.10045.3.1.7) and
// secp256k1 (1.3.132.0.10).
bytes ec_public_key_oid() {
    return test::from_hex("2a8648ce3d0201");
}

bytes p256_oid() {
    return test::from_hex("2a8648ce3d030107");
}

bytes secp256k1_oid() {
    return test::from_hex("2b8104000a");
}

bytes algorithm(bytes const& curve) {
    return der(0x30, cat({der(0x06, ec_public_key_oid()), der(0x06, curve)}));
}

bytes bit_string(bytes const& point) {
    return der(0x03, cat({{0x00}, point}));
}

bytes spki_of(bytes const& curve, bytes const& point) {
    return der(0x30, cat({algorithm(curve), bit_string(point)}));
}

// RFC 5915's ECPrivateKey, with its optional fields.
struct ec_private_key {
    std::uint8_t version = 1;
    bytes scalar;
    bool parameters = false;
    bytes point;  // none when empty
};

bytes encoded(ec_private_key const& key) {
    bytes content = cat({der(0x02, {key.version}), der(0x04, key.scalar)});
    if (key.parameters) {
        content = cat({content, der(0xa0, der(0x06, p256_oid()))});
    }
    if (!key.point.empty()) {
        content = cat({content, der(0xa1, bit_string(key.point))});
    }
    return der(0x30, content);
}

bytes pkcs8_of(std::uint8_t version, bytes const& curve, ec_private_key const& key) {
    return der(0x30, cat({der(0x02, {version}), algorithm(curve), der(0x04, encoded(key))}));
}

// An unsigned big-endian number as a DER INTEGER's content: its significant bytes, one at least,
// with a leading zero when the first has its top bit set.
bytes der_integer(std::span<std::uint8_t const> number) {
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

// The ECDSA-Sig-Value SEQUENCE of a signature r || s.
bytes der_of(std::span<std::uint8_t const> signature) {
    auto const r = der(0x02, der_integer(signature.first(32)));
    auto const s = der(0x02, der_integer(signature.last(32)));
    return der(0x30, cat({r, s}));
}

// The elements of a range, bytes or the characters of a text, as bytes.
template <class Range>
bytes bytes_of(Range const& range) {
    bytes out;
    for (auto const element : range) {
        out.push_back(static_cast<std::uint8_t>(element));
    }
    return out;
}

// What a key pair holds, as bytes: its scalar and its uncompressed point.
bytes scalar_of(keypair const& pair) {
    auto const scalar = pair.secret();
    if (!BOOST_TEST(scalar.has_value())) {
        return bytes(32);
    }
    return bytes_of(scalar->bytes());
}

bytes point_of(keypair const& pair) {
    auto const key = pair.public_key();
    if (!BOOST_TEST(key.has_value())) {
        return bytes(65);
    }
    return bytes_of(key->uncompressed());
}

// SEC 1's compressed form of an uncompressed point, by hand: 02 or 03 by y's parity, then x.
bytes compressed_by_hand(bytes const& point) {
    bytes out{static_cast<std::uint8_t>(0x02U | (point[64] & 1U))};
    out.insert(out.end(), point.begin() + 1, point.begin() + 33);
    return out;
}

// The bytes of a value's encoding, as a vector the malformed cases change.
template <class Format, class Value>
bytes encoded_bytes(Format const& format, Value const& value) {
    auto const encoding = crypto::encode(format, value);
    BOOST_TEST(encoding.has_value());
    return encoding ? bytes_of(encoding->view()) : bytes{};
}

keypair rfc6979_pair() {
    auto made = crypto::decode<keypair>(formats::raw, data::rfc6979_scalar);
    if (!BOOST_TEST(made.has_value())) {
        std::exit(boost::report_errors());
    }
    return std::move(*made);
}

public_key rfc6979_key() {
    auto made = crypto::decode<public_key>(formats::raw, data::rfc6979_public);
    if (!BOOST_TEST(made.has_value())) {
        std::exit(boost::report_errors());
    }
    return *made;
}

ecdsa_signature signature_of(std::span<std::uint8_t const> signature_bytes) {
    auto made = crypto::decode<ecdsa_signature>(formats::raw, signature_bytes);
    if (!BOOST_TEST(made.has_value())) {
        return {};
    }
    return *made;
}

// The constants are the DER the builder writes, and RFC 6979's key gives its own point; its
// compressed() is the prefix of y's parity, then x, as the builder writes it.
void constants() {
    auto const pair = rfc6979_pair();
    auto const point = point_of(pair);
    BOOST_TEST(std::ranges::equal(point, data::rfc6979_public));
    auto const key = rfc6979_key();
    BOOST_TEST_EQ(test::to_hex(key.compressed()), test::to_hex(compressed_by_hand(point)));
    // y of RFC 6979's key ends in 0x99: odd, so 03.
    BOOST_TEST_EQ(key.compressed()[0], 0x03);
    auto const spki = spki_of(p256_oid(), point);
    auto const compressed_spki = spki_of(p256_oid(), compressed_by_hand(point));
    BOOST_TEST_EQ(spki.size(), 91U);
    BOOST_TEST_EQ(compressed_spki.size(), 59U);
    BOOST_TEST(std::ranges::equal(std::span(spki).first(26), crypto::detail::p256_spki_prefix));
    BOOST_TEST(std::ranges::equal(std::span(compressed_spki).first(26),
                                  crypto::detail::p256_spki_compressed_prefix));
    BOOST_TEST_EQ(test::to_hex(encoded_bytes(formats::spki, key)), test::to_hex(spki));
    BOOST_TEST_EQ(test::to_hex(encoded_bytes(formats::spki(formats::compressed), key)),
                  test::to_hex(compressed_spki));
    BOOST_TEST_EQ(
        test::to_hex(encoded_bytes(formats::pkcs8, pair)),
        test::to_hex(pkcs8_of(
            0, p256_oid(),
            {.version = 1, .scalar = scalar_of(pair), .parameters = false, .point = point})));
    BOOST_TEST_EQ(test::to_hex(encoded_bytes(formats::raw, key)), test::to_hex(point));
    BOOST_TEST_EQ(test::to_hex(encoded_bytes(formats::raw(formats::uncompressed), key)),
                  test::to_hex(point));
    BOOST_TEST_EQ(test::to_hex(encoded_bytes(formats::raw(formats::compressed), key)),
                  test::to_hex(compressed_by_hand(point)));
    BOOST_TEST_EQ(test::to_hex(encoded_bytes(formats::raw, pair)),
                  test::to_hex(data::rfc6979_scalar));
    // RFC 6979's "test" signature: r's top bit is set, s's is not.
    auto const signature = signature_of(data::rfc6979_test);
    BOOST_TEST_EQ(test::to_hex(encoded_bytes(formats::der, signature)),
                  test::to_hex(der_of(data::rfc6979_test)));
    BOOST_TEST_EQ(test::to_hex(encoded_bytes(formats::raw, signature)),
                  test::to_hex(data::rfc6979_test));
}

// Both bounds of every pair, through formats::max_encoded_size and formats::max_decode_input_size
// (owner decision 23), equal; the results' types; the PEM results' capacity, codecs' bound of the
// armor over every label, and their exact sizes, RFC 7468's (design D4).
void bounds() {
    using formats::compressed_t;
    using formats::der_t;
    using formats::max_decode_input_size;
    using formats::max_encoded_size;
    using formats::pem_t;
    using formats::pkcs8_t;
    using formats::raw_t;
    using formats::spki_t;
    using formats::uncompressed_t;
    static_assert(max_encoded_size<raw_t<>, public_key> == 65);
    static_assert(max_decode_input_size<raw_t<>, public_key> == 65);
    static_assert(max_encoded_size<raw_t<compressed_t>, public_key> == 33);
    static_assert(max_decode_input_size<raw_t<compressed_t>, public_key> == 33);
    static_assert(max_encoded_size<raw_t<uncompressed_t>, public_key> == 65);
    static_assert(max_decode_input_size<raw_t<uncompressed_t>, public_key> == 65);
    static_assert(max_encoded_size<spki_t<>, public_key> == 91);
    static_assert(max_decode_input_size<spki_t<>, public_key> == 91);
    static_assert(max_encoded_size<spki_t<compressed_t>, public_key> == 59);
    static_assert(max_decode_input_size<spki_t<compressed_t>, public_key> == 59);
    static_assert(max_encoded_size<spki_t<uncompressed_t>, public_key> == 91);
    static_assert(max_decode_input_size<spki_t<uncompressed_t>, public_key> == 91);
    static_assert(max_encoded_size<raw_t<>, keypair> == 32);
    static_assert(max_decode_input_size<raw_t<>, keypair> == 32);
    static_assert(max_encoded_size<pkcs8_t, keypair> == 138);
    static_assert(max_decode_input_size<pkcs8_t, keypair> == 138);
    static_assert(max_encoded_size<raw_t<>, ecdsa_signature> == 64);
    static_assert(max_decode_input_size<raw_t<>, ecdsa_signature> == 64);
    static_assert(max_encoded_size<der_t, ecdsa_signature> == 72);
    static_assert(max_decode_input_size<der_t, ecdsa_signature> == 72);
    static_assert(max_encoded_size<pem_t<spki_t<>>, public_key> == 286);
    static_assert(max_encoded_size<pem_t<spki_t<compressed_t>>, public_key> == 242);
    static_assert(max_encoded_size<pem_t<pkcs8_t>, keypair> == 347);

    using raw_result = decltype(crypto::encode(formats::raw, std::declval<public_key>()));
    static_assert(std::is_same_v<raw_result, codecs::result<codecs::bytes<65>>>);
    using compressed_result =
        decltype(crypto::encode(formats::raw(formats::compressed), std::declval<public_key>()));
    static_assert(std::is_same_v<compressed_result, codecs::result<codecs::bytes<33>>>);
    using spki_result = decltype(crypto::encode(formats::spki, std::declval<public_key>()));
    static_assert(std::is_same_v<spki_result, codecs::result<codecs::bytes<91>>>);
    using public_pem_result =
        decltype(crypto::encode(formats::pem(formats::spki), std::declval<public_key>()));
    static_assert(std::is_same_v<public_pem_result, codecs::result<codecs::text<286>>>);
    using scalar_result = decltype(crypto::encode(formats::raw, std::declval<keypair>()));
    static_assert(std::is_same_v<scalar_result, codecs::result<codecs::secret_bytes<32>>>);
    using pkcs8_result = decltype(crypto::encode(formats::pkcs8, std::declval<keypair>()));
    static_assert(std::is_same_v<pkcs8_result, codecs::result<codecs::secret_bytes<138>>>);
    using private_pem_result =
        decltype(crypto::encode(formats::pem(formats::pkcs8), std::declval<keypair>()));
    static_assert(std::is_same_v<private_pem_result, codecs::result<codecs::secret_text<347>>>);
    using der_result = decltype(crypto::encode(formats::der, std::declval<ecdsa_signature>()));
    static_assert(std::is_same_v<der_result, codecs::result<codecs::bytes<72>>>);

    auto const pair = rfc6979_pair();
    auto const key = rfc6979_key();
    BOOST_TEST_EQ(codecs::encoded_size(formats::pem(formats::spki), key), 178U);
    BOOST_TEST_EQ(codecs::encoded_size(formats::pem(formats::spki(formats::compressed)), key),
                  134U);
    BOOST_TEST_EQ(codecs::encoded_size(formats::pem(formats::pkcs8), pair), 241U);
    // DER's exact size, from r and s: 6 + 33 + 32 for "test", r's top bit set.
    BOOST_TEST_EQ(codecs::encoded_size(formats::der, signature_of(data::rfc6979_test)), 71U);
}

// The pairs refused by type: every private format on WebCrypto (design D7), and the pairs no list
// holds; the point forms each format takes.
void refused_pairs() {
    namespace detail = crypto::detail;
    using browser_pair = p256::basic_keypair<stand_in_async_backend>;
    static_assert(detail::refusal_reason_v<formats::raw_t<>, browser_pair> ==
                  detail::refusal_reason::private_on_asynchronous);
    static_assert(detail::refusal_reason_v<formats::pkcs8_t, browser_pair> ==
                  detail::refusal_reason::private_on_asynchronous);
    static_assert(detail::refusal_reason_v<formats::pem_t<formats::pkcs8_t>, browser_pair> ==
                  detail::refusal_reason::private_on_asynchronous);
    static_assert(!detail::pair_accepted<false, formats::raw_t<>, browser_pair>());
    static_assert(!detail::pair_accepted<false, formats::pkcs8_t, browser_pair>());
    static_assert(!detail::pair_accepted<true, formats::pem_t<formats::pkcs8_t>, browser_pair>());
    static_assert(detail::pair_accepted<false, formats::pkcs8_t, keypair>());
    // Every point form of raw and spki, and the PEM of each spki; never x-only, P-256 has none.
    using formats::compressed_t;
    using formats::uncompressed_t;
    using formats::xonly_t;
    static_assert(detail::pair_accepted<true, formats::raw_t<compressed_t>, public_key>());
    static_assert(detail::pair_accepted<true, formats::raw_t<uncompressed_t>, public_key>());
    static_assert(detail::pair_accepted<false, formats::spki_t<compressed_t>, public_key>());
    static_assert(detail::pair_accepted<true, formats::spki_t<uncompressed_t>, public_key>());
    static_assert(
        detail::pair_accepted<true, formats::pem_t<formats::spki_t<compressed_t>>, public_key>());
    static_assert(!detail::pair_accepted<false, formats::raw_t<xonly_t>, public_key>());
    // The public key has no PKCS#8 nor DER, the key pair no SPKI, the signature no SPKI; der is
    // the signature's alone.
    static_assert(!detail::pair_accepted<false, formats::pkcs8_t, public_key>());
    static_assert(!detail::pair_accepted<false, formats::der_t, public_key>());
    static_assert(!detail::pair_accepted<true, formats::spki_t<>, keypair>());
    static_assert(!detail::pair_accepted<false, formats::spki_t<>, ecdsa_signature>());
    static_assert(detail::pair_accepted<true, formats::der_t, ecdsa_signature>());
    static_assert(!detail::pair_accepted<false, formats::raw_t<compressed_t>, ecdsa_signature>());
}

// Every pair has the members, so that support/format_checks.hpp never skips them, and they are
// noexcept, as the verbs are on crypto's pairs. The signature's live once on basic_signature.
namespace member_checks {
using crypto::test::has_members;
using bytes_input = std::span<std::uint8_t const>;
using formats::compressed_t;
using formats::der_t;
using formats::pem_t;
using formats::pkcs8_t;
using formats::raw_t;
using formats::spki_t;
using formats::uncompressed_t;
static_assert(has_members<raw_t<>, public_key>);
static_assert(has_members<raw_t<compressed_t>, public_key>);
static_assert(has_members<raw_t<uncompressed_t>, public_key>);
static_assert(has_members<spki_t<>, public_key>);
static_assert(has_members<spki_t<compressed_t>, public_key>);
static_assert(has_members<spki_t<uncompressed_t>, public_key>);
static_assert(has_members<pem_t<spki_t<>>, public_key>);
static_assert(has_members<pem_t<spki_t<compressed_t>>, public_key>);
static_assert(has_members<raw_t<>, keypair>);
static_assert(has_members<pkcs8_t, keypair>);
static_assert(has_members<pem_t<pkcs8_t>, keypair>);
static_assert(has_members<raw_t<>, ecdsa_signature>);
static_assert(has_members<der_t, ecdsa_signature>);
static_assert(noexcept(std::declval<public_key const&>().encode(formats::spki)));
static_assert(noexcept(public_key::decode(formats::raw, std::declval<bytes_input>())));
static_assert(noexcept(public_key::decode(formats::pem(formats::spki), std::string_view{})));
static_assert(noexcept(std::declval<keypair const&>().encode(formats::pem(formats::pkcs8))));
static_assert(noexcept(keypair::decode(formats::pkcs8, std::declval<bytes_input>())));
static_assert(noexcept(std::declval<ecdsa_signature const&>().encode(formats::der)));
static_assert(noexcept(ecdsa_signature::decode(formats::der, std::declval<bytes_input>())));
}  // namespace member_checks

// Every form of every pair on RFC 6979's key pair and its "test" signature: the same encoding from
// crypto::encode, codecs::encode, the members, the span form and codecs' token; the decodes; a
// short span refused untouched; no heap; strict decoding; the private results secret.
void every_form() {
    auto const pair = rfc6979_pair();
    auto const key = rfc6979_key();
    auto const point = bytes_of(data::rfc6979_public);
    auto const compressed = compressed_by_hand(point);
    auto const spki = spki_of(p256_oid(), point);
    auto const compressed_spki = spki_of(p256_oid(), compressed);
    auto const pkcs8 =
        pkcs8_of(0, p256_oid(),
                 {.version = 1, .scalar = scalar_of(pair), .parameters = false, .point = point});
    auto const public_text = encoded_bytes(formats::pem(formats::spki), key);
    auto const compressed_text =
        encoded_bytes(formats::pem(formats::spki(formats::compressed)), key);
    auto const private_text = encoded_bytes(formats::pem(formats::pkcs8), pair);
    BOOST_TEST_EQ(public_text.size(), 178U);
    BOOST_TEST_EQ(compressed_text.size(), 134U);
    BOOST_TEST_EQ(private_text.size(), 241U);
    auto const signature = signature_of(data::rfc6979_test);
    auto const signature_der = der_of(data::rfc6979_test);

    crypto::test::check_every_form(formats::raw, key, point);
    crypto::test::check_every_form(formats::raw(formats::uncompressed), key, point);
    crypto::test::check_every_form(formats::raw(formats::compressed), key, compressed);
    crypto::test::check_every_form(formats::spki, key, spki);
    crypto::test::check_every_form(formats::spki(formats::uncompressed), key, spki);
    crypto::test::check_every_form(formats::spki(formats::compressed), key, compressed_spki);
    crypto::test::check_every_form(formats::pem(formats::spki), key, public_text);
    crypto::test::check_every_form(formats::pem(formats::spki(formats::compressed)), key,
                                   compressed_text);
    crypto::test::check_every_form(formats::raw, pair, bytes_of(data::rfc6979_scalar));
    crypto::test::check_every_form(formats::pkcs8, pair, pkcs8);
    crypto::test::check_every_form(formats::pem(formats::pkcs8), pair, private_text);
    crypto::test::check_every_form(formats::raw, signature, bytes_of(data::rfc6979_test));
    crypto::test::check_every_form(formats::der, signature, signature_der);

    crypto::test::check_no_heap(formats::raw, key);
    crypto::test::check_no_heap(formats::raw(formats::compressed), key);
    crypto::test::check_no_heap(formats::spki, key);
    crypto::test::check_no_heap(formats::spki(formats::compressed), key);
    crypto::test::check_no_heap(formats::pem(formats::spki), key);
    crypto::test::check_no_heap(formats::pem(formats::spki(formats::compressed)), key);
    crypto::test::check_no_heap(formats::raw, pair);
    crypto::test::check_no_heap(formats::pkcs8, pair);
    crypto::test::check_no_heap(formats::pem(formats::pkcs8), pair);
    crypto::test::check_no_heap(formats::raw, signature);
    crypto::test::check_no_heap(formats::der, signature);

    crypto::test::check_strict<formats::raw_t<>, public_key>(formats::raw, point);
    crypto::test::check_strict<formats::raw_t<formats::compressed_t>, public_key>(
        formats::raw(formats::compressed), compressed);
    crypto::test::check_strict<formats::spki_t<>, public_key>(formats::spki, spki);
    crypto::test::check_strict<formats::spki_t<formats::compressed_t>, public_key>(
        formats::spki(formats::compressed), compressed_spki);
    crypto::test::check_strict<formats::pkcs8_t, keypair>(formats::pkcs8, pkcs8);
    crypto::test::check_strict<formats::der_t, ecdsa_signature>(formats::der, signature_der);

    crypto::test::check_secret_result(formats::raw, pair);
    crypto::test::check_secret_result(formats::pkcs8, pair);
    crypto::test::check_secret_result(formats::pem(formats::pkcs8), pair);
}

// The default forms decode the compressed point too: raw and spki of 33 and 59 bytes give RFC
// 6979's key; the named forms take their own size alone.
void default_forms_take_both() {
    auto const key = rfc6979_key();
    auto const compressed = bytes_of(key.compressed());
    auto const from_raw = crypto::decode<public_key>(formats::raw, compressed);
    BOOST_TEST(from_raw.has_value() && *from_raw == key);
    auto const from_bytes = public_key::from_bytes(compressed);
    BOOST_TEST(from_bytes.has_value() && *from_bytes == key);
    auto const compressed_spki = encoded_bytes(formats::spki(formats::compressed), key);
    auto const from_spki = crypto::decode<public_key>(formats::spki, compressed_spki);
    BOOST_TEST(from_spki.has_value() && *from_spki == key);
    auto const from_text = crypto::decode<public_key>(
        formats::pem(formats::spki),
        crypto::encode(formats::pem(formats::spki(formats::compressed)), key)->view());
    BOOST_TEST(from_text.has_value() && *from_text == key);

    auto const point = bytes_of(key.uncompressed());
    auto const spki = encoded_bytes(formats::spki, key);
    auto const named_compressed =
        crypto::decode<public_key>(formats::raw(formats::compressed), point);
    BOOST_TEST(!named_compressed && named_compressed.error() == error::invalid_public_key);
    auto const named_uncompressed =
        crypto::decode<public_key>(formats::raw(formats::uncompressed), compressed);
    BOOST_TEST(!named_uncompressed && named_uncompressed.error() == error::invalid_public_key);
    auto const spki_compressed =
        crypto::decode<public_key>(formats::spki(formats::compressed), spki);
    BOOST_TEST(!spki_compressed && spki_compressed.error() == error::invalid_encoding);
    auto const spki_uncompressed =
        crypto::decode<public_key>(formats::spki(formats::uncompressed), compressed_spki);
    BOOST_TEST(!spki_uncompressed && spki_uncompressed.error() == error::invalid_encoding);
}

// BearSSL's decompression on its own, the engine's: the y of its two prefixes, x not below p, an x
// with no point.
bool decompress(std::uint8_t prefix, std::span<std::uint8_t const> x, bytes& y) {
    std::array<std::uint8_t, 32> x_bytes{};
    std::ranges::copy(x, x_bytes.begin());
    std::array<std::uint8_t, 32> y_bytes{};
    y_bytes.fill(untouched_byte);
    using engine =
        crypto::detail::p_curve_engine<crypto::families::p256, crypto::backends::bearssl>;
    bool const found =
        engine::decompress(prefix, std::span<std::uint8_t const, 32>(x_bytes), y_bytes);
    if (!found) {
        BOOST_TEST(
            std::ranges::all_of(y_bytes, [](std::uint8_t b) { return b == untouched_byte; }));
    }
    y = bytes_of(y_bytes);
    return found;
}

// p - y, for a y below p.
bytes negated(bytes const& y) {
    bytes out(32);
    unsigned borrow = 0;
    for (std::size_t at = 32; at-- > 0;) {
        unsigned const difference = unsigned{data::field_prime[at]} - y[at] - borrow;
        out[at] = static_cast<std::uint8_t>(difference);
        borrow = (difference >> 8U) & 1U;
    }
    return out;
}

void square_root() {
    bytes y;
    // (0, y0): y0 = b^((p + 1) / 4) is even; 03 gives p - y0.
    auto const x_zero = std::span(data::point_x_zero).subspan(1, 32);
    auto const y_zero = bytes_of(std::span(data::point_x_zero).subspan(33, 32));
    BOOST_TEST((y_zero[31] & 1U) == 0U);
    BOOST_TEST(decompress(0x02, x_zero, y) && y == y_zero);
    BOOST_TEST(decompress(0x03, x_zero, y) && y == negated(y_zero));
    // (x1, 1): 03 gives 1, 02 gives p - 1.
    auto const x_one = std::span(data::point_y_one).subspan(1, 32);
    auto const y_one = bytes_of(std::span(data::point_y_one).subspan(33, 32));
    BOOST_TEST(decompress(0x03, x_one, y) && y == y_one);
    BOOST_TEST(decompress(0x02, x_one, y) && y == negated(y_one));
    // RFC 6979's point, both parities.
    auto const x_rfc = std::span(data::rfc6979_public).subspan(1, 32);
    auto const y_rfc = bytes_of(std::span(data::rfc6979_public).subspan(33, 32));
    BOOST_TEST(decompress(0x03, x_rfc, y) && y == y_rfc);
    BOOST_TEST(decompress(0x02, x_rfc, y) && y == negated(y_rfc));
    // x not below p: p itself, p + 1 (x = 1 mod p, which has no point either way), 2^256 - 1, and
    // 0 + p, whose x mod p is 0, a point's x: refused for its form, not reduced.
    BOOST_TEST(!decompress(0x02, data::field_prime, y));
    // p + 1: p's 12 low bytes are ff, carried into the 13th from the end, 00.
    auto above = bytes_of(data::field_prime);
    std::fill(above.begin() + 20, above.end(), std::uint8_t{0});
    above[19] = 0x01;
    BOOST_TEST(!decompress(0x03, above, y));
    BOOST_TEST(!decompress(0x02, bytes(32, 0xff), y));
    BOOST_TEST(!decompress(0x02, std::span(data::point_x_zero_plus_p).subspan(1, 32), y));
    // x = 1: 1 - 3 + b is no square modulo p.
    bytes x_no_point(32);
    x_no_point[31] = 1;
    BOOST_TEST(!decompress(0x02, x_no_point, y));
    BOOST_TEST(!decompress(0x03, x_no_point, y));
    // Another prefix.
    BOOST_TEST(!decompress(0x04, x_rfc, y));
    BOOST_TEST(!decompress(0x00, x_rfc, y));
    BOOST_TEST(!decompress(0x06, x_rfc, y));
    BOOST_TEST(!decompress(0x07, x_rfc, y));
}

// 64 generated keys of each parity: compressed() decoded by raw is the key, its 33 bytes the
// prefix of y's parity and x.
void compressed_round_trips() {
    int even = 0;
    int odd = 0;
    for (int round = 0; (even < 64 || odd < 64) && round < 1024; ++round) {
        auto const generated = keypair::generate();
        if (!BOOST_TEST(generated.has_value())) {
            return;
        }
        auto const key = generated->public_key();
        if (!BOOST_TEST(key.has_value())) {
            return;
        }
        auto const compressed = key->compressed();
        BOOST_TEST(bytes_of(compressed) == compressed_by_hand(bytes_of(key->uncompressed())));
        ++(compressed[0] == 0x02 ? even : odd);
        auto const decoded = public_key::decode(formats::raw(formats::compressed), compressed);
        BOOST_TEST(decoded.has_value() && *decoded == *key);
    }
    BOOST_TEST_GE(even, 64);
    BOOST_TEST_GE(odd, 64);
}

void raw_refused(bytes const& point, char const* what) {
    auto const decoded = crypto::decode<public_key>(formats::raw, point);
    if (!BOOST_TEST(!decoded.has_value() && decoded.error() == error::invalid_public_key)) {
        static_cast<void>(std::fprintf(stderr, "P-256 raw point accepted: %s\n", what));
    }
    auto const from_bytes = public_key::from_bytes(point);
    BOOST_TEST(!from_bytes.has_value() && from_bytes.error() == error::invalid_public_key);
}

void spki_refused(bytes const& spki, char const* what) {
    auto const decoded = crypto::decode<public_key>(formats::spki, spki);
    if (!BOOST_TEST(!decoded.has_value() && decoded.error() == error::invalid_encoding)) {
        static_cast<void>(std::fprintf(stderr, "P-256 SPKI accepted: %s\n", what));
    }
}

void pkcs8_refused(bytes const& pkcs8, char const* what) {
    auto const decoded = crypto::decode<keypair>(formats::pkcs8, pkcs8);
    if (!BOOST_TEST(!decoded.has_value() && decoded.error() == error::invalid_encoding)) {
        static_cast<void>(std::fprintf(stderr, "P-256 PKCS#8 accepted: %s\n", what));
    }
}

// A compressed point that is no point (Review Focus 2): x not below p, x^3 - 3x + b no square,
// prefix 02 or 03 with 65 bytes, 04 with 33; each invalid_public_key through raw and from_bytes,
// invalid_encoding through spki, never a key.
void compressed_points_refused() {
    auto const with_prefix = [](std::uint8_t prefix, std::span<std::uint8_t const> rest) {
        bytes out{prefix};
        out.insert(out.end(), rest.begin(), rest.end());
        return out;
    };
    auto const x_not_below_p = with_prefix(0x02, data::field_prime);
    bytes x_one(32);
    x_one[31] = 1;
    auto const no_square = with_prefix(0x03, x_one);
    auto const long_compressed = with_prefix(0x02, std::span(data::rfc6979_public).subspan(1));
    auto const short_uncompressed =
        with_prefix(0x04, std::span(data::rfc6979_public).subspan(1, 32));
    raw_refused(x_not_below_p, "x = p, compressed");
    raw_refused(with_prefix(0x02, std::span(data::point_x_zero_plus_p).subspan(1, 32)),
                "x = 0 + p, compressed");
    raw_refused(no_square, "x = 1, no square");
    raw_refused(long_compressed, "prefix 02 with 65 bytes");
    raw_refused(with_prefix(0x03, std::span(data::rfc6979_public).subspan(1)),
                "prefix 03 with 65 bytes");
    raw_refused(short_uncompressed, "prefix 04 with 33 bytes");
    raw_refused(with_prefix(0x06, std::span(data::rfc6979_public).subspan(1)), "hybrid 06");
    raw_refused(with_prefix(0x07, std::span(data::rfc6979_public).subspan(1)), "hybrid 07");
    raw_refused(with_prefix(0x00, std::span(data::rfc6979_public).subspan(1, 32)), "prefix 00");
    raw_refused({}, "nothing");
    raw_refused({0x00}, "the identity's encoding, 00");
    raw_refused(bytes(32), "32 bytes");
    raw_refused(bytes(34), "34 bytes");
    for (auto const& point : {x_not_below_p, no_square, long_compressed, short_uncompressed}) {
        spki_refused(spki_of(p256_oid(), point), "an SPKI around a point that is none");
        auto const named = crypto::decode<public_key>(formats::raw(formats::compressed), point);
        BOOST_TEST(!named.has_value() && named.error() == error::invalid_public_key);
    }
}

// Every malformed SPKI is invalid_encoding.
void spki_refusals(bytes const& point) {
    auto const good = spki_of(p256_oid(), point);
    auto const compressed_good = spki_of(p256_oid(), compressed_by_hand(point));
    BOOST_TEST(crypto::decode<public_key>(formats::spki, good).has_value());
    BOOST_TEST(crypto::decode<public_key>(formats::spki, compressed_good).has_value());
    spki_refused({}, "empty");
    spki_refused(spki_of(secp256k1_oid(), point), "secp256k1's OID");
    spki_refused(spki_of(secp256k1_oid(), compressed_by_hand(point)),
                 "secp256k1's OID, compressed");
    auto off_curve = point;
    off_curve[64] ^= 1U;
    spki_refused(spki_of(p256_oid(), off_curve), "off the curve");
    spki_refused(cat({good, {0x00}}), "trailing byte");
    spki_refused(cat({compressed_good, {0x00}}), "trailing byte, compressed");
    spki_refused(bytes(good.begin(), good.end() - 1), "truncated by one");
    spki_refused(bytes(compressed_good.begin(), compressed_good.end() - 1),
                 "truncated by one, compressed");
    // 30 81 59: the outer length in long form, which DER forbids for a length below 128.
    spki_refused(cat({{0x30, 0x81, 0x59}, bytes(good.begin() + 2, good.end())}),
                 "long-form length");
    auto unused_bits = good;
    unused_bits[25] = 0x01;
    spki_refused(unused_bits, "unused bits");
    auto hybrid = point;
    hybrid[0] = static_cast<std::uint8_t>(0x06U | (point[64] & 1U));
    spki_refused(spki_of(p256_oid(), hybrid), "hybrid prefix");
    // The compressed point inside the uncompressed layout's lengths, and the reverse.
    auto mixed = compressed_good;
    mixed[1] = 0x59;
    spki_refused(mixed, "a compressed point with the uncompressed SEQUENCE length");
    auto other_mixed = good;
    other_mixed[24] = 0x22;
    spki_refused(other_mixed, "an uncompressed point with the compressed BIT STRING length");
    // Each byte of each prefix changed.
    for (std::size_t at = 0; at < 26; ++at) {
        auto changed = good;
        changed[at] ^= 0x01U;
        spki_refused(changed, "an SPKI prefix byte changed");
        auto changed_compressed = compressed_good;
        changed_compressed[at] ^= 0x01U;
        spki_refused(changed_compressed, "a compressed SPKI prefix byte changed");
    }
}

// BearSSL's PKCS#8 of a key pair, with its public key or with none (a null br_ec_public_key).
bytes bearssl_pkcs8(keypair const& pair, bool with_public_key) {
    auto scalar = pair.secret();
    if (!BOOST_TEST(scalar.has_value())) {
        return {};
    }
    auto point = point_of(pair);
    br_ec_private_key const private_key{
        .curve = BR_EC_secp256r1,
        .x = scalar->writable().data(),
        .xlen = scalar->writable().size(),
    };
    br_ec_public_key const public_point{
        .curve = BR_EC_secp256r1,
        .q = point.data(),
        .qlen = point.size(),
    };
    br_ec_public_key const* const public_part = with_public_key ? &public_point : nullptr;
    std::size_t const size = br_encode_ec_pkcs8_der(nullptr, &private_key, public_part);
    bytes out(size);
    BOOST_TEST_EQ(br_encode_ec_pkcs8_der(out.data(), &private_key, public_part), size);
    return out;
}

// BearSSL's encoder writes exactly the pkcs8 format's bytes: RFC 6979's key and 10 generated ones.
void bearssl_writes_the_same() {
    BOOST_TEST_EQ(test::to_hex(bearssl_pkcs8(rfc6979_pair(), true)),
                  test::to_hex(encoded_bytes(formats::pkcs8, rfc6979_pair())));
    for (int round = 0; round < 10; ++round) {
        auto const generated = keypair::generate();
        if (BOOST_TEST(generated.has_value())) {
            BOOST_TEST(bearssl_pkcs8(*generated, true) ==
                       encoded_bytes(formats::pkcs8, *generated));
        }
    }
}

// Every malformed PKCS#8 is invalid_encoding.
void pkcs8_refusals(keypair const& pair) {
    auto const scalar = scalar_of(pair);
    auto const point = point_of(pair);
    auto const other = keypair::generate();
    if (!BOOST_TEST(other.has_value())) {
        return;
    }
    auto const with = [&scalar, &point](ec_private_key key) {
        if (key.scalar.empty()) {
            key.scalar = scalar;
        }
        if (key.point.empty()) {
            key.point = point;
        }
        return key;
    };
    auto const good = pkcs8_of(0, p256_oid(), with({}));
    BOOST_TEST(crypto::decode<keypair>(formats::pkcs8, good).has_value());
    pkcs8_refused({}, "empty");
    pkcs8_refused(pkcs8_of(0, secp256k1_oid(), with({})), "secp256k1's OID");
    pkcs8_refused(cat({good, {0x00}}), "trailing byte");
    pkcs8_refused(bytes(good.begin(), good.end() - 1), "truncated by one");
    // BearSSL's encoder with a null public key writes ECPrivateKey without its [1] publicKey.
    auto const without_public_key = bearssl_pkcs8(pair, false);
    BOOST_TEST_EQ(without_public_key.size(), 67U);
    pkcs8_refused(without_public_key, "no public key");
    // [0] parameters inside ECPrivateKey, the form `openssl ec` writes outside PKCS#8.
    auto const with_parameters = pkcs8_of(
        0, p256_oid(), with({.version = 1, .scalar = {}, .parameters = true, .point = {}}));
    BOOST_TEST_EQ(with_parameters.size(), 150U);
    pkcs8_refused(with_parameters, "[0] parameters");
    pkcs8_refused(
        pkcs8_of(
            0, p256_oid(),
            with({.version = 1, .scalar = {}, .parameters = false, .point = point_of(*other)})),
        "another key's public key");
    pkcs8_refused(pkcs8_of(0, p256_oid(),
                           with({
                               .version = 1,
                               .scalar = {},
                               .parameters = false,
                               .point = compressed_by_hand(point),
                           })),
                  "compressed public key");
    pkcs8_refused(
        pkcs8_of(0, p256_oid(),
                 with({.version = 1, .scalar = bytes(32), .parameters = false, .point = {}})),
        "zero scalar");
    pkcs8_refused(pkcs8_of(0, p256_oid(),
                           with({
                               .version = 1,
                               .scalar = bytes(data::order.begin(), data::order.end()),
                               .parameters = false,
                               .point = {},
                           })),
                  "scalar n");
    // 02 01 01 in place of 02 01 00: PKCS#8 version 1.
    pkcs8_refused(pkcs8_of(1, p256_oid(), with({})), "version 1");
    pkcs8_refused(pkcs8_of(0, p256_oid(),
                           with({.version = 0, .scalar = {}, .parameters = false, .point = {}})),
                  "ECPrivateKey version 0");
    // The outer length, 135, takes the long form 81 87; the longer 82 00 87 is not DER.
    pkcs8_refused(cat({{0x30, 0x82, 0x00, 0x87}, bytes(good.begin() + 3, good.end())}),
                  "long-form length");
}

void refusals() {
    auto const pair = rfc6979_pair();
    spki_refusals(point_of(pair));
    pkcs8_refusals(pair);
    compressed_points_refused();
}

// One key pair: its SPKI and PEM in both forms, and its PKCS#8 and PEM, through the free verbs and
// the members, back to the same key, scalar and point.
void public_round_trip(public_key const& key) {
    auto const spki = encoded_bytes(formats::spki, key);
    auto const compressed_spki = encoded_bytes(formats::spki(formats::compressed), key);
    for (auto const& encoding : {spki, compressed_spki}) {
        auto const decoded = public_key::decode(formats::spki, encoding);
        BOOST_TEST(decoded.has_value() && *decoded == key);
    }
    auto const text = key.encode(formats::pem(formats::spki));
    if (BOOST_TEST(text.has_value())) {
        auto const decoded = public_key::decode(formats::pem(formats::spki), text->view());
        BOOST_TEST(decoded.has_value() && *decoded == key);
    }
}

void round_trip(keypair const& pair) {
    auto const key = pair.public_key();
    if (!BOOST_TEST(key.has_value())) {
        return;
    }
    public_round_trip(*key);
    auto const pkcs8 = pair.encode(formats::pkcs8);
    auto const private_text = crypto::encode(formats::pem(formats::pkcs8), pair);
    if (!BOOST_TEST(pkcs8.has_value()) || !BOOST_TEST(private_text.has_value())) {
        return;
    }
    auto const from_pkcs8 = keypair::decode(formats::pkcs8, pkcs8->view());
    auto const from_text =
        crypto::decode<keypair>(formats::pem(formats::pkcs8), private_text->view());
    for (auto const* decoded : {&from_pkcs8, &from_text}) {
        if (BOOST_TEST(decoded->has_value())) {
            BOOST_TEST(scalar_of(**decoded) == scalar_of(pair));
            BOOST_TEST(point_of(**decoded) == point_of(pair));
        }
    }
}

// RFC 6979's key, then 50 key pairs from the system's generator.
void round_trips() {
    round_trip(rfc6979_pair());
    for (int round = 0; round < 50; ++round) {
        auto const generated = keypair::generate();
        if (BOOST_TEST(generated.has_value())) {
            round_trip(*generated);
        }
    }
}

// A key pair's raw is its secret() and from_secret under the format's name (design R2), with
// from_secret's refusals.
void key_pair_raw() {
    auto const pair = keypair::generate();
    if (!BOOST_TEST(pair.has_value())) {
        return;
    }
    auto const encoded = crypto::encode(formats::raw, *pair);
    auto const scalar = pair->secret();
    if (!BOOST_TEST(encoded.has_value()) || !BOOST_TEST(scalar.has_value())) {
        return;
    }
    BOOST_TEST(std::ranges::equal(encoded->view(), scalar->bytes()));
    auto const decoded = crypto::decode<keypair>(formats::raw, scalar->bytes());
    BOOST_TEST(decoded.has_value() && *decoded->public_key() == *pair->public_key());
    auto const short_scalar =
        crypto::decode<keypair>(formats::raw, std::span(scalar->bytes()).first(31));
    BOOST_TEST(!short_scalar.has_value() && short_scalar.error() == error::invalid_key_size);
    auto const order = crypto::decode<keypair>(formats::raw, data::order);
    BOOST_TEST(!order.has_value() && order.error() == error::invalid_secret_key);
    auto const zero = crypto::decode<keypair>(formats::raw, bytes(32));
    BOOST_TEST(!zero.has_value() && zero.error() == error::invalid_secret_key);
}

// The text with every occurrence of from replaced by to.
std::string replaced(std::string_view text, std::string_view from, std::string_view to) {
    std::string out;
    std::size_t at = 0;
    for (auto found = text.find(from); found != std::string_view::npos;
         found = text.find(from, at)) {
        out.append(text.substr(at, found - at)).append(to);
        at = found + from.size();
    }
    out.append(text.substr(at));
    return out;
}

// PEM as Windows and OpenSSL's tools write it (Review Focus 1): CRLF line ends and no final line
// feed decode to the key, through codecs' armor; explanatory text before BEGIN, as `openssl ec
// -text` prints it, is codecs' invalid_prefix, never a key.
void pem_variants() {
    auto const pair = rfc6979_pair();
    auto const key = rfc6979_key();
    auto const private_text =
        std::string(crypto::encode(formats::pem(formats::pkcs8), pair)->view());
    auto const public_text = std::string(crypto::encode(formats::pem(formats::spki), key)->view());
    auto const same_pair = [&](codecs::result<keypair> const& decoded) {
        return decoded.has_value() && scalar_of(*decoded) == scalar_of(pair);
    };
    auto const same_key = [&](codecs::result<public_key> const& decoded) {
        return decoded.has_value() && *decoded == key;
    };
    std::string_view const without_final_line_feed(private_text.data(), private_text.size() - 1);
    BOOST_TEST(same_pair(crypto::decode<keypair>(formats::pem(formats::pkcs8),
                                                 replaced(private_text, "\n", "\r\n"))));
    BOOST_TEST(
        same_pair(crypto::decode<keypair>(formats::pem(formats::pkcs8), without_final_line_feed)));
    BOOST_TEST(same_pair(crypto::decode<keypair>(formats::pem(formats::pkcs8),
                                                 replaced(without_final_line_feed, "\n", "\r\n"))));
    BOOST_TEST(same_key(crypto::decode<public_key>(formats::pem(formats::spki),
                                                   replaced(public_text, "\n", "\r\n"))));
    BOOST_TEST(same_key(crypto::decode<public_key>(
        formats::pem(formats::spki),
        std::string_view(public_text).substr(0, public_text.size() - 1))));

    std::string const explained =
        "read EC key\nPrivate-Key: (256 bit)\npriv:\n    c9:af:a9:d8:45:ba:75:16\nASN1 OID: "
        "prime256v1\nNIST CURVE: P-256\nwriting EC key\n" +
        private_text;
    auto const refused = crypto::decode<keypair>(formats::pem(formats::pkcs8), explained);
    BOOST_TEST(!refused.has_value() && refused.error() == codecs::error::invalid_prefix);
    std::string const explained_public = "Public-Key: (256 bit)\n" + public_text;
    auto const refused_public =
        crypto::decode<public_key>(formats::pem(formats::spki), explained_public);
    BOOST_TEST(!refused_public.has_value() &&
               refused_public.error() == codecs::error::invalid_prefix);
    // The other label is the armor's refusal too.
    auto const other_label = crypto::decode<keypair>(formats::pem(formats::pkcs8), public_text);
    BOOST_TEST(!other_label.has_value() && other_label.error() == codecs::error::invalid_prefix);
}

// A PEM whose payload is larger than the type's longest DER (Review Focus 5): an RSA key's SPKI
// of 294 bytes labelled PUBLIC KEY, and an armor with no payload, are invalid_encoding, with
// nothing on the heap.
void pem_payload_refused() {
    std::size_t const before = test::allocations();
    auto const rsa = crypto::decode<public_key>(formats::pem(formats::spki), rsa_pem);
    std::string_view const empty = "-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n";
    auto const nothing = crypto::decode<public_key>(formats::pem(formats::spki), empty);
    std::string_view const empty_private =
        "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n";
    auto const no_pair = crypto::decode<keypair>(formats::pem(formats::pkcs8), empty_private);
    std::size_t const after = test::allocations();
    BOOST_TEST_EQ(after, before);
    BOOST_TEST(!rsa.has_value() && rsa.error() == error::invalid_encoding);
    BOOST_TEST(!nothing.has_value() && nothing.error() == error::invalid_encoding);
    BOOST_TEST(!no_pair.has_value() && no_pair.error() == error::invalid_encoding);
    auto const rsa_der = codecs::decode(codecs::formats::armor("PUBLIC KEY"), rsa_pem);
    if (BOOST_TEST(rsa_der.has_value())) {
        BOOST_TEST_EQ(rsa_der->size(), 294U);
    }
}

bool all_untouched(std::span<std::uint8_t const> out) {
    return std::ranges::all_of(out, [](std::uint8_t b) { return b == untouched_byte; });
}

bool all_untouched(std::span<char const> out) {
    return std::ranges::all_of(out, [](char c) { return c == untouched_char; });
}

// r then s, as one signature's 64 bytes.
bytes joined(std::span<std::uint8_t const> r, std::span<std::uint8_t const> s) {
    bytes out(r.begin(), r.end());
    out.insert(out.end(), s.begin(), s.end());
    return out;
}

// A signature out of range given to DER (Review Focus 4): r = 0, s = 0, r = n, s = n are
// invalid_signature from encode, with nothing written, and from decode of their DER.
void der_out_of_range() {
    auto const s_value = std::span(data::rfc6979_test).last(32);
    auto const r_value = std::span(data::rfc6979_test).first(32);
    bytes const zero(32);
    for (auto const& out_of_range : {
             joined(zero, s_value),
             joined(r_value, zero),
             joined(data::order, s_value),
             joined(r_value, data::order),
             joined(bytes(32, 0xff), s_value),
         }) {
        auto const signature = signature_of(out_of_range);
        std::array<std::uint8_t, 72> out{};
        out.fill(untouched_byte);
        auto const written = crypto::encode(formats::der, signature, std::span(out));
        BOOST_TEST(!written.has_value() && written.error() == error::invalid_signature);
        BOOST_TEST(all_untouched(out));
        auto const result = crypto::encode(formats::der, signature);
        BOOST_TEST(!result.has_value() && result.error() == error::invalid_signature);
        auto const member = signature.encode(formats::der);
        BOOST_TEST(!member.has_value() && member.error() == error::invalid_signature);
        auto const decoded = crypto::decode<ecdsa_signature>(formats::der, der_of(out_of_range));
        BOOST_TEST(!decoded.has_value() && decoded.error() == error::invalid_signature);
        // Its raw form is a signature still: only verification and DER judge the range.
        BOOST_TEST(crypto::encode(formats::raw, signature).has_value());
    }
}

// A span one byte short of a valid signature's DER is output_too_small, untouched; one of the
// exact size takes it, and nothing past it is written.
void der_short_span() {
    auto const signature = signature_of(data::rfc6979_test);
    auto const expected = der_of(data::rfc6979_test);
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

// A signature whose r and s both have `significant` bytes, the first `top`, below n.
bytes signature_of_length(std::size_t significant, std::uint8_t top) {
    bytes number(32);
    number[32 - significant] = top;
    number[31] |= 0x01U;
    if (significant == 32 && top == 0x80) {
        number[0] = 0x7f;  // below n, whose top byte is ff
        number[1] = 0xff;
    }
    return joined(number, number);
}

// Every length of r and s, from 1 byte to 33 with the leading zero: the exact size is 6 + len(r)
// + len(s), from 8 to 72, and the DER the builder's; nothing, more than 72 bytes and a needless
// zero byte are refused.
void der_lengths() {
    for (std::size_t significant = 1; significant <= 32; ++significant) {
        for (std::uint8_t const top : {
                 std::uint8_t{0x01},
                 std::uint8_t{0x7f},
                 std::uint8_t{0x80},
             }) {
            auto const both = signature_of_length(significant, top);
            auto const typed = signature_of(both);
            auto const der_bytes = der_of(both);
            BOOST_TEST_EQ(codecs::encoded_size(formats::der, typed), der_bytes.size());
            BOOST_TEST_EQ(test::to_hex(encoded_bytes(formats::der, typed)),
                          test::to_hex(der_bytes));
            auto const decoded = crypto::decode<ecdsa_signature>(formats::der, der_bytes);
            BOOST_TEST(decoded.has_value() && std::ranges::equal(decoded->bytes(), both));
        }
    }
    auto const largest = joined(bytes(32, 0x80), bytes(32, 0x80));
    BOOST_TEST_EQ(encoded_bytes(formats::der, signature_of(largest)).size(), 72U);
    bytes one(32);
    one[31] = 1;
    BOOST_TEST_EQ(encoded_bytes(formats::der, signature_of(joined(one, one))).size(), 8U);
    BOOST_TEST(crypto::decode<ecdsa_signature>(formats::der, bytes{}).error() ==
               error::invalid_signature);
    BOOST_TEST(crypto::decode<ecdsa_signature>(formats::der, bytes(73, 0x30)).error() ==
               error::invalid_signature);
    auto padded = der_of(joined(one, one));
    padded = cat({{0x30, 0x07, 0x02, 0x02, 0x00, 0x01}, bytes(padded.begin() + 4, padded.end())});
    BOOST_TEST(crypto::decode<ecdsa_signature>(formats::der, padded).error() ==
               error::invalid_signature);
}

void der_refusals() {
    der_out_of_range();
    der_short_span();
    der_lengths();
}

// A moved-from key pair given to every private format (Review Focus 3): invalid_state, nothing
// written to a span, no partial secret in a result; the value codecs give the value's fault before
// a short span's, codecs' buffer form the size's first.
void moved_from_key_pair() {
    auto moved = rfc6979_pair();
    auto const taken = std::move(moved);
    static_cast<void>(taken);
    // NOLINTBEGIN(bugprone-use-after-move,hicpp-invalid-access-moved): the moved-from key pair
    // is what this case gives each private format
    keypair const& source = moved;
    auto const pkcs8 = crypto::encode(formats::pkcs8, source);
    BOOST_TEST(!pkcs8.has_value() && pkcs8.error() == error::invalid_state);
    auto const raw = crypto::encode(formats::raw, source);
    BOOST_TEST(!raw.has_value() && raw.error() == error::invalid_state);
    auto const text = crypto::encode(formats::pem(formats::pkcs8), source);
    BOOST_TEST(!text.has_value() && text.error() == error::invalid_state);
    auto const member = source.encode(formats::pkcs8);
    BOOST_TEST(!member.has_value() && member.error() == error::invalid_state);

    std::array<std::uint8_t, 138> pkcs8_out{};
    pkcs8_out.fill(untouched_byte);
    auto const pkcs8_written = crypto::encode(formats::pkcs8, source, std::span(pkcs8_out));
    BOOST_TEST(!pkcs8_written.has_value() && pkcs8_written.error() == error::invalid_state);
    std::array<std::uint8_t, 32> raw_out{};
    raw_out.fill(untouched_byte);
    auto const raw_written = crypto::encode(formats::raw, source, std::span(raw_out));
    BOOST_TEST(!raw_written.has_value() && raw_written.error() == error::invalid_state);
    std::array<char, 347> text_out{};
    text_out.fill(untouched_char);
    auto const text_written =
        crypto::encode(formats::pem(formats::pkcs8), source, std::span(text_out));
    BOOST_TEST(!text_written.has_value() && text_written.error() == error::invalid_state);

    using raw_codec = codecs::value_codec<formats::raw_t<>, keypair>;
    using pkcs8_codec = codecs::value_codec<formats::pkcs8_t, keypair>;
    auto const short_raw = raw_codec::encode(formats::raw, source, std::span(raw_out).first(31));
    BOOST_TEST(!short_raw.has_value() && short_raw.error() == error::invalid_state);
    auto const short_pkcs8 =
        pkcs8_codec::encode(formats::pkcs8, source, std::span(pkcs8_out).first(137));
    BOOST_TEST(!short_pkcs8.has_value() && short_pkcs8.error() == error::invalid_state);
    auto const short_span = crypto::encode(formats::pkcs8, source, std::span(pkcs8_out).first(137));
    BOOST_TEST(!short_span.has_value() && short_span.error() == codecs::error::output_too_small);
    BOOST_TEST(all_untouched(pkcs8_out));
    BOOST_TEST(all_untouched(raw_out));
    BOOST_TEST(all_untouched(text_out));
    // NOLINTEND(bugprone-use-after-move,hicpp-invalid-access-moved)
}

// Wycheproof's files: the text of a JSON string, and a file's tests, read from the submodule.
std::string str(json::value const& value) {
    return std::string(std::string_view(value.as_string()));
}

json::value wycheproof_file(char const* path) {
    auto const document_text = test::read_file(std::string(WEBCPP_TEST_WYCHEPROOF) + path);
    boost::system::error_code parse_error;
    auto document = json::parse(document_text, parse_error);
    BOOST_TEST(!parse_error);
    return document;
}

long long case_id(json::value const& test_case) {
    return static_cast<long long>(test_case.at("tcId").to_number<std::int64_t>());
}

// A case's private key as 32 bytes: Wycheproof writes it as an ASN.1 integer's bytes, which may
// carry a leading 00; the leading zero bytes are stripped and the rest left-padded. More than 32
// significant bytes is no P-256 scalar: nothing is returned.
bytes scalar_bytes(bytes const& integer) {
    auto const first = std::ranges::find_if(integer, [](std::uint8_t b) { return b != 0; });
    bytes const significant(first, integer.end());
    if (significant.size() > 32) {
        return {};
    }
    bytes padded(32 - significant.size(), 0);
    padded.insert(padded.end(), significant.begin(), significant.end());
    return padded;
}

// The case's ECDH with a key decoded from its public input, or the error of the step that refused
// it: the key pair's raw decode or agree.
boost::system::result<bytes> derive(json::value const& test_case, public_key const& peer) {
    auto const& private_input = str(test_case.at("private"));
    bytes scalar;
    if (private_input.starts_with("-----BEGIN PRIVATE KEY-----")) {
        // ecdh_secp256r1_pem_test.json's private keys are PKCS#8 without their public key, 67
        // bytes, which the pkcs8 format refuses: the scalar is their last 32 bytes.
        auto const unwrapped = codecs::decode(codecs::formats::armor("PRIVATE KEY"), private_input);
        auto const refused = crypto::decode<keypair>(formats::pem(formats::pkcs8), private_input);
        BOOST_TEST(!refused.has_value() && refused.error() == error::invalid_encoding);
        if (!BOOST_TEST(unwrapped.has_value()) || !BOOST_TEST_EQ(unwrapped->size(), 67U)) {
            return error::invalid_encoding;
        }
        scalar = bytes(unwrapped->end() - 32, unwrapped->end());
    } else {
        scalar = scalar_bytes(test::from_hex(private_input));
    }
    if (scalar.empty()) {
        return error::invalid_secret_key;
    }
    auto const pair = crypto::decode<keypair>(formats::raw, scalar);
    if (!pair) {
        return pair.error();
    }
    auto const shared = pair->agree(peer);
    if (!shared) {
        return shared.error();
    }
    return bytes_of(shared->bytes());
}

// Wycheproof's ecdh_secp256r1_ecpoint_test.json, its compressed points (ruling F23): tcId 2, the
// compressed form of tcId 1's point, decodes to that point, agrees on the case's shared x and
// encodes again with raw(compressed) to its input; the 7 invalid ones (no square root, 349 to 355)
// are invalid_public_key. Its uncompressed points: the valid ones decode and agree, the invalid
// ones are refused by the decode or after it.
// What one ecpoint case gave: its point's form and whether it was refused, or nothing when it
// went wrong.
enum class ecpoint_outcome : unsigned char {
    failed,
    compressed_valid,
    compressed_invalid,
    uncompressed_agreed,
    uncompressed_refused,
};

// One case of ecdh_secp256r1_ecpoint_test.json; `twin` is tcId 1, whose point tcId 2 compresses.
ecpoint_outcome ecpoint_case(json::value const& test_case, json::value const& twin) {
    auto const input = test::from_hex(str(test_case.at("public")));
    auto const decoded = crypto::decode<public_key>(formats::raw, input);
    bool const compressed = input.size() == 33;
    if (str(test_case.at("result")) == "invalid") {
        bool const refused = !decoded.has_value() || !derive(test_case, *decoded).has_value();
        bool const as_expected =
            refused && (!compressed || decoded.error() == error::invalid_public_key);
        if (!as_expected) {
            return ecpoint_outcome::failed;
        }
        return compressed ? ecpoint_outcome::compressed_invalid
                          : ecpoint_outcome::uncompressed_refused;
    }
    auto const derived = decoded ? derive(test_case, *decoded) : decoded.error();
    if (!derived.has_value() || test::to_hex(*derived) != str(test_case.at("shared"))) {
        return ecpoint_outcome::failed;
    }
    if (!compressed) {
        return ecpoint_outcome::uncompressed_agreed;
    }
    bool const same_point =
        encoded_bytes(formats::raw(formats::compressed), *decoded) == input &&
        bytes_of(decoded->uncompressed()) == test::from_hex(str(twin.at("public"))) &&
        str(twin.at("private")) == str(test_case.at("private"));
    return same_point ? ecpoint_outcome::compressed_valid : ecpoint_outcome::failed;
}

void wycheproof_ecpoint() {
    auto const document = wycheproof_file("/testvectors_v1/ecdh_secp256r1_ecpoint_test.json");
    std::map<long long, json::value> cases;
    for (auto const& group : document.at("testGroups").as_array()) {
        for (auto const& test_case : group.at("tests").as_array()) {
            cases.emplace(case_id(test_case), test_case);
        }
    }
    std::map<ecpoint_outcome, int> seen;
    for (auto const& [id, test_case] : cases) {
        auto const outcome = ecpoint_case(test_case, cases.at(1));
        if (!BOOST_TEST(outcome != ecpoint_outcome::failed)) {
            static_cast<void>(std::fprintf(stderr, "ecpoint tcId %lld went wrong\n", id));
        }
        ++seen[outcome];
    }
    BOOST_TEST_EQ(seen[ecpoint_outcome::compressed_valid], 1);
    BOOST_TEST_EQ(seen[ecpoint_outcome::compressed_invalid], 7);
    BOOST_TEST_EQ(seen[ecpoint_outcome::uncompressed_agreed], 330);
    BOOST_TEST_EQ(seen[ecpoint_outcome::uncompressed_refused], 17);
}

// The flags of an acceptable case the SPKI decoder may refuse, each with its reason. Every case
// that carries one of the explicit-parameter flags also carries UnnamedCurve.
std::map<std::string, std::string_view, std::less<>> const& listed_flags() {
    constexpr std::string_view not_der =
        "not the one DER encoding the spki format writes: the strict rule refuses it, D30";
    constexpr std::string_view unnamed =
        "explicit curve parameters, not secp256r1's OID: re-encoding gives other bytes, D30";
    constexpr std::string_view parameter =
        "explicit curve parameters, with UnnamedCurve: refused as it, D30";
    static std::map<std::string, std::string_view, std::less<>> const listed{
        {"InvalidAsn", not_der},
        {"InvalidPem", not_der},
        {"UnnamedCurve", unnamed},
        {"UnusedParam", parameter},
        {"WrongOrder", parameter},
        {"ModifiedGenerator", parameter},
        {"ModifiedCofactor", parameter},
        {"NoCofactor", parameter},
        {"ModifiedCurveParameter", parameter},
    };
    return listed;
}

// The counts of one of the ECDH files.
struct counts {
    int total = 0;
    int valid_agreed = 0;
    int invalid_refused_decoding = 0;
    int invalid_refused_after = 0;
    int acceptable_agreed = 0;
    int acceptable_refused = 0;
    std::map<std::string, int, std::less<>> by_flag;
    int refused_not_der = 0;
    int refused_explicit_parameters = 0;
};

// An acceptable case the decoder refused: expected when one of its flags is listed, printed with
// its reason; any other fails.
void listed_refusal(json::value const& test_case, char const* file, counts& seen) {
    std::string flags;
    std::string_view reason;
    for (auto const& f : test_case.at("flags").as_array()) {
        auto const flag = str(f);
        flags += flags.empty() ? flag : "," + flag;
        if (auto const found = listed_flags().find(flag); found != listed_flags().end()) {
            ++seen.by_flag[flag];
            if (reason.empty() || flag == "UnnamedCurve") {
                reason = found->second;
            }
        }
    }
    if (reason.empty()) {
        BOOST_ERROR("acceptable case refused, with no listed flag");
        std::cout << file << " tcId " << case_id(test_case) << ": " << flags << '\n';
        return;
    }
    ++seen.acceptable_refused;
    ++(reason.starts_with("not the one DER") ? seen.refused_not_der
                                             : seen.refused_explicit_parameters);
    std::cout << file << " tcId " << case_id(test_case) << " acceptable (" << flags
              << "), refused: " << reason << '\n';
}

// One case of an ECDH file whose public key is an SPKI, in DER or PEM: an invalid one is refused
// by the decode or after it; a valid one decodes, agrees with its shared x and encodes again to
// its input; an acceptable one agrees, or is refused for a listed flag.
template <class Format, class Input>
void spki_case(Format const& format, json::value const& test_case, Input const& input,
               char const* file, counts& seen) {
    ++seen.total;
    auto const verdict = str(test_case.at("result"));
    auto const decoded = crypto::decode<public_key>(format, input);
    // A PEM's armor may refuse first, with codecs' error; a DER's decoder says invalid_encoding.
    if (decoded.has_error() && decoded.error() != error::invalid_encoding &&
        decoded.error().category() != codecs::category()) {
        BOOST_ERROR("refused with another error than invalid_encoding");
        std::cout << file << " tcId " << case_id(test_case) << '\n';
        return;
    }
    if (verdict == "invalid") {
        if (decoded.has_error()) {
            ++seen.invalid_refused_decoding;
        } else if (!derive(test_case, *decoded).has_value()) {
            ++seen.invalid_refused_after;
        } else {
            BOOST_ERROR("invalid case derived a shared x");
            std::cout << file << " tcId " << case_id(test_case) << '\n';
        }
        return;
    }
    if (decoded.has_error()) {
        if (verdict == "valid") {
            BOOST_ERROR("valid case refused");
            std::cout << file << " tcId " << case_id(test_case) << '\n';
        } else {
            listed_refusal(test_case, file, seen);
        }
        return;
    }
    auto const derived = derive(test_case, *decoded);
    if (!derived.has_value() || test::to_hex(*derived) != str(test_case.at("shared"))) {
        BOOST_ERROR("case refused or disagreed");
        std::cout << file << " tcId " << case_id(test_case) << '\n';
        return;
    }
    // What decodes encodes again to its input, in the form it came in.
    auto const& flags = test_case.at("flags").as_array();
    bool const compressed =
        std::ranges::find(flags, json::value("CompressedPublic")) != flags.end();
    auto const again = compressed ? encoded_bytes(formats::spki(formats::compressed), *decoded)
                                  : encoded_bytes(formats::spki, *decoded);
    if constexpr (std::is_same_v<Input, bytes>) {
        BOOST_TEST(again == input);
    }
    ++(verdict == "valid" ? seen.valid_agreed : seen.acceptable_agreed);
}

// Wycheproof's ECDH on P-256 with the peer's key as SPKI DER, every case through spki_case.
void wycheproof_spki() {
    auto const document = wycheproof_file("/testvectors_v1/ecdh_secp256r1_test.json");
    counts seen;
    for (auto const& group : document.at("testGroups").as_array()) {
        for (auto const& test_case : group.at("tests").as_array()) {
            spki_case(formats::spki, test_case, test::from_hex(str(test_case.at("public"))),
                      "ecdh_secp256r1_test", seen);
        }
    }
    BOOST_TEST_EQ(seen.total, 612);
    BOOST_TEST_EQ(seen.valid_agreed, 330);
    // Every invalid case is a defect of its SPKI, refused where it is decoded.
    BOOST_TEST_EQ(seen.invalid_refused_decoding, 52);
    BOOST_TEST_EQ(seen.invalid_refused_after, 0);
    // The compressed point decodes now and agrees; every other acceptable case is a form the strict
    // rule refuses: an encoding that is not DER's one, or explicit curve parameters.
    BOOST_TEST_EQ(seen.acceptable_agreed, 1);
    BOOST_TEST_EQ(seen.acceptable_refused, 229);
    BOOST_TEST_EQ(seen.refused_not_der, 222);
    BOOST_TEST_EQ(seen.refused_explicit_parameters, 7);
}

// Wycheproof's ECDH on P-256 with the peer's key as PEM: every public PEM through pem(spki), as
// wycheproof_spki.
void wycheproof_pem() {
    auto const document = wycheproof_file("/testvectors_v1/ecdh_secp256r1_pem_test.json");
    counts seen;
    for (auto const& group : document.at("testGroups").as_array()) {
        for (auto const& test_case : group.at("tests").as_array()) {
            spki_case(formats::pem(formats::spki), test_case, str(test_case.at("public")),
                      "ecdh_secp256r1_pem_test", seen);
        }
    }
    BOOST_TEST_EQ(seen.total, 612);
    BOOST_TEST_EQ(seen.valid_agreed, 330);
    BOOST_TEST_EQ(seen.invalid_refused_decoding, 52);
    BOOST_TEST_EQ(seen.invalid_refused_after, 0);
    BOOST_TEST_EQ(seen.acceptable_agreed, 1);
    BOOST_TEST_EQ(seen.acceptable_refused, 229);
}

// The flags whose DER is not strict DER: refused by the der format whatever the case's verdict.
bool encoding_fault(json::value const& test_case) {
    auto const& flags = test_case.at("flags").as_array();
    return std::ranges::any_of(flags, [](json::value const& f) {
        auto const flag = str(f);
        return flag == "BerEncodedSignature" || flag == "InvalidEncoding" ||
               flag == "MissingZero" || flag == "InvalidTypesInSignature";
    });
}

// What one DER case gave, or nothing when it went wrong.
enum class der_outcome : unsigned char {
    failed,
    valid_parsed,
    invalid_refused,
    invalid_not_verified,
};

// One case of ecdsa_secp256r1_sha256_test.json through der, its group's key verifying.
der_outcome der_case(json::value const& test_case, public_key const& key) {
    auto const input = test::from_hex(str(test_case.at("sig")));
    auto const decoded = crypto::decode<ecdsa_signature>(formats::der, input);
    bool const fault = encoding_fault(test_case);
    if (!decoded) {
        bool const invalid = str(test_case.at("result")) == "invalid";
        return invalid && decoded.error() == error::invalid_signature ? der_outcome::invalid_refused
                                                                      : der_outcome::failed;
    }
    if (fault || encoded_bytes(formats::der, *decoded) != input) {
        return der_outcome::failed;
    }
    if (str(test_case.at("result")) == "valid") {
        return der_outcome::valid_parsed;
    }
    auto const message = test::from_hex(str(test_case.at("msg")));
    auto const verified =
        crypto::verify(crypto::signing_schemes::ecdsa_sha256, crypto::verification_policies::any_s,
                       *decoded, message, key);
    return verified ? der_outcome::failed : der_outcome::invalid_not_verified;
}

// Wycheproof's ecdsa_secp256r1_sha256_test.json through der: a valid case's DER parses and
// encodes again to the same bytes; a case flagged for an encoding fault is invalid_signature; an
// invalid case that parses encodes again to its bytes and does not verify under any_s.
void wycheproof_der() {
    auto const document = wycheproof_file("/testvectors_v1/ecdsa_secp256r1_sha256_test.json");
    std::map<der_outcome, int> seen;
    int faults_refused = 0;
    for (auto const& group : document.at("testGroups").as_array()) {
        auto const key_point = test::from_hex(str(group.at("publicKey").at("uncompressed")));
        auto const key = crypto::decode<public_key>(formats::raw, key_point);
        if (!BOOST_TEST(key.has_value())) {
            continue;
        }
        for (auto const& test_case : group.at("tests").as_array()) {
            auto const outcome = der_case(test_case, *key);
            if (!BOOST_TEST(outcome != der_outcome::failed)) {
                static_cast<void>(std::fprintf(stderr, "ecdsa_secp256r1_sha256_test tcId %lld\n",
                                               case_id(test_case)));
            }
            ++seen[outcome];
            faults_refused +=
                encoding_fault(test_case) && outcome == der_outcome::invalid_refused ? 1 : 0;
        }
    }
    BOOST_TEST_EQ(seen[der_outcome::valid_parsed], 174);
    // Of the 310 invalid cases, 287 are refused by der, every one of the 163 flagged for an
    // encoding fault among them; the 23 that parse are strict DER that does not verify.
    BOOST_TEST_EQ(seen[der_outcome::invalid_refused], 287);
    BOOST_TEST_EQ(seen[der_outcome::invalid_not_verified], 23);
    BOOST_TEST_EQ(faults_refused, 163);
}

}  // namespace

int main() {
    constants();
    bounds();
    refused_pairs();
    every_form();
    default_forms_take_both();
    square_root();
    compressed_round_trips();
    refusals();
    bearssl_writes_the_same();
    round_trips();
    key_pair_raw();
    pem_variants();
    pem_payload_refused();
    der_refusals();
    moved_from_key_pair();
    wycheproof_ecpoint();
    wycheproof_spki();
    wycheproof_pem();
    wycheproof_der();
    return test::exit_status(boost::report_errors());
}
