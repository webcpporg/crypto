// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// PEM over the tests' toy type (design R23, R24, owner decision 23, Review Focus 1 and 5):
// crypto::encode(pem(spki), key) is codecs' armor of the SPKI, labelled from the inner format;
// crypto::decode reads it back in place, also with CRLF lines and without its final line feed,
// allocating nothing where codecs::decode of a std::string_view puts its intermediate on the heap
// (the documented difference); the armor's refusals are codecs' (a CERTIFICATE label, text before
// BEGIN); a payload past the inner format's decode bound, an RSA key's SPKI, and an armor of no
// bytes are invalid_encoding, nothing on the heap; the DER buffer is sized by the decode bound, so
// that pkcs8's 16-byte "version 2" decodes where a buffer of max_encoded_size would refuse it, and
// is wiped after a pkcs8, the guard held for a private format alone; every text gives the same
// value or the same error through crypto::decode and codecs::decode.

// The timing seam is defined before any webcpp header reads secure's guard.
#include "support/timing_seam.hpp"

#include "support/format_checks.hpp"
#include "support/formats_toy.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>
#include <webcpp/codecs/base64.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/test/exit_status.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace crypto = webcpp::crypto;
namespace codecs = webcpp::codecs;
namespace formats = webcpp::crypto::formats;
using webcpp::crypto::test::joined;
using webcpp::crypto::test::toy_key;
using webcpp::crypto::test::toy_keypair;

namespace {

constexpr std::array<std::uint8_t, 8> key_bytes{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
constexpr std::array<std::uint8_t, 8> secret_bytes{0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18};
// The SPKI: the toy's prefix 30 0a 30 00, then the key's bytes.
constexpr auto key_spki = joined(std::array<std::uint8_t, 4>{0x30, 0x0a, 0x30, 0x00}, key_bytes);
// The "version 2" of the PKCS#8: the prefix 30 0e 02 01, the secret, a1 02 and the secret's
// first 2 bytes.
constexpr auto key_pair_pkcs8_v2 =
    joined(joined(std::array<std::uint8_t, 4>{0x30, 0x0e, 0x02, 0x01}, secret_bytes),
           std::array<std::uint8_t, 4>{0xa1, 0x02, 0xa1, 0xb2});

// The PEM of key_spki, as OpenSSL's PEM_write_bio writes an armor: the base64 of the 12 bytes.
constexpr std::string_view key_pem =
    "-----BEGIN PUBLIC KEY-----\nMAowAAECAwQFBgcI\n-----END PUBLIC KEY-----\n";

// A 2048-bit RSA public key, whose SubjectPublicKeyInfo is 294 bytes of DER (Review Focus 5), made
// once with OpenSSL 4.1:
//   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 | openssl pkey -pubout
constexpr std::string_view rsa_pem =
    "-----BEGIN PUBLIC KEY-----\n"
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArpJaM2Yn8RLXSleDrssG\n"
    "eF2cVvTEVY39sZVHIru8gHpPYSiI6DZJM7T2m1xRk7dPwzeH9DMNMrLRXwDkBUh0\n"
    "1/utEVq5f/fPZyHkvk0D+QRWJl5vytW6cKd0Ppziei8fs31HxysqJgddGeFHcxlW\n"
    "rEP5MDs3grF+laLFQpAGgm0Ad2XKTy1Z6ESgHunEyIyovcnZuu1GKL1ygROsj8ih\n"
    "RySEfJ3CjofcaqGCK9qV/2bXE1ALXk8qEpU/LZ6jQ5XHqxUG3GAAQnXe+Usi/4UT\n"
    "8JD+90Gi8/JBHn5LCQEVIQa595+1mBc/hylfLMz44cgjJ4wkG1c0NRcE8tzPd7Ys\n"
    "DwIDAQAB\n"
    "-----END PUBLIC KEY-----\n";

/** `text` with every line feed made a carriage return and a line feed. */
std::string with_crlf(std::string_view text) {
    std::string crlf;
    for (char const character : text) {
        if (character == '\n') {
            crlf += '\r';
        }
        crlf += character;
    }
    return crlf;
}

/** The armor of `der` under `label`, through codecs' own armor. */
std::string armored(std::string_view label, std::span<std::uint8_t const> der) {
    auto const text =
        codecs::encode(codecs::formats::armor(label), der, codecs::tokens::return_string);
    BOOST_TEST(text.has_value());
    return text ? *text : std::string{};
}

/** The PEM of the toy key is the armor of its SPKI, labelled PUBLIC KEY; every form gives it. */
void encode_public() {
    toy_key const key{key_bytes};
    auto const encoded = crypto::encode(formats::pem(formats::spki), key);
    using result_type = decltype(encoded)::value_type;
    constexpr std::size_t capacity =
        codecs::value_codec<formats::pem_t<formats::spki_t<>>, toy_key>::max_encoded_size;
    static_assert(std::is_same_v<result_type, codecs::text<capacity>>);
    static_assert(formats::max_encoded_size<formats::pem_t<formats::spki_t<>>, toy_key> ==
                  capacity);
    auto const payload = codecs::encode(codecs::formats::base64, key_spki);
    if (BOOST_TEST(encoded.has_value()) && BOOST_TEST(payload.has_value())) {
        BOOST_TEST(encoded->view() == key_pem);
        std::string const oracle = "-----BEGIN PUBLIC KEY-----\n" + std::string(payload->view()) +
                                   "\n-----END PUBLIC KEY-----\n";
        BOOST_TEST(encoded->view() == oracle);
        BOOST_TEST_EQ(encoded->capacity(), capacity);
    }
    std::vector<std::uint8_t> const pem_bytes(key_pem.begin(), key_pem.end());
    crypto::test::check_every_form(formats::pem(formats::spki), key, pem_bytes);
}

/** The PEM of the toy key pair is the armor of its PKCS#8, labelled PRIVATE KEY, secret. */
void encode_private() {
    auto const key_pair = toy_keypair::from_secret(secret_bytes);
    auto const encoded = crypto::encode(formats::pem(formats::pkcs8), key_pair);
    using result_type = decltype(encoded)::value_type;
    static_assert(std::is_same_v<result_type, codecs::secret_text<formats::max_encoded_size<
                                                  formats::pem_t<formats::pkcs8_t>, toy_keypair>>>);
    auto const pkcs8 = joined(std::array<std::uint8_t, 4>{0x30, 0x0a, 0x02, 0x00}, secret_bytes);
    std::string const expected = armored("PRIVATE KEY", pkcs8);
    if (BOOST_TEST(encoded.has_value())) {
        BOOST_TEST(encoded->view() == expected);
        BOOST_TEST(encoded->view().starts_with("-----BEGIN PRIVATE KEY-----\n"));
    }
    std::vector<std::uint8_t> const pem_bytes(expected.begin(), expected.end());
    crypto::test::check_every_form(formats::pem(formats::pkcs8), key_pair, pem_bytes);
    crypto::test::check_secret_result(formats::pem(formats::pkcs8), key_pair);
}

/**
 * The text OpenSSL's tools write, its CRLF form and one without the final line feed decode to the
 * key (Review Focus 1).
 */
void decode_variants() {
    toy_key const key{key_bytes};
    std::string const crlf = with_crlf(key_pem);
    std::string_view const no_final_line_feed = key_pem.substr(0, key_pem.size() - 1);
    for (std::string_view const text : {key_pem, std::string_view{crlf}, no_final_line_feed}) {
        auto const decoded = crypto::decode<toy_key>(formats::pem(formats::spki), text);
        if (BOOST_TEST(decoded.has_value())) {
            BOOST_TEST(*decoded == key);
        }
    }
    auto const from_string =
        crypto::decode<toy_key>(formats::pem(formats::spki), std::string{key_pem});
    if (BOOST_TEST(from_string.has_value())) {
        BOOST_TEST(*from_string == key);
    }
}

/**
 * The in-place decode allocates nothing; codecs::decode of the same std::string_view holds its
 * intermediate on the heap (design R24, the guide's documented difference).
 */
void decode_in_place() {
    std::size_t const before = webcpp::test::allocations();
    auto const in_place = crypto::decode<toy_key>(formats::pem(formats::spki), key_pem);
    std::size_t const after_in_place = webcpp::test::allocations();
    auto const through_codecs = codecs::decode<toy_key>(formats::pem(formats::spki), key_pem);
    std::size_t const after_codecs = webcpp::test::allocations();
    BOOST_TEST_EQ(after_in_place, before);
    BOOST_TEST_GT(after_codecs, after_in_place);
    BOOST_TEST(in_place.has_value());
    BOOST_TEST(through_codecs.has_value());

    // Every text codecs takes decodes in place too, never on codecs' heap path: a span of
    // characters and a vector of them, the vector made before the count.
    std::vector<char> const characters(key_pem.begin(), key_pem.end());
    std::span<char const> const span_text(key_pem.data(), key_pem.size());
    std::size_t const before_ranges = webcpp::test::allocations();
    auto const from_span = crypto::decode<toy_key>(formats::pem(formats::spki), span_text);
    auto const from_vector = crypto::decode<toy_key>(formats::pem(formats::spki), characters);
    std::size_t const after_ranges = webcpp::test::allocations();
    BOOST_TEST_EQ(after_ranges, before_ranges);
    if (BOOST_TEST(from_span.has_value()) && BOOST_TEST(from_vector.has_value()) && in_place) {
        BOOST_TEST(*from_span == *in_place);
        BOOST_TEST(*from_vector == *in_place);
    }
}

/**
 * The armor's refusals are codecs': a certificate given as a key and explanatory text before BEGIN
 * are invalid_prefix, never a key (Review Focus 1).
 */
void armor_refusals() {
    std::string const certificate = armored("CERTIFICATE", key_spki);
    BOOST_TEST(crypto::decode<toy_key>(formats::pem(formats::spki), certificate).error() ==
               codecs::error::invalid_prefix);
    std::string const explained = "Public-Key: (64 bit)\n" + std::string{key_pem};
    BOOST_TEST(crypto::decode<toy_key>(formats::pem(formats::spki), explained).error() ==
               codecs::error::invalid_prefix);
    BOOST_TEST(crypto::decode<toy_keypair>(formats::pem(formats::pkcs8), key_pem).error() ==
               codecs::error::invalid_prefix);
}

/**
 * A payload past the inner format's decode bound, an RSA key's SPKI of 294 bytes, and an armor of
 * no bytes are invalid_encoding, with nothing on the heap (Review Focus 5); the payload of 294
 * bytes is written nowhere past the stack buffer (the fuzz lane's address sanitizer reads that).
 */
void payload_past_the_bound() {
    std::size_t const before = webcpp::test::allocations();
    auto const rsa = crypto::decode<toy_key>(formats::pem(formats::spki), rsa_pem);
    std::size_t const after = webcpp::test::allocations();
    BOOST_TEST_EQ(after, before);
    BOOST_TEST(rsa.error() == crypto::error::invalid_encoding);
    auto const rsa_der = codecs::decode(codecs::formats::armor("PUBLIC KEY"), rsa_pem);
    if (BOOST_TEST(rsa_der.has_value())) {
        BOOST_TEST_EQ(rsa_der->size(), 294U);
    }
    std::string const empty = armored("PUBLIC KEY", {});
    BOOST_TEST_EQ(empty, std::string{"-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n"});
    BOOST_TEST(crypto::decode<toy_key>(formats::pem(formats::spki), empty).error() ==
               crypto::error::invalid_encoding);
}

/**
 * The DER buffer is sized by the inner format's decode bound (owner decision 23): the toy key
 * pair's pkcs8 "version 2", 16 bytes, past its max_encoded_size of 12, decodes in place; 17 bytes
 * are invalid_encoding.
 */
void decode_bound_sizes_the_buffer() {
    static_assert(formats::max_encoded_size<formats::pkcs8_t, toy_keypair> == 12);
    static_assert(formats::max_decode_input_size<formats::pkcs8_t, toy_keypair> == 16);
    std::string const version_2 = armored("PRIVATE KEY", key_pair_pkcs8_v2);
    std::size_t const before = webcpp::test::allocations();
    auto const decoded = crypto::decode<toy_keypair>(formats::pem(formats::pkcs8), version_2);
    std::size_t const after = webcpp::test::allocations();
    BOOST_TEST_EQ(after, before);
    if (BOOST_TEST(decoded.has_value())) {
        BOOST_TEST(std::ranges::equal(decoded->secret(), secret_bytes));
    }
    std::array<std::uint8_t, 17> longer{};
    std::ranges::copy(key_pair_pkcs8_v2, longer.begin());
    BOOST_TEST(
        crypto::decode<toy_keypair>(formats::pem(formats::pkcs8), armored("PRIVATE KEY", longer))
            .error() == crypto::error::invalid_encoding);
}

/**
 * The DER buffer of a pkcs8 is wiped, its whole decode bound, on success and on error; the one of a
 * public decode is not. secure's wipe record sees every wipe leave only zero bytes.
 */
void buffer_wiped() {
    auto const key_pair = toy_keypair::from_secret(secret_bytes);
    auto const encoded = crypto::encode(formats::pem(formats::pkcs8), key_pair);
    if (!BOOST_TEST(encoded.has_value())) {
        return;
    }
    constexpr std::size_t buffer_size =
        formats::max_decode_input_size<formats::pkcs8_t, toy_keypair>;
    // The buffer is found by its address, which the toy's pkcs8 decode records as its input.
    webcpp::crypto::test::toy_pkcs8_decoded_from = nullptr;
    webcpp::test::clear_wipes();
    {
        auto const decoded =
            crypto::decode<toy_keypair>(formats::pem(formats::pkcs8), encoded->view());
        BOOST_TEST(decoded.has_value());
        void const* const buffer = webcpp::crypto::test::toy_pkcs8_decoded_from;
        BOOST_TEST(buffer != nullptr);
        BOOST_TEST(webcpp::test::wiped(buffer, buffer_size));
        std::vector<std::size_t> const sizes = webcpp::test::wiped_sizes();
        BOOST_TEST(std::ranges::count(sizes, buffer_size) == 1);
    }
    webcpp::test::clear_wipes();
    {
        std::string const corrupt = armored("PRIVATE KEY", std::span(key_pair_pkcs8_v2).first(15));
        auto const refused = crypto::decode<toy_keypair>(formats::pem(formats::pkcs8), corrupt);
        BOOST_TEST(refused.error() == crypto::error::invalid_encoding);
        BOOST_TEST(webcpp::test::wiped(webcpp::crypto::test::toy_pkcs8_decoded_from, buffer_size));
        std::vector<std::size_t> const sizes = webcpp::test::wiped_sizes();
        BOOST_TEST(std::ranges::count(sizes, buffer_size) == 1);
    }
    {
        // A payload past the decode bound (Review Focus 5 for a secret): the armor refuses to
        // write it, so the toy's decode never sees the buffer and records no address; one wipe of
        // the buffer's size is all the record shows (another call's address would not be this
        // one's under other inlining or AddressSanitizer's fake stacks).
        std::array<std::uint8_t, 17> longer{};
        std::ranges::copy(key_pair_pkcs8_v2, longer.begin());
        auto const refused = crypto::decode<toy_keypair>(formats::pem(formats::pkcs8),
                                                         armored("PRIVATE KEY", longer));
        BOOST_TEST(refused.error() == crypto::error::invalid_encoding);
        std::vector<std::size_t> const sizes = webcpp::test::wiped_sizes();
        BOOST_TEST(std::ranges::count(sizes, buffer_size) == 1);
    }
    {
        auto const refused = crypto::decode<toy_keypair>(formats::pem(formats::pkcs8),
                                                         armored("CERTIFICATE", key_spki));
        BOOST_TEST(refused.error() == codecs::error::invalid_prefix);
        std::vector<std::size_t> const sizes = webcpp::test::wiped_sizes();
        BOOST_TEST(std::ranges::count(sizes, buffer_size) == 1);
    }
    {
        auto const decoded = crypto::decode<toy_key>(formats::pem(formats::spki), key_pem);
        BOOST_TEST(decoded.has_value());
        // codecs' armor wipes its own state on every call; crypto wipes no buffer of a public key.
        std::vector<std::size_t> const sizes = webcpp::test::wiped_sizes();
        BOOST_TEST(std::ranges::count(
                       sizes, formats::max_decode_input_size<formats::spki_t<>, toy_key>) == 0);
    }
}

/**
 * The in-place decode of a private format holds crypto's guard, decode_pem's, first; a public one
 * enters none of crypto's.
 */
void guard_for_a_private_format() {
    auto const key_pair = toy_keypair::from_secret(secret_bytes);
    auto const encoded = crypto::encode(formats::pem(formats::pkcs8), key_pair);
    if (!BOOST_TEST(encoded.has_value())) {
        return;
    }
    webcpp::test::require_enters("detail::decode_pem of pem(pkcs8)", [&] {
        BOOST_TEST(
            crypto::decode<toy_keypair>(formats::pem(formats::pkcs8), encoded->view()).has_value());
    });
    webcpp::test::require_enters("detail::decode_pem of pem(pkcs8), refused", [&] {
        BOOST_TEST(crypto::decode<toy_keypair>(formats::pem(formats::pkcs8), key_pem).error() ==
                   codecs::error::invalid_prefix);
    });
    webcpp::test::uncovered("detail::decode_pem of pem(spki)", [&] {
        BOOST_TEST(crypto::decode<toy_key>(formats::pem(formats::spki), key_pem).has_value());
    });
}

/** Whether two results hold equal values, or the same error. */
template <class Value, class Equal>
void same_results(codecs::result<Value> const& expected, codecs::result<Value> const& actual,
                  Equal equal) {
    BOOST_TEST_EQ(actual.has_value(), expected.has_value());
    if (expected && actual) {
        BOOST_TEST(equal(*expected, *actual));
    } else if (!expected && !actual) {
        BOOST_TEST(actual.error() == expected.error());
    }
}

/**
 * crypto::decode of `text`, as a std::string, a span of characters and a vector of them, and
 * codecs::decode of it give the same value, or the same error, for both PEM pairs.
 */
void same_as_codecs_on(std::string const& text) {
    auto const same_key = [](toy_key const& first, toy_key const& second) {
        return first == second;
    };
    auto const same_key_pair = [](toy_keypair const& first, toy_keypair const& second) {
        return std::ranges::equal(first.secret(), second.secret());
    };
    std::span<char const> const span_text(text.data(), text.size());
    std::vector<char> const characters(text.begin(), text.end());
    auto const in_place = crypto::decode<toy_key>(formats::pem(formats::spki), text);
    same_results(in_place, codecs::decode<toy_key>(formats::pem(formats::spki), text), same_key);
    same_results(in_place, crypto::decode<toy_key>(formats::pem(formats::spki), span_text),
                 same_key);
    same_results(in_place, crypto::decode<toy_key>(formats::pem(formats::spki), characters),
                 same_key);
    auto const private_in_place = crypto::decode<toy_keypair>(formats::pem(formats::pkcs8), text);
    same_results(private_in_place, codecs::decode<toy_keypair>(formats::pem(formats::pkcs8), text),
                 same_key_pair);
    same_results(private_in_place,
                 crypto::decode<toy_keypair>(formats::pem(formats::pkcs8), characters),
                 same_key_pair);
}

/** crypto::decode and codecs::decode give the same value, or the same error, on every text. */
void same_as_codecs() {
    std::string const crlf = with_crlf(key_pem);
    std::string const certificate = armored("CERTIFICATE", key_spki);
    std::string const explained = "Public-Key: (64 bit)\n" + std::string{key_pem};
    std::string const empty = armored("PUBLIC KEY", {});
    std::string const version_2 = armored("PRIVATE KEY", key_pair_pkcs8_v2);
    std::array<std::uint8_t, 17> longer{};
    std::ranges::copy(key_pair_pkcs8_v2, longer.begin());
    std::string const too_long = armored("PRIVATE KEY", longer);
    auto const key_pair = toy_keypair::from_secret(secret_bytes);
    auto const private_pem = crypto::encode(formats::pem(formats::pkcs8), key_pair);
    if (!BOOST_TEST(private_pem.has_value())) {
        return;
    }
    std::string const private_text{private_pem->view()};
    std::vector<std::string> const texts{
        std::string{key_pem},
        crlf,
        std::string{key_pem.substr(0, key_pem.size() - 1)},
        certificate,
        explained,
        std::string{rsa_pem},
        empty,
        version_2,
        too_long,
        private_text,
        "",
        "-----BEGIN PUBLIC KEY-----\n",
    };
    for (std::string const& text : texts) {
        same_as_codecs_on(text);
    }
}

}  // namespace

int main() {
    encode_public();
    encode_private();
    decode_variants();
    decode_in_place();
    armor_refusals();
    payload_past_the_bound();
    decode_bound_sizes_the_buffer();
    buffer_wiped();
    guard_for_a_private_format();
    same_as_codecs();
    return webcpp::test::exit_status(boost::report_errors());
}
