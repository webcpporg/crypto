// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// codecs' verbs, crypto::encode and crypto::decode (forwards to them until they are removed) and
// the members over the tests' toy type (support/formats_toy.hpp), declared to codecs by crypto, the
// contract every curve's formats stand on (one-verb's D1, D2, formats' D2, D3, D11, R18 to R22,
// R34, R35, R37, owner decision 23): every form of each pair gives one encoding and decodes it
// back, a short span untouched; nothing on the heap; strict decoding; the private results secret
// and wiped when moved from; the two bounds, equal but on the one pair that rules otherwise, whose
// longer form decodes and re-encodes as the shorter; each pair's largest valid input, exactly its
// decode bound, decodes on every path and one byte more is codecs' input_too_long (one-verb's R9,
// owner decision 29); a moved-from key pair refused with invalid_state, nothing written; crypto's
// declaration of the type's list and reasons, through codecs' concepts; the members give what
// codecs' verbs give, values and errors, and are noexcept exactly as codecs' verbs are; a type
// crypto does not own passed to codecs untouched, and a format that is not crypto's refused on a
// crypto type by its list (one-verb's R4), a value codec of the pair notwithstanding.
// test/messages/format_refused_toy, decode_bound_missing and decode_bound_differs stop the pairs
// this cannot compile.

#include "support/format_checks.hpp"
#include "support/formats_toy.hpp"

#include <webcpp/codecs.hpp>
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
#include <utility>
#include <vector>

namespace webcpp::crypto::test {

/**
 * A text format of the test's own, not crypto's, whose value codec allocates to decode a toy key:
 * the toy key's 8 bytes as 16 lower-case hexadecimal digits, read through a `std::string`. The toy
 * key's list lacks it: crypto's declaration refuses the pair, its value codec notwithstanding.
 */
// In an unnamed namespace, clang reads the value codec's static members below as unused.
// NOLINTNEXTLINE(misc-use-internal-linkage): codecs' value codec names it from its namespace
struct allocating_text_t {
    /** The format's name. */
    static constexpr std::string_view name = "allocating";
};

/** The allocating text format. */
inline constexpr allocating_text_t allocating_text{};

}  // namespace webcpp::crypto::test

namespace webcpp::codecs {

/**
 * The allocating text of a toy key: the stand-in text of the JWK's toy key, whose decode copies
 * the text first.
 */
template <>
struct value_codec<crypto::test::allocating_text_t, crypto::test::toy_key> {
    /** The stand-in text's value codec, which this one runs. */
    using stand_in = value_codec<crypto::test::stand_in_text_t, crypto::test::toy_jwk_key>;

    static constexpr output_kind output = output_kind::text;
    static constexpr std::size_t max_encoded_size = 16;
    static constexpr std::size_t max_decode_input_size = 16;

    static std::size_t encoded_size(crypto::test::allocating_text_t const& /*format*/,
                                    crypto::test::toy_key const& key) noexcept {
        return stand_in::encoded_size(crypto::test::stand_in_text,
                                      crypto::test::toy_jwk_key{key.bytes()});
    }

    [[nodiscard]] static result<std::size_t> encode(
        crypto::test::allocating_text_t const& /*format*/, crypto::test::toy_key const& key,
        std::span<char> output_text) noexcept {
        return stand_in::encode(crypto::test::stand_in_text, crypto::test::toy_jwk_key{key.bytes()},
                                output_text);
    }

    // Not noexcept: the copy allocates, and may throw.
    [[nodiscard]] static result<crypto::test::toy_key> decode(
        crypto::test::allocating_text_t const& /*format*/, std::string_view input_text) {
        std::string const copied(input_text);
        auto const decoded = stand_in::decode(crypto::test::stand_in_text, copied);
        if (!decoded) {
            return decoded.error();
        }
        return crypto::test::toy_key{decoded->bytes()};
    }
};

}  // namespace webcpp::codecs

namespace crypto = webcpp::crypto;
namespace codecs = webcpp::codecs;
namespace formats = webcpp::crypto::formats;
namespace detail = webcpp::crypto::detail;
using webcpp::crypto::test::joined;
using webcpp::crypto::test::toy_key;
using webcpp::crypto::test::toy_keypair;
using webcpp::crypto::test::toy_point;
using webcpp::crypto::test::toy_signature;

namespace {

constexpr std::array<std::uint8_t, 8> key_bytes{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
constexpr std::array<std::uint8_t, 8> secret_bytes{0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18};
constexpr std::array<std::uint8_t, 4> signature_bytes{0x5a, 0x00, 0xff, 0x11};
// The SPKI: the toy's prefix 30 0a 30 00, then the key's bytes.
constexpr auto key_spki = joined(std::array<std::uint8_t, 4>{0x30, 0x0a, 0x30, 0x00}, key_bytes);
// The PKCS#8: the toy's prefix 30 0a 02 00, then the secret.
constexpr auto key_pair_pkcs8 =
    joined(std::array<std::uint8_t, 4>{0x30, 0x0a, 0x02, 0x00}, secret_bytes);
// The "version 2": the prefix 30 0e 02 01, the secret, a1 02 and the secret's first 2 bytes.
constexpr auto key_pair_pkcs8_v2 =
    joined(joined(std::array<std::uint8_t, 4>{0x30, 0x0e, 0x02, 0x01}, secret_bytes),
           std::array<std::uint8_t, 4>{0xa1, 0x02, 0xa1, 0xb2});

// The two bounds (owner decision 23): stated by every pair that decodes, equal but on the toy key
// pair's pkcs8, which a change of its own (the toy's) rules longer.
static_assert(formats::max_encoded_size<formats::raw_t<>, toy_key> == 8);
static_assert(formats::max_decode_input_size<formats::raw_t<>, toy_key> == 8);
static_assert(formats::max_encoded_size<formats::spki_t<>, toy_key> == 12);
static_assert(formats::max_decode_input_size<formats::spki_t<>, toy_key> == 12);
static_assert(formats::max_encoded_size<formats::pkcs8_t, toy_keypair> == 12);
static_assert(formats::max_decode_input_size<formats::pkcs8_t, toy_keypair> == 16);
static_assert(detail::bounds_may_differ_v<formats::pkcs8_t, toy_keypair>);
static_assert(!detail::bounds_may_differ_v<formats::spki_t<>, toy_key>);
static_assert(!detail::bounds_may_differ_v<formats::raw_t<>, toy_keypair>);
static_assert(detail::check_bounds<formats::raw_t<>, toy_key>());
static_assert(detail::check_bounds<formats::spki_t<>, toy_key>());
static_assert(detail::check_bounds<formats::raw_t<>, toy_keypair>());
static_assert(detail::check_bounds<formats::pkcs8_t, toy_keypair>());
static_assert(detail::check_bounds<formats::raw_t<>, toy_signature>());

// The concepts are codecs' (design R22): exactly the toy's pairs convert.
static_assert(codecs::encodable<toy_key, formats::raw_t<>>);
static_assert(codecs::encodable<toy_key, formats::spki_t<>>);
static_assert(codecs::encodable<toy_key, formats::pem_t<formats::spki_t<>>>);
static_assert(codecs::decodable<toy_key, formats::pem_t<formats::spki_t<>>>);
static_assert(codecs::encodable<toy_keypair, formats::pkcs8_t>);
static_assert(!codecs::encodable<toy_key, formats::pkcs8_t>);
static_assert(!codecs::decodable<toy_key, formats::pkcs8_t>);
static_assert(!codecs::encodable<toy_key, formats::der_t>);
static_assert(!codecs::encodable<toy_signature, formats::spki_t<>>);

// crypto's list check of the type's formats (design D3): the base form and the point form.
static_assert(!detail::format_refused<formats::raw_t<>, toy_key, detail::formats_of_t<toy_key>>);
static_assert(!detail::format_refused<formats::pem_t<formats::spki_t<>>, toy_key,
                                      detail::formats_of_t<toy_key>>);
static_assert(detail::format_refused<formats::der_t, toy_key, detail::formats_of_t<toy_key>>);
static_assert(detail::format_refused<formats::pkcs8_t, toy_key, detail::formats_of_t<toy_key>>);
static_assert(detail::format_refused<formats::raw_t<formats::compressed_t>, toy_key,
                                     detail::formats_of_t<toy_key>>);
static_assert(detail::format_refused<formats::pem_t<formats::spki_t<formats::compressed_t>>,
                                     toy_key, detail::formats_of_t<toy_key>>);
static_assert(!detail::format_refused<formats::der_t, toy_key, void>);
static_assert(detail::formats_declared_v<toy_key>);
static_assert(!detail::formats_declared_v<int>);
static_assert(codecs::encodable<toy_key, formats::spki_t<>>);
static_assert(codecs::decodable<toy_keypair, formats::pem_t<formats::pkcs8_t>>);
static_assert(!codecs::decodable<toy_key, formats::der_t>);
static_assert(!codecs::decodable<toy_key, formats::raw_t<formats::compressed_t>>);

// crypto's declaration to codecs (one-verb's D2): its list, the format's base form and point form
// (has_format), and its reasons (has_reason), in each direction.
using toy_key_declaration = codecs::value_formats<toy_key>;
static_assert(std::is_same_v<toy_key_declaration::formats, detail::formats_of_t<toy_key>>);
static_assert(toy_key_declaration::has_format<formats::spki_t<>>);
static_assert(toy_key_declaration::has_format<formats::pem_t<formats::spki_t<>>>);
static_assert(!toy_key_declaration::has_format<formats::der_t>);
static_assert(!toy_key_declaration::has_format<formats::spki_t<formats::compressed_t>>);
static_assert(!toy_key_declaration::has_format<codecs::formats::base64_t>);
static_assert(!toy_key_declaration::has_reason<formats::spki_t<>, codecs::direction::encode>);
static_assert(
    toy_key_declaration::has_reason<codecs::over<codecs::formats::armor_t, formats::spki_t<>>,
                                    codecs::direction::decode>);
static_assert(codecs::value_formats<toy_point>::has_reason<formats::raw_t<formats::xonly_t>,
                                                           codecs::direction::decode>);
static_assert(!codecs::value_formats<toy_point>::has_reason<formats::raw_t<formats::xonly_t>,
                                                            codecs::direction::encode>);

// A format that is not crypto's on a crypto type is refused by its list (one-verb's R4), its
// value codec notwithstanding; a type crypto does not own is codecs' alone.
static_assert(!codecs::encodable<toy_key, codecs::formats::base64_t>);
static_assert(!codecs::encodable<toy_key, webcpp::crypto::test::allocating_text_t>);
static_assert(!codecs::decodable<toy_key, webcpp::crypto::test::allocating_text_t>);
static_assert(!codecs::encodable<std::array<std::uint8_t, 8>, formats::raw_t<>>);
static_assert(codecs::encodable<std::array<std::uint8_t, 8>, codecs::formats::base64_t>);

// A composition of a format the type has under another codec converts as the inner format does
// (one-verb's D2, codecs' R20); an armor over its DER other than pem(F) is refused (R5).
static_assert(
    codecs::encodable<toy_key, codecs::over<codecs::formats::base64_t, formats::spki_t<>>>);
static_assert(
    codecs::decodable<toy_key, codecs::over<codecs::formats::base64_t, formats::spki_t<>>>);
static_assert(!codecs::encodable<toy_key, codecs::over<codecs::formats::base64_t, formats::der_t>>);
static_assert(
    !codecs::encodable<toy_key, codecs::over<codecs::formats::armor_t, formats::spki_t<>>>);
static_assert(codecs::encodable<toy_key, codecs::over<codecs::formats::armor_t, formats::raw_t<>>>);

// A pair's own reasons (design D3, F14's direction): the toy point's raw(xonly) encodes and does
// not decode into it; the toy signature's der is refused both ways, though der is not in its list,
// by its reason first.
static_assert(codecs::encodable<toy_point, formats::raw_t<formats::xonly_t>>);
static_assert(!codecs::decodable<toy_point, formats::raw_t<formats::xonly_t>>);
static_assert(!detail::format_refused<formats::raw_t<formats::xonly_t>, toy_point,
                                      detail::formats_of_t<toy_point>>);
static_assert(detail::decode_refusal_reason_v<formats::raw_t<formats::xonly_t>, toy_point> ==
              detail::refusal_reason::xonly_into_public_key);
static_assert(detail::refusal_reason_v<formats::raw_t<formats::xonly_t>, toy_point> ==
              detail::refusal_reason::none);
static_assert(codecs::decodable<toy_point, formats::raw_t<>>);
static_assert(!codecs::encodable<toy_signature, formats::der_t>);
static_assert(!codecs::decodable<toy_signature, formats::der_t>);
static_assert(detail::refusal_reason_v<formats::der_t, toy_signature> ==
              detail::refusal_reason::no_der_ed25519_bip340);
static_assert(codecs::decodable<toy_signature, formats::raw_t<>>);

// Every pair of crypto's is noexcept; a pair crypto does not own is as codecs' verb is.
static_assert(noexcept(crypto::encode(formats::spki, std::declval<toy_key const&>())));
static_assert(noexcept(crypto::encode(formats::pkcs8, std::declval<toy_keypair const&>())));
static_assert(noexcept(crypto::decode<toy_key>(formats::spki,
                                               std::declval<std::span<std::uint8_t const>>())));
static_assert(noexcept(crypto::decode<toy_key>(formats::pem(formats::spki),
                                               std::declval<std::string const&>())));
static_assert(noexcept(crypto::decode<toy_key>(formats::pem(formats::spki),
                                               std::declval<std::span<char const>>())));
static_assert(noexcept(crypto::decode<toy_keypair>(formats::pem(formats::pkcs8),
                                                   std::declval<std::vector<char> const&>())));
static_assert(!noexcept(crypto::decode<std::vector<std::uint8_t>>(
    codecs::formats::base64, std::declval<std::string const&>())));
// The members are noexcept exactly as codecs' verbs are for the same arguments (one-verb's D1),
// crypto's pairs and a refused one alike.
static_assert(noexcept(toy_key::decode(formats::raw,
                                       std::declval<std::span<std::uint8_t const>>())));
static_assert(noexcept(toy_keypair::decode(formats::pkcs8,
                                           std::declval<std::span<std::uint8_t const>>())));
static_assert(noexcept(toy_key::decode(formats::pem(formats::spki),
                                       std::declval<std::string_view>())) ==
              noexcept(codecs::decode<toy_key>(formats::pem(formats::spki),
                                               std::declval<std::string_view>())));
static_assert(noexcept(toy_keypair::decode(formats::pem(formats::pkcs8),
                                           std::declval<std::string_view>())) ==
              noexcept(codecs::decode<toy_keypair>(formats::pem(formats::pkcs8),
                                                   std::declval<std::string_view>())));
static_assert(noexcept(toy_key::decode(webcpp::crypto::test::allocating_text,
                                       std::declval<std::string_view>())) ==
              noexcept(codecs::decode<toy_key>(webcpp::crypto::test::allocating_text,
                                               std::declval<std::string_view>())));
static_assert(noexcept(std::declval<toy_key const&>().encode(formats::spki)) ==
              noexcept(codecs::encode(formats::spki, std::declval<toy_key const&>())));
static_assert(noexcept(std::declval<toy_keypair const&>().encode(formats::pem(formats::pkcs8))) ==
              noexcept(codecs::encode(formats::pem(formats::pkcs8),
                                      std::declval<toy_keypair const&>())));

/** The toy point's raw(xonly), which only encodes, gives its first 4 bytes. */
void encode_only_form() {
    toy_point const point{key_bytes};
    auto const xonly = crypto::encode(formats::raw(formats::xonly), point);
    if (BOOST_TEST(xonly.has_value())) {
        BOOST_TEST(std::ranges::equal(xonly->view(), std::span(key_bytes).first(4)));
    }
    crypto::test::check_every_form(formats::raw, point, key_bytes);
}

/** Every form of every pair of the toy gives one encoding and decodes it back. */
void every_form() {
    toy_key const key{key_bytes};
    auto const key_pair = toy_keypair::from_secret(secret_bytes);
    toy_signature const signature{signature_bytes};
    crypto::test::check_every_form(formats::raw, key, key_bytes);
    crypto::test::check_every_form(formats::spki, key, key_spki);
    crypto::test::check_every_form(formats::raw, key_pair, secret_bytes);
    crypto::test::check_every_form(formats::pkcs8, key_pair, key_pair_pkcs8);
    crypto::test::check_every_form(formats::raw, signature, signature_bytes);
}

/** No form of the toy's pairs allocates (owner decision 3). */
void no_heap() {
    toy_key const key{key_bytes};
    auto const key_pair = toy_keypair::from_secret(secret_bytes);
    toy_signature const signature{signature_bytes};
    crypto::test::check_no_heap(formats::raw, key);
    crypto::test::check_no_heap(formats::spki, key);
    crypto::test::check_no_heap(formats::pem(formats::spki), key);
    crypto::test::check_no_heap(formats::raw, key_pair);
    crypto::test::check_no_heap(formats::pkcs8, key_pair);
    crypto::test::check_no_heap(formats::pem(formats::pkcs8), key_pair);
    crypto::test::check_no_heap(formats::raw, signature);
}

/** Every change of a valid encoding is refused, or is the encoding of what it decodes to. */
void strict() {
    crypto::test::check_strict<formats::raw_t<>, toy_key>(formats::raw, key_bytes);
    crypto::test::check_strict<formats::spki_t<>, toy_key>(formats::spki, key_spki);
    crypto::test::check_strict<formats::pkcs8_t, toy_keypair>(formats::pkcs8, key_pair_pkcs8);
    crypto::test::check_strict<formats::raw_t<>, toy_signature>(formats::raw, signature_bytes);
    BOOST_TEST(crypto::decode<toy_key>(formats::spki, std::span(key_spki).first(11)).error() ==
               crypto::error::invalid_encoding);
}

/** A key pair's raw and pkcs8 give secret results, wiped when moved from. */
void secret_results() {
    auto const key_pair = toy_keypair::from_secret(secret_bytes);
    crypto::test::check_secret_result(formats::pkcs8, key_pair);
    crypto::test::check_secret_result(formats::raw, key_pair);
    crypto::test::check_secret_result(formats::pem(formats::pkcs8), key_pair);
    using pkcs8_result = decltype(crypto::encode(formats::pkcs8, key_pair))::value_type;
    static_assert(std::is_same_v<pkcs8_result, codecs::secret_bytes<12>>);
    using raw_result = decltype(crypto::encode(formats::raw, key_pair))::value_type;
    static_assert(std::is_same_v<raw_result, codecs::secret_bytes<8>>);
    using public_result = decltype(crypto::encode(formats::spki, toy_key{}))::value_type;
    static_assert(std::is_same_v<public_result, codecs::bytes<12>>);
}

/**
 * The toy key pair's pkcs8 decodes its "version 2", 16 bytes, past its max_encoded_size, and
 * encodes the key pair it gives as the 12-byte form; a mismatching repeat is refused.
 */
void decode_bound_past_the_encoding() {
    auto const decoded = crypto::decode<toy_keypair>(formats::pkcs8, key_pair_pkcs8_v2);
    if (BOOST_TEST(decoded.has_value())) {
        BOOST_TEST(std::ranges::equal(decoded->secret(), secret_bytes));
        auto const encoded = crypto::encode(formats::pkcs8, *decoded);
        if (BOOST_TEST(encoded.has_value())) {
            BOOST_TEST(std::ranges::equal(encoded->view(), key_pair_pkcs8));
        }
    }
    std::array<std::uint8_t, 16> mismatching = key_pair_pkcs8_v2;
    mismatching.back() ^= 0x01U;
    BOOST_TEST(crypto::decode<toy_keypair>(formats::pkcs8, mismatching).error() ==
               crypto::error::invalid_encoding);
    std::array<std::uint8_t, 17> longer{};
    std::ranges::copy(key_pair_pkcs8_v2, longer.begin());
    BOOST_TEST(crypto::decode<toy_keypair>(formats::pkcs8, longer).error() ==
               codecs::error::input_too_long);
}

/**
 * An input longer than its pair's decode bound is codecs' input_too_long, before the value codec
 * reads a byte (owner decision 29), through crypto::decode, codecs::decode and the member: 9 bytes
 * of raw, 13 of spki, 17 of pkcs8, 5 of a signature's raw.
 */
void past_the_bound() {
    auto const too_long = [](auto const& decoded) {
        return !decoded.has_value() && decoded.error() == codecs::error::input_too_long;
    };
    std::array<std::uint8_t, 17> const longest{};
    std::span<std::uint8_t const> const raw_bytes = std::span(longest).first(9);
    std::span<std::uint8_t const> const spki_bytes = std::span(longest).first(13);
    std::span<std::uint8_t const> const signature_raw = std::span(longest).first(5);
    BOOST_TEST(too_long(crypto::decode<toy_key>(formats::raw, raw_bytes)));
    BOOST_TEST(too_long(codecs::decode<toy_key>(formats::raw, raw_bytes)));
    BOOST_TEST(too_long(toy_key::decode(formats::raw, raw_bytes)));
    BOOST_TEST(too_long(crypto::decode<toy_key>(formats::spki, spki_bytes)));
    BOOST_TEST(too_long(codecs::decode<toy_key>(formats::spki, spki_bytes)));
    BOOST_TEST(too_long(toy_key::decode(formats::spki, spki_bytes)));
    BOOST_TEST(too_long(crypto::decode<toy_keypair>(formats::raw, raw_bytes)));
    BOOST_TEST(too_long(codecs::decode<toy_keypair>(formats::raw, raw_bytes)));
    BOOST_TEST(too_long(toy_keypair::decode(formats::raw, raw_bytes)));
    BOOST_TEST(too_long(crypto::decode<toy_keypair>(formats::pkcs8, longest)));
    BOOST_TEST(too_long(codecs::decode<toy_keypair>(formats::pkcs8, longest)));
    BOOST_TEST(too_long(toy_keypair::decode(formats::pkcs8, longest)));
    BOOST_TEST(too_long(crypto::decode<toy_signature>(formats::raw, signature_raw)));
    BOOST_TEST(too_long(codecs::decode<toy_signature>(formats::raw, signature_raw)));
}

/**
 * Each pair of the toy that decodes takes its largest valid input, exactly its decode bound, on
 * every path, and refuses one byte more with input_too_long (one-verb's R9): the key pair's pkcs8
 * through its 16-byte "version 2".
 */
void largest_inputs() {
    crypto::test::check_largest_input<formats::raw_t<>, toy_key>(formats::raw, key_bytes);
    crypto::test::check_largest_input<formats::spki_t<>, toy_key>(formats::spki, key_spki);
    crypto::test::check_largest_input<formats::raw_t<>, toy_keypair>(formats::raw, secret_bytes);
    crypto::test::check_largest_input<formats::pkcs8_t, toy_keypair>(formats::pkcs8,
                                                                     key_pair_pkcs8_v2);
    crypto::test::check_largest_input<formats::raw_t<>, toy_point>(formats::raw, key_bytes);
    crypto::test::check_largest_input<formats::raw_t<>, toy_signature>(formats::raw,
                                                                       signature_bytes);
}

/**
 * A moved-from key pair given to a private format (Review Focus 3): invalid_state from every form,
 * nothing written to a span, no partial secret in a result.
 */
void moved_from_key_pair() {
    auto key_pair = toy_keypair::from_secret(secret_bytes);
    toy_keypair const moved_to = std::move(key_pair);
    BOOST_TEST(moved_to.valid());
    // NOLINTBEGIN(bugprone-use-after-move): the moved-from key pair is the case
    BOOST_TEST(!key_pair.valid());
    BOOST_TEST(crypto::encode(formats::pkcs8, key_pair).error() == crypto::error::invalid_state);
    BOOST_TEST(crypto::encode(formats::raw, key_pair).error() == crypto::error::invalid_state);
    BOOST_TEST(crypto::encode(formats::pem(formats::pkcs8), key_pair).error() ==
               crypto::error::invalid_state);
    BOOST_TEST(codecs::encode(formats::pkcs8, key_pair).error() == crypto::error::invalid_state);

    constexpr std::uint8_t untouched = 0xa5;
    std::array<std::uint8_t, 12> buffer{};
    buffer.fill(untouched);
    BOOST_TEST(crypto::encode(formats::pkcs8, key_pair, std::span(buffer)).error() ==
               crypto::error::invalid_state);
    BOOST_TEST(crypto::encode(formats::raw, key_pair, std::span(buffer)).error() ==
               crypto::error::invalid_state);
    BOOST_TEST(std::ranges::all_of(buffer, [](std::uint8_t held) { return held == untouched; }));
    std::array<char, formats::max_encoded_size<formats::pem_t<formats::pkcs8_t>, toy_keypair>>
        text_buffer{};
    text_buffer.fill('x');
    BOOST_TEST(
        crypto::encode(formats::pem(formats::pkcs8), key_pair, std::span(text_buffer)).error() ==
        crypto::error::invalid_state);
    BOOST_TEST(std::ranges::all_of(text_buffer, [](char held) { return held == 'x'; }));
    std::vector<std::uint8_t> appended{0x3e};
    BOOST_TEST(
        crypto::encode(formats::pkcs8, key_pair, codecs::tokens::append_to(appended)).error() ==
        crypto::error::invalid_state);
    BOOST_TEST(appended == std::vector<std::uint8_t>{0x3e});
    // NOLINTEND(bugprone-use-after-move)
}

/** A value crypto does not own, or a format crypto does not own, goes to codecs untouched. */
void foreign_pairs() {
    std::array<std::uint8_t, 3> const bytes{0x30, 0x0a, 0x30};
    auto const through_crypto = crypto::encode(codecs::formats::base64, bytes);
    auto const through_codecs = codecs::encode(codecs::formats::base64, bytes);
    if (BOOST_TEST(through_crypto.has_value()) && BOOST_TEST(through_codecs.has_value())) {
        BOOST_TEST(through_crypto->view() == through_codecs->view());
        BOOST_TEST(through_crypto->view() == "MAow");
    }
    auto const decoded =
        crypto::decode<std::vector<std::uint8_t>>(codecs::formats::base64, std::string{"MAow"});
    if (BOOST_TEST(decoded.has_value())) {
        BOOST_TEST(std::ranges::equal(*decoded, bytes));
    }
    // The value codec of a format the toy key's list lacks works, and codecs' verbs refuse the
    // pair by the type's list (test/messages/foreign_format_on_key).
    auto const key = codecs::value_codec<webcpp::crypto::test::allocating_text_t, toy_key>::decode(
        webcpp::crypto::test::allocating_text, std::string_view{"0001020304050607"});
    if (BOOST_TEST(key.has_value())) {
        BOOST_TEST(key->bytes()[7] == 7);
    }
}

/**
 * The members give what codecs' verbs give, values and errors (one-verb's D1): each toy pair on a
 * valid input, a refused one and one past the bound.
 */
void members_as_verbs() {
    toy_key const key{key_bytes};
    auto const key_pair = toy_keypair::from_secret(secret_bytes);
    auto const same = [](auto const& by_member, auto const& by_verb) {
        if (by_member.has_value() != by_verb.has_value()) {
            return false;
        }
        return by_member.has_value() ? *by_member == *by_verb
                                     : by_member.error() == by_verb.error();
    };
    auto const same_text = [](auto const& by_member, auto const& by_verb) {
        return by_member.has_value() && by_verb.has_value() &&
               std::ranges::equal(by_member->view(), by_verb->view());
    };
    BOOST_TEST(same_text(key.encode(formats::spki), codecs::encode(formats::spki, key)));
    BOOST_TEST(same_text(key.encode(formats::pem(formats::spki)),
                         codecs::encode(formats::pem(formats::spki), key)));
    BOOST_TEST(
        same_text(key_pair.encode(formats::pkcs8), codecs::encode(formats::pkcs8, key_pair)));
    std::array<std::uint8_t, 12> refused_spki = key_spki;
    refused_spki[0] = 0x31;
    std::array<std::uint8_t, 13> const past_spki{};
    for (std::span<std::uint8_t const> const input : {
             std::span<std::uint8_t const>(key_spki),
             std::span<std::uint8_t const>(refused_spki),
             std::span<std::uint8_t const>(past_spki),
         }) {
        BOOST_TEST(same(toy_key::decode(formats::spki, input),
                        codecs::decode<toy_key>(formats::spki, input)));
    }
    auto const pem_text = codecs::encode(formats::pem(formats::pkcs8), key_pair);
    if (BOOST_TEST(pem_text.has_value())) {
        auto const by_member = toy_keypair::decode(formats::pem(formats::pkcs8), pem_text->view());
        auto const by_verb =
            codecs::decode<toy_keypair>(formats::pem(formats::pkcs8), pem_text->view());
        BOOST_TEST(by_member.has_value() && by_verb.has_value() &&
                   std::ranges::equal(by_member->secret(), by_verb->secret()));
    }
    BOOST_TEST(
        same(toy_key::decode(formats::pem(formats::spki), std::string_view{"-----BEGIN"}),
             codecs::decode<toy_key>(formats::pem(formats::spki), std::string_view{"-----BEGIN"})));
}

}  // namespace

int main() {
    every_form();
    encode_only_form();
    no_heap();
    strict();
    secret_results();
    decode_bound_past_the_encoding();
    past_the_bound();
    largest_inputs();
    moved_from_key_pair();
    foreign_pairs();
    members_as_verbs();
    return webcpp::test::exit_status(boost::report_errors());
}
