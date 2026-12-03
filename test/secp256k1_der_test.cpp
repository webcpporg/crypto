// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// secp256k1's ECDSA encodings, each taking or giving a secp256k1::ecdsa_signature: compact to
// strict DER and back through crypto::formats::der for signatures of
// sign(crypto::signing_schemes::ecdsa_sha256, message), the strict decoder,
// codecs::decode<ecdsa_signature>(formats::der, ...), against every case of Wycheproof's Bitcoin
// ECDSA vectors (BIP66's verdicts, counted per flag; past 72 bytes, der's decode bound, codecs'
// input_too_long), every refusal of the DER encode, low-S normalization of a high-S signature, and
// is_low_s's answer on each form and on numbers out of range.

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1/formats.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/hex.hpp"
#include "support/secp256k1_data.hpp"

#include <boost/core/lightweight_test.hpp>
#include <boost/hash2/sha2.hpp>
#include <boost/json.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <map>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace crypto = webcpp::crypto;
namespace codecs = webcpp::codecs;
namespace formats = webcpp::crypto::formats;
namespace secp = webcpp::crypto::curves::secp256k1;
namespace test = webcpp::test;
namespace json = boost::json;

namespace {

using bytes = std::vector<std::uint8_t>;

// The longest strict DER of a secp256k1 signature, the DER format's bound.
constexpr std::size_t longest_der =
    formats::max_encoded_size<formats::der_t, secp::ecdsa_signature>;
static_assert(longest_der == 72);

// The signature of 64 bytes, as one received is made.
secp::ecdsa_signature typed(std::span<std::uint8_t const> signature_bytes) {
    auto made = secp::ecdsa_signature::from_bytes(signature_bytes);
    BOOST_TEST(made.has_value());
    return made ? *made : secp::ecdsa_signature{};
}

std::array<std::uint8_t, 32> sha256(std::span<std::uint8_t const> data) {
    boost::hash2::sha2_256 hasher;
    hasher.update(data.data(), data.size());
    auto const digest = hasher.result();
    std::array<std::uint8_t, 32> out{};
    std::ranges::copy(digest, out.begin());
    return out;
}

// A key pair and a hash, both derived from i, so that the signatures vary in length.
secp::keypair key_of(std::uint8_t i) {
    std::array<std::uint8_t, 2> const seed{0x6b, i};
    return *secp::keypair::from_secret(sha256(seed));
}

// Strict DER of a signature: SEQUENCE of two minimal, non-negative INTEGERs, nothing after.
bool strict(std::span<std::uint8_t const> der) {
    auto const integer = [&](std::size_t at) -> std::size_t {
        if (at + 2 > der.size() || der[at] != 0x02) {
            return 0;
        }
        std::size_t const length = der[at + 1];
        if (length == 0 || at + 2 + length > der.size() || (der[at + 2] & 0x80U) != 0 ||
            (length > 1 && der[at + 2] == 0 && (der[at + 3] & 0x80U) == 0)) {
            return 0;
        }
        return at + 2 + length;
    };
    if (der.size() < 8 || der[0] != 0x30 || der[1] != der.size() - 2) {
        return false;
    }
    auto const after_r = integer(2);
    return after_r != 0 && integer(after_r) == der.size();
}

void round_trips() {
    int signed_count = 0;
    std::size_t shortest = longest_der;
    std::size_t longest = 0;
    for (unsigned i = 0; i < 256; ++i) {
        auto const key = key_of(static_cast<std::uint8_t>(i));
        std::array<std::uint8_t, 2> const message{0x6d, static_cast<std::uint8_t>(i)};
        auto const signature = key.sign(crypto::signing_schemes::ecdsa_sha256, message);
        BOOST_TEST(signature.has_value());
        std::array<std::uint8_t, longest_der> der{};
        auto const written = codecs::encode(formats::der, *signature, std::span(der));
        BOOST_TEST(written.has_value());
        if (!written) {
            continue;
        }
        ++signed_count;
        shortest = std::min(shortest, *written);
        longest = std::max(longest, *written);
        auto const encoded = std::span<std::uint8_t const>(der).first(*written);
        BOOST_TEST(*written <= longest_der);
        BOOST_TEST_EQ(*written, codecs::encoded_size(formats::der, *signature));
        BOOST_TEST(strict(encoded));
        auto const decoded = codecs::decode<secp::ecdsa_signature>(formats::der, encoded);
        BOOST_TEST(decoded.has_value() && *decoded == *signature);
    }
    std::cout << "round trips: " << signed_count << ", DER of " << shortest << " to " << longest
              << " bytes\n";
    BOOST_TEST_EQ(signed_count, 256);
    // Low-S signatures of 256 random hashes: some r has its top bit set (a 33-byte integer),
    // and some r or s is shorter than 32 bytes.
    BOOST_TEST_EQ(longest, 71U);
    BOOST_TEST_LT(shortest, 70U);
}

void der_refusals() {
    auto const key = key_of(1);
    std::array<std::uint8_t, 32> hash{};
    hash.fill(0x31);
    auto const signature =
        *key.sign(crypto::signing_schemes::ecdsa_sha256, crypto::signing_schemes::prehashed{hash});

    // One byte short of this signature's exact encoding: nothing is written.
    std::size_t const exact = codecs::encoded_size(formats::der, signature);
    std::array<std::uint8_t, longest_der> short_out{};
    short_out.fill(0xa5);
    BOOST_TEST(
        codecs::encode(formats::der, signature, std::span(short_out).first(exact - 1)).error() ==
        codecs::error::output_too_small);
    BOOST_TEST(std::ranges::all_of(short_out, [](std::uint8_t b) { return b == 0xa5; }));

    // r not below the group order, and a zero s, are not signatures: refused before the size.
    std::array<std::uint8_t, longest_der> out{};
    out.fill(0xa5);
    auto overflowing = signature.bytes();
    std::ranges::fill(std::span(overflowing).first(32), std::uint8_t{0xff});
    BOOST_TEST(codecs::encode(formats::der, typed(overflowing), std::span(out)).error() ==
               crypto::error::invalid_signature);
    auto zero_s = signature.bytes();
    std::ranges::fill(std::span(zero_s).last(32), std::uint8_t{0});
    BOOST_TEST(codecs::encode(formats::der, typed(zero_s), std::span(out)).error() ==
               crypto::error::invalid_signature);
    BOOST_TEST(codecs::encode(formats::der, typed(zero_s)).error() ==
               crypto::error::invalid_signature);
    BOOST_TEST(std::ranges::all_of(out, [](std::uint8_t b) { return b == 0xa5; }));

    // The decoder refuses the empty input, which has no data to give libsecp256k1.
    BOOST_TEST(codecs::decode<secp::ecdsa_signature>(formats::der, bytes{}).error() ==
               crypto::error::invalid_signature);
}

void normalization() {
    auto const key = key_of(2);
    std::array<std::uint8_t, 32> hash{};
    hash.fill(0x77);
    crypto::signing_schemes::prehashed const digest{hash};
    auto const signature = *key.sign(crypto::signing_schemes::ecdsa_sha256, digest);
    auto const public_key = *key.public_key();
    auto const high = typed(test::negate_s(signature.bytes()));
    BOOST_TEST(high != signature);
    BOOST_TEST(crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                              crypto::verification_policies::low_s_only, high, digest, public_key)
                   .error() == crypto::error::invalid_signature);
    auto const normalized = high.low_s();
    BOOST_TEST(normalized.has_value() && *normalized == signature);
    BOOST_TEST(normalized.has_value() && crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                                                        crypto::verification_policies::low_s_only,
                                                        *normalized, digest, public_key));
    // Already low-S: unchanged.
    auto const again = signature.low_s();
    BOOST_TEST(again.has_value() && *again == signature);
    // Not a signature.
    std::array<std::uint8_t, 64> overflowing{};
    overflowing.fill(0xff);
    BOOST_TEST(typed(overflowing).low_s().error() == crypto::error::invalid_signature);
}

// A compact signature of r and s, each a 32-byte big-endian number given in hex.
secp::ecdsa_signature compact_of(std::string_view r_hex, std::string_view s_hex) {
    std::array<std::uint8_t, 64> compact{};
    auto const r = test::from_hex(r_hex);
    auto const s = test::from_hex(s_hex);
    std::ranges::copy(r, compact.begin());
    std::ranges::copy(s, compact.begin() + 32);
    return typed(compact);
}

// is_low_s: true exactly when 0 < r < n and 0 < s <= (n - 1) / 2; the boundary on each side of
// (n - 1) / 2, and r or s of 0, n or above, are answered without a signature to verify.
void low_s_answers() {
    auto const key = key_of(3);
    std::array<std::uint8_t, 32> hash{};
    hash.fill(0x51);
    auto const signature =
        *key.sign(crypto::signing_schemes::ecdsa_sha256, crypto::signing_schemes::prehashed{hash});
    BOOST_TEST(signature.is_low_s());
    BOOST_TEST(!typed(test::negate_s(signature.bytes())).is_low_s());
    constexpr std::string_view one =
        "0000000000000000000000000000000000000000000000000000000000000001";
    constexpr std::string_view zero =
        "0000000000000000000000000000000000000000000000000000000000000000";
    constexpr std::string_view half =  // (n - 1) / 2
        "7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0";
    constexpr std::string_view above_half =  // (n - 1) / 2 + 1
        "7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a1";
    constexpr std::string_view order =
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
    constexpr std::string_view below_order =
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140";
    BOOST_TEST(compact_of(one, one).is_low_s());
    BOOST_TEST(compact_of(one, half).is_low_s());
    BOOST_TEST(!compact_of(one, above_half).is_low_s());
    BOOST_TEST(!compact_of(one, below_order).is_low_s());
    BOOST_TEST(compact_of(below_order, one).is_low_s());
    BOOST_TEST(!compact_of(zero, one).is_low_s());
    BOOST_TEST(!compact_of(one, zero).is_low_s());
    BOOST_TEST(!compact_of(order, one).is_low_s());
    BOOST_TEST(!compact_of(one, order).is_low_s());
    std::array<std::uint8_t, 64> all_ones{};
    all_ones.fill(0xff);
    BOOST_TEST(!typed(all_ones).is_low_s());
}

// How many of a flag's cases the strict decoder accepts.
struct tally {
    int cases = 0;
    int strict = 0;
};

using tallies = std::map<std::string, tally>;

std::string str(json::value const& v) {
    return std::string(std::string_view(v.as_string()));
}

// One case through the strict decoder, counted in all and under each of its flags; a refusal is
// invalid_signature, or codecs' input_too_long for a DER longer than der's decode bound, 72 bytes
// (owner decision 29), derived from its length.
void decode_case(json::value const& t, tallies& per_flag, tally& all, int& past_bound) {
    auto const der = test::from_hex(str(t.at("sig")));
    auto const strict_result = codecs::decode<secp::ecdsa_signature>(formats::der, der);
    if (str(t.at("result")) == "valid") {
        BOOST_TEST(strict_result.has_value());
    }
    bool const too_long =
        der.size() > formats::max_decode_input_size<formats::der_t, secp::ecdsa_signature>;
    past_bound += too_long ? 1 : 0;
    if (!strict_result) {
        BOOST_TEST(strict_result.error() ==
                   (too_long ? boost::system::error_code{codecs::error::input_too_long}
                             : boost::system::error_code{crypto::error::invalid_signature}));
    }
    // What the strict decoder accepts is the DER its encoder writes again, byte for byte.
    if (strict_result) {
        auto const again = codecs::encode(formats::der, *strict_result);
        BOOST_TEST(again.has_value() && std::ranges::equal(again->view(), der));
    }
    auto const count = [&](tally& c) {
        ++c.cases;
        c.strict += strict_result ? 1 : 0;
    };
    count(all);
    for (auto const& flag : t.at("flags").as_array()) {
        count(per_flag[str(flag)]);
    }
}

// Measured on libsecp256k1 v0.8.0 and Wycheproof at 12fd3aa. A number not below the group
// order is refused, which is why IntegerOverflow and RangeCheck accept nothing.
tallies const& expected_tallies() {
    static tallies const expected{
        {"ArithmeticError", {.cases = 91, .strict = 87}},
        {"BerEncodedSignature", {.cases = 7, .strict = 0}},
        {"EdgeCasePublicKey", {.cases = 18, .strict = 18}},
        {"EdgeCaseShamirMultiplication", {.cases = 1, .strict = 1}},
        {"IntegerOverflow", {.cases = 5, .strict = 0}},
        {"InvalidEncoding", {.cases = 89, .strict = 0}},
        {"InvalidSignature", {.cases = 64, .strict = 4}},
        {"InvalidTypesInSignature", {.cases = 63, .strict = 0}},
        {"ModifiedInteger", {.cases = 5, .strict = 1}},
        {"ModifiedSignature", {.cases = 49, .strict = 5}},
        {"ModularInverse", {.cases = 15, .strict = 15}},
        {"PointDuplication", {.cases = 7, .strict = 7}},
        {"RangeCheck", {.cases = 6, .strict = 0}},
        {"SignatureMalleabilityBitcoin", {.cases = 1, .strict = 1}},
        {"SmallRandS", {.cases = 6, .strict = 6}},
        {"SpecialCaseHash", {.cases = 54, .strict = 54}},
        {"ValidSignature", {.cases = 5, .strict = 5}},
    };
    return expected;
}

void wycheproof() {
    auto const text = test::read_file(WEBCPP_TEST_WYCHEPROOF
                                      "/testvectors_v1/ecdsa_secp256k1_sha256_bitcoin_test.json");
    boost::system::error_code ec;
    auto const doc = json::parse(text, ec);
    BOOST_TEST(!ec);
    tallies per_flag;
    tally all;
    int past_bound = 0;
    for (auto const& group : doc.at("testGroups").as_array()) {
        for (auto const& t : group.at("tests").as_array()) {
            decode_case(t, per_flag, all, past_bound);
        }
    }
    BOOST_TEST_GT(past_bound, 0);
    for (auto const& [flag, c] : per_flag) {
        std::cout << "wycheproof " << flag << ": cases=" << c.cases << " strict=" << c.strict
                  << '\n';
    }
    std::cout << "wycheproof all: cases=" << all.cases << " strict=" << all.strict << '\n';
    auto const& expected = expected_tallies();
    BOOST_TEST_EQ(per_flag.size(), expected.size());
    for (auto const& [flag, want] : expected) {
        auto const& got = per_flag[flag];
        if (got.cases != want.cases || got.strict != want.strict) {
            BOOST_ERROR(("counts of flag " + flag + " differ").c_str());
        }
    }
    BOOST_TEST_EQ(all.cases, 464);
    BOOST_TEST_EQ(all.strict, 182);
}

}  // namespace

int main() {
    round_trips();
    der_refusals();
    normalization();
    low_s_answers();
    wycheproof();
    return webcpp::test::exit_status(boost::report_errors());
}
