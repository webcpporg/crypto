// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// detail::ed25519_canonical, the checks the browser's Ed25519 makes before WebCrypto (design D7),
// on every target:
// - scalar_boundaries: S at L - 1 passes and at L, 2L and 2^256 - 1 fails.
// - field_boundaries: y at p - 1 passes and at p and 2^255 - 1 fails, either sign.
// - small_order_boundaries: each of the fourteen encodings of small order fails as R and as A,
//   and a point beside each passes.
// - speccheck: the twelve cases of "Taming the many EdDSAs", the canonical verdict as their
//   descriptions give it, and never refusing what libsodium's strict verification accepts.
// - wycheproof: Wycheproof's ed25519_test.json, every valid signature canonical; each signature
//   libsodium refuses for a check of canonical refused here too, counted.

#include <webcpp/crypto/detail/ed25519_canonical.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/hex.hpp"
#include "support/test_data.hpp"

#include <boost/core/lightweight_test.hpp>
#include <boost/json.hpp>

#include <sodium/core.h>
#include <sodium/crypto_sign_ed25519.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace detail = webcpp::crypto::detail;
namespace checks = webcpp::crypto::detail::ed25519_canonical_checks;
namespace test = webcpp::test;
namespace json = boost::json;

using bytes32 = std::array<std::uint8_t, 32>;

// RFC 8032 section 7.1's first test: the public key and the signature of the empty message.
bytes32 rfc_public() {
    bytes32 out{};
    auto const bytes =
        test::from_hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    std::ranges::copy(bytes, out.begin());
    return out;
}

std::array<std::uint8_t, 64> rfc_signature() {
    std::array<std::uint8_t, 64> out{};
    auto const bytes = test::from_hex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701c"
        "f9b"
        "46bd25bf5f0595bbe24655141438e7a100b");
    std::ranges::copy(bytes, out.begin());
    return out;
}

/** The signature with its R or its S replaced. */
std::array<std::uint8_t, 64> with(bytes32 const& part, bool scalar) {
    auto signature = rfc_signature();
    std::ranges::copy(part, signature.begin() + (scalar ? 32 : 0));
    return signature;
}

/** L plus `addend`, little-endian, carried (addend below 2^8). */
bytes32 order_plus(unsigned int addend) {
    bytes32 out = checks::group_order;
    unsigned int carry = addend;
    for (auto& byte : out) {
        unsigned int const sum = byte + carry;
        byte = static_cast<std::uint8_t>(sum);
        carry = sum >> 8U;
    }
    return out;
}

/** 2 L, little-endian. */
bytes32 twice_order() {
    bytes32 out{};
    unsigned int carry = 0;
    for (std::size_t index = 0; index < 32; ++index) {
        unsigned int const sum = (checks::group_order[index] * 2U) + carry;
        out[index] = static_cast<std::uint8_t>(sum);
        carry = sum >> 8U;
    }
    return out;
}

/** An encoding whose bytes 1 to 30 are 0xff, byte 31 0x7f and byte 0 `low`: p - 1 for 0xec. */
bytes32 field_near_p(std::uint8_t low) {
    bytes32 out{};
    out.fill(0xff);
    out[0] = low;
    out[31] = 0x7f;
    return out;
}

/** S: L - 1 passes; L, L + 1, 2L and 2^256 - 1 fail. */
void scalar_boundaries() {
    BOOST_TEST(detail::ed25519_canonical(rfc_signature(), rfc_public()));

    // S: L - 1 passes; L, L + 1, 2L and 2^256 - 1 fail.
    bytes32 below = checks::group_order;
    --below[0];
    BOOST_TEST(checks::scalar_below_order(below));
    BOOST_TEST(detail::ed25519_canonical(with(below, true), rfc_public()));
    bytes32 all_ones{};
    all_ones.fill(0xff);
    for (bytes32 const& scalar : {checks::group_order, order_plus(1), twice_order(), all_ones}) {
        BOOST_TEST(!checks::scalar_below_order(scalar));
        BOOST_TEST(!detail::ed25519_canonical(with(scalar, true), rfc_public()));
    }
    // A scalar whose top byte is below L's and whose lower bytes are all 0xff passes.
    bytes32 lower_top = all_ones;
    lower_top[31] = 0x0f;
    BOOST_TEST(checks::scalar_below_order(lower_top));
}

/** y: p - 1 passes, p and 2^255 - 1 fail, either sign bit. */
void field_boundaries() {
    // y: p - 1 passes, p and 2^255 - 1 fail, either sign bit.
    for (std::uint8_t const sign : {std::uint8_t{0x00}, std::uint8_t{0x80}}) {
        bytes32 below_p = field_near_p(0xec);
        bytes32 at_p = field_near_p(0xed);
        bytes32 top = field_near_p(0xff);
        for (bytes32* encoding : {&below_p, &at_p, &top}) {
            (*encoding)[31] |= sign;
        }
        BOOST_TEST(checks::point_below_field(below_p));
        BOOST_TEST(!checks::point_below_field(at_p));
        BOOST_TEST(!checks::point_below_field(top));
        BOOST_TEST(!detail::ed25519_canonical(with(at_p, false), rfc_public()));
        BOOST_TEST(!detail::ed25519_canonical(rfc_signature(), top));
    }
    // A y whose low byte is at least 0xed but whose top bytes are not all ones passes.
    bytes32 not_top = field_near_p(0xff);
    not_top[15] = 0xfe;
    BOOST_TEST(checks::point_below_field(not_top));
}

/** The fourteen encodings of small order. */
void small_order_boundaries() {
    // The fourteen encodings of small order fail as R and as A; a byte away from each passes the
    // small-order check.
    int small = 0;
    for (bytes32 const& listed : checks::small_order_points) {
        for (std::uint8_t const sign : {std::uint8_t{0x00}, std::uint8_t{0x80}}) {
            bytes32 encoding = listed;
            encoding[31] |= sign;
            ++small;
            BOOST_TEST(checks::small_order(encoding));
            BOOST_TEST(!detail::ed25519_canonical(with(encoding, false), rfc_public()));
            BOOST_TEST(!detail::ed25519_canonical(rfc_signature(), encoding));
            bytes32 beside = encoding;
            beside[7] ^= 0x01U;
            BOOST_TEST(!checks::small_order(beside));
        }
    }
    BOOST_TEST_EQ(small, 14);
}

std::string text_of(json::value const& value) {
    return std::string(std::string_view(value.as_string()));
}

/** Whether libsodium's strict verification accepts. */
bool sodium_accepts(std::span<std::uint8_t const> signature, std::span<std::uint8_t const> message,
                    std::span<std::uint8_t const> public_key) {
    return crypto_sign_ed25519_verify_detached(signature.data(), message.data(), message.size(),
                                               public_key.data()) == 0;
}

bool canonical_of(std::vector<std::uint8_t> const& signature,
                  std::vector<std::uint8_t> const& public_key) {
    return detail::ed25519_canonical(std::span<std::uint8_t const, 64>(signature.data(), 64),
                                     std::span<std::uint8_t const, 32>(public_key.data(), 32));
}

void speccheck() {
    // Each case's canonical verdict, as its description gives it (meta/ed25519_cases.json): only
    // 3, 4 and 5 hold canonical encodings, of mixed order; libsodium refuses 4 and 5 at its
    // equation, cofactorless.
    std::array<std::size_t, 3> const canonical_cases{3, 4, 5};
    boost::system::error_code parse_error;
    auto const document =
        json::parse(test::read_file(WEBCPP_TEST_ED25519_SPECCHECK "/cases.json"), parse_error);
    if (!BOOST_TEST(!parse_error)) {
        return;
    }
    auto const& cases = document.as_array();
    if (!BOOST_TEST_EQ(cases.size(), 12U)) {
        return;
    }
    for (std::size_t index = 0; index < cases.size(); ++index) {
        auto const& tested = cases[index];
        auto const message = test::from_hex(text_of(tested.at("message")));
        auto const public_key = test::from_hex(text_of(tested.at("pub_key")));
        auto const signature = test::from_hex(text_of(tested.at("signature")));
        if (!BOOST_TEST(signature.size() == 64 && public_key.size() == 32)) {
            continue;
        }
        bool const canonical = canonical_of(signature, public_key);
        BOOST_TEST_EQ(canonical,
                      std::ranges::find(canonical_cases, index) != canonical_cases.end());
        if (sodium_accepts(signature, message, public_key)) {
            BOOST_TEST(canonical);
        }
    }
}

void wycheproof() {
    boost::system::error_code parse_error;
    auto const document = json::parse(
        test::read_file(WEBCPP_TEST_WYCHEPROOF "/testvectors_v1/ed25519_test.json"), parse_error);
    if (!BOOST_TEST(!parse_error)) {
        return;
    }
    int total = 0;
    int valid = 0;
    int refused_canonical = 0;
    for (auto const& group : document.at("testGroups").as_array()) {
        auto const public_key = test::from_hex(text_of(group.at("publicKey").at("pk")));
        for (auto const& tested : group.at("tests").as_array()) {
            auto const message = test::from_hex(text_of(tested.at("msg")));
            auto const signature = test::from_hex(text_of(tested.at("sig")));
            if (signature.size() != 64 || public_key.size() != 32) {
                continue;  // A size the type refuses before any check.
            }
            ++total;
            bool const canonical = canonical_of(signature, public_key);
            bool const accepted = sodium_accepts(signature, message, public_key);
            if (text_of(tested.at("result")) == "valid") {
                ++valid;
                BOOST_TEST(accepted);
                BOOST_TEST(canonical);
            } else if (!canonical) {
                ++refused_canonical;
                BOOST_TEST(!accepted);
            }
        }
    }
    std::cout << "ed25519_canonical wycheproof: tests=" << total << " valid=" << valid
              << " refused as not canonical=" << refused_canonical << '\n';
    BOOST_TEST_GT(valid, 0);
    BOOST_TEST_GT(refused_canonical, 0);
}

}  // namespace

int main() {
    if (sodium_init() < 0) {
        BOOST_ERROR("sodium_init failed");
        return test::exit_status(boost::report_errors());
    }
    scalar_boundaries();
    field_boundaries();
    small_order_boundaries();
    speccheck();
    wycheproof();
    return test::exit_status(boost::report_errors());
}
