// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// secp256k1's typed x-only public key (design D12, owner decision 18), curves::secp256k1::
// xonly_public_key: BIP340's test-vectors.csv, each row's key made by from_bytes and its verdict
// given by the key's verify and by crypto::verify under crypto::verification_policies::canonical,
// the rows whose key is no point's x refused at from_bytes; 31 and 33 bytes refused; the keys'
// <=> the order of their bytes; BIP341's wallet-test-vectors.json, its seven scriptPubKey cases,
// through tweak_add (the test computes BIP341's TapTweak with libsecp256k1's tagged hash) and
// verify_tweak, which refuses the parity flipped; a tweak not below the group order refused; a
// key pair of an odd y, its xonly_public_key() and xonly_parity(), and a moved-from key pair's;
// BIP 327's key_agg_vectors.json, each valid case's aggregate through the typed key's bytes().

#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1/musig.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/hex.hpp"
#include "support/secp256k1_data.hpp"

#include <boost/core/lightweight_test.hpp>
#include <boost/json.hpp>

#include <algorithm>
#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace crypto = webcpp::crypto;
namespace secp = webcpp::crypto::curves::secp256k1;
namespace musig = secp::musig;
namespace test = webcpp::test;
namespace json = boost::json;

// The type is never unset: no default constructor (libsecp256k1 aborts on an unset key), copied
// freely, and as large as libsecp256k1's own struct.
static_assert(!std::is_default_constructible_v<secp::xonly_public_key>);
static_assert(std::is_nothrow_copy_constructible_v<secp::xonly_public_key>);
static_assert(secp::xonly_public_key::size == 32);
static_assert(std::is_same_v<decltype(secp::tweaked_xonly_key::key), secp::xonly_public_key>);
static_assert(std::is_same_v<decltype(secp::tweaked_xonly_key::parity), int>);
static_assert(std::is_same_v<secp::keypair::xonly_public_key_type, secp::xonly_public_key>);
static_assert(crypto::can_verify<
              crypto::signing_schemes::schnorr_t, crypto::verification_policies::canonical_t,
              secp::schnorr_signature, std::span<std::uint8_t const>, secp::xonly_public_key>);
// The 32-byte span verify is gone: bytes are no key.
static_assert(
    !crypto::can_verify<crypto::signing_schemes::schnorr_t,
                        crypto::verification_policies::canonical_t, secp::schnorr_signature,
                        std::span<std::uint8_t const>, std::array<std::uint8_t, 32>>);

namespace {

using bytes = std::vector<std::uint8_t>;

void fail(std::string const& message) {
    BOOST_ERROR(message.c_str());
}

std::string str(json::value const& v) {
    return std::string(std::string_view(v.as_string()));
}

json::value document(std::string const& path) {
    auto const text = test::read_file(std::string(WEBCPP_TEST_BIPS) + path);
    boost::system::error_code ec;
    auto doc = json::parse(text, ec);
    if (!BOOST_TEST(!ec)) {
        return {};
    }
    return doc;
}

template <std::size_t N>
std::array<std::uint8_t, N> fixed(std::string const& hex) {
    auto const b = test::from_hex(hex);
    BOOST_TEST_EQ(b.size(), N);
    std::array<std::uint8_t, N> out{};
    std::ranges::copy(std::span(b).first((std::min)(N, b.size())), out.begin());
    return out;
}

std::vector<std::string> split(std::string const& line) {
    std::vector<std::string> fields;
    std::string field;
    std::istringstream in(line);
    while (std::getline(in, field, ',')) {
        fields.push_back(field);
    }
    if (!line.empty() && line.back() == ',') {
        fields.emplace_back();
    }
    return fields;
}

std::string without_cr(std::string line) {
    if (!line.empty() && line.back() == '\r') {
        line.pop_back();
    }
    return line;
}

// What BIP340's rows came to, and the keys they made, with their bytes.
struct tally {
    int rows = 0;
    int accepted = 0;
    int refused_keys = 0;
    int refused_signatures = 0;
    std::vector<std::pair<secp::xonly_public_key, std::array<std::uint8_t, 32>>> keys;
};

// One row: its key by from_bytes, then its verdict by the member and by the free form, which
// agree; rows 5 and 14 (a key off the curve, an x not below p) are refused at from_bytes.
void check_row(std::vector<std::string> const& f, tally& t) {
    ++t.rows;
    auto const index = std::stoi(f[0]);
    auto const pub = test::from_hex(f[2]);
    auto const message = test::from_hex(f[4]);
    auto const signature = secp::schnorr_signature::from_bytes(test::from_hex(f[5]));
    BOOST_TEST(signature.has_value());
    auto const key = secp::xonly_public_key::from_bytes(pub);
    if (index == 5 || index == 14) {
        ++t.refused_keys;
        BOOST_TEST(key.has_error() && key.error() == crypto::error::invalid_public_key);
        BOOST_TEST_EQ(f[6], "FALSE");
        return;
    }
    if (!BOOST_TEST(key.has_value()) || !signature) {
        fail("row " + f[0] + ": no key or signature");
        return;
    }
    BOOST_TEST(std::ranges::equal(key->bytes(), pub));
    t.keys.emplace_back(*key, key->bytes());
    auto const member = key->verify(crypto::signing_schemes::schnorr,
                                    crypto::verification_policies::canonical, *signature, message);
    auto const free_form =
        crypto::verify(crypto::signing_schemes::schnorr, crypto::verification_policies::canonical,
                       *signature, message, *key);
    if (f[6] == "TRUE") {
        ++t.accepted;
        BOOST_TEST(member.has_value());
        BOOST_TEST(free_form.has_value());
    } else {
        ++t.refused_signatures;
        BOOST_TEST(member.has_error() && member.error() == crypto::error::invalid_signature);
        BOOST_TEST(free_form.has_error() && free_form.error() == crypto::error::invalid_signature);
    }
}

// The order of two keys' bytes, by std::ranges::lexicographical_compare.
std::strong_ordering order_of(std::array<std::uint8_t, 32> const& left,
                              std::array<std::uint8_t, 32> const& right) {
    if (std::ranges::lexicographical_compare(left, right)) {
        return std::strong_ordering::less;
    }
    if (std::ranges::lexicographical_compare(right, left)) {
        return std::strong_ordering::greater;
    }
    return std::strong_ordering::equal;
}

// Every pair of the rows' keys is ordered as their bytes are, and equal when they are.
void check_order(tally const& t) {
    for (auto const& [left, left_bytes] : t.keys) {
        for (auto const& [right, right_bytes] : t.keys) {
            BOOST_TEST((left <=> right) == order_of(left_bytes, right_bytes));
            BOOST_TEST((left == right) == (left_bytes == right_bytes));
        }
    }
}

int bip340() {
    auto const text = test::read_file(WEBCPP_TEST_BIPS "/bip-0340/test-vectors.csv");
    std::istringstream in(text);
    std::string line;
    std::getline(in, line);
    tally t;
    while (std::getline(in, line)) {
        line = without_cr(line);
        if (line.empty()) {
            continue;
        }
        auto const f = split(line);
        if (f.size() != 8) {
            fail("malformed row: " + line);
            continue;
        }
        check_row(f, t);
    }
    check_order(t);
    std::cout << "bip340: rows=" << t.rows << " true=" << t.accepted
              << " refused_keys=" << t.refused_keys
              << " refused_signatures=" << t.refused_signatures << '\n';
    BOOST_TEST_EQ(t.rows, 19);
    BOOST_TEST_EQ(t.accepted, 9);
    BOOST_TEST_EQ(t.refused_keys, 2);
    BOOST_TEST_EQ(t.refused_signatures, 8);
    BOOST_TEST_EQ(t.keys.size(), 17U);
    return t.rows;
}

// 31 and 33 bytes are no x-only key, whatever they hold.
void sizes() {
    std::array<std::uint8_t, 33> const generator_x =
        fixed<33>("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    auto const whole = secp::xonly_public_key::from_bytes(std::span(generator_x).subspan<1>());
    BOOST_TEST(whole.has_value());
    BOOST_TEST(secp::xonly_public_key::from_bytes(std::span(generator_x).subspan(1, 31)).error() ==
               crypto::error::invalid_public_key);
    BOOST_TEST(secp::xonly_public_key::from_bytes(generator_x).error() ==
               crypto::error::invalid_public_key);
    BOOST_TEST(secp::xonly_public_key::from_bytes(std::span<std::uint8_t const>()).error() ==
               crypto::error::invalid_public_key);
}

// BIP341's tweak of an internal key and a merkle root (empty, or 32 bytes).
std::array<std::uint8_t, 32> tap_tweak(std::span<std::uint8_t const, 32> internal_key,
                                       std::span<std::uint8_t const> merkle_root) {
    static constexpr std::array<unsigned char, 8> tag{'T', 'a', 'p', 'T', 'w', 'e', 'a', 'k'};
    bytes message(internal_key.begin(), internal_key.end());
    message.insert(message.end(), merkle_root.begin(), merkle_root.end());
    std::array<std::uint8_t, 32> tweak{};
    secp256k1_tagged_sha256(secp256k1_context_static, tweak.data(), tag.data(), tag.size(),
                            message.data(), message.size());
    return tweak;
}

// The seven scriptPubKey cases: tweak_add gives tweakedPubkey, which verify_tweak accepts with
// its parity and refuses with the other.
int bip341() {
    auto const doc = document("/bip-0341/wallet-test-vectors.json");
    if (doc.is_null()) {
        return 0;
    }
    int cases = 0;
    for (auto const& c : doc.at("scriptPubKey").as_array()) {
        ++cases;
        auto const internal_bytes = fixed<32>(str(c.at("given").at("internalPubkey")));
        auto const root_value = c.at("intermediary").at("merkleRoot");
        auto const root = root_value.is_null() ? bytes() : test::from_hex(str(root_value));
        auto const expected = fixed<32>(str(c.at("intermediary").at("tweakedPubkey")));
        auto const internal = secp::xonly_public_key::from_bytes(internal_bytes);
        if (!BOOST_TEST(internal.has_value())) {
            continue;
        }
        auto const tweak = tap_tweak(internal_bytes, root);
        auto const tweaked = internal->tweak_add(tweak);
        if (!BOOST_TEST(tweaked.has_value())) {
            continue;
        }
        if (tweaked->key.bytes() != expected) {
            fail("scriptPubKey " + std::to_string(cases) + ": output key differs");
        }
        BOOST_TEST(tweaked->parity == 0 || tweaked->parity == 1);
        BOOST_TEST(internal->verify_tweak(tweak, *tweaked).has_value());
        secp::tweaked_xonly_key const flipped{.key = tweaked->key, .parity = 1 - tweaked->parity};
        BOOST_TEST(internal->verify_tweak(tweak, flipped).error() ==
                   crypto::error::invalid_public_key);
        // A parity that is neither 0 nor 1 is no parity: refused, never an abort.
        secp::tweaked_xonly_key const no_parity{.key = tweaked->key, .parity = 2};
        BOOST_TEST(internal->verify_tweak(tweak, no_parity).error() ==
                   crypto::error::invalid_public_key);
        // Another key under the same tweak is not this one tweaked.
        secp::tweaked_xonly_key const other{.key = *internal, .parity = tweaked->parity};
        BOOST_TEST(internal->verify_tweak(tweak, other).error() ==
                   crypto::error::invalid_public_key);
    }
    std::cout << "bip341: scriptPubKey=" << cases << '\n';
    BOOST_TEST_EQ(cases, 7);
    return cases;
}

// A tweak not below the group order is refused; zero leaves the key as it is.
void tweak_refusals() {
    auto const key = secp::xonly_public_key::from_bytes(
        fixed<32>("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"));
    if (!BOOST_TEST(key.has_value())) {
        return;
    }
    std::array<std::uint8_t, 32> over{};
    over.fill(0xff);
    BOOST_TEST(key->tweak_add(over).error() == crypto::error::invalid_secret_key);
    std::array<std::uint8_t, 32> const zero{};
    auto const same = key->tweak_add(zero);
    BOOST_TEST(same.has_value() && same->key == *key && same->parity == 0);
    if (same) {
        BOOST_TEST(key->verify_tweak(over, *same).error() == crypto::error::invalid_public_key);
    }
}

// The first key pair, from the secret 1, 2, ..., whose public key has an odd y.
std::optional<secp::keypair> odd_keypair() {
    for (std::uint8_t last = 1; last != 0; ++last) {
        std::array<std::uint8_t, 32> secret{};
        secret.back() = last;
        auto made = secp::keypair::from_secret(secret);
        if (!BOOST_TEST(made.has_value())) {
            return std::nullopt;
        }
        if (made->public_key()->compressed()[0] == 0x03) {
            std::cout << "odd y: secret " << int{last} << '\n';
            return std::move(*made);
        }
    }
    return std::nullopt;
}

void key_pairs() {
    auto pair = odd_keypair();
    if (!BOOST_TEST(pair.has_value())) {
        return;
    }
    auto const xonly = pair->xonly_public_key();
    auto const parity = pair->xonly_parity();
    BOOST_TEST(xonly.has_value() && parity.has_value());
    BOOST_TEST(parity && *parity == 1);
    BOOST_TEST(xonly && *xonly == pair->public_key()->xonly());
    BOOST_TEST(xonly && xonly->bytes() == pair->public_key()->xonly().bytes());

    // An even y: the secret 1, the generator.
    std::array<std::uint8_t, 32> one{};
    one.back() = 1;
    auto const even = secp::keypair::from_secret(one);
    BOOST_TEST(even && even->xonly_parity().value() == 0);

    // NOLINTBEGIN(bugprone-use-after-move): a moved-from pair is what this case tests
    auto const moved = std::move(*pair);
    BOOST_TEST(pair->xonly_public_key().error() == crypto::error::invalid_state);
    BOOST_TEST(pair->xonly_parity().error() == crypto::error::invalid_state);
    // NOLINTEND(bugprone-use-after-move)
    BOOST_TEST(moved.xonly_public_key().has_value());
}

// BIP 327's valid key aggregations, through the typed key's bytes.
int key_aggregation() {
    auto const doc = document("/bip-0327/vectors/key_agg_vectors.json");
    if (doc.is_null()) {
        return 0;
    }
    auto const& keys = doc.at("pubkeys").as_array();
    int valid = 0;
    for (auto const& c : doc.at("valid_test_cases").as_array()) {
        std::vector<secp::public_key> signers;
        for (auto const& i : c.at("key_indices").as_array()) {
            auto const parsed = secp::public_key::from_bytes(
                test::from_hex(str(keys.at(static_cast<std::size_t>(i.as_int64())))));
            if (!BOOST_TEST(parsed.has_value())) {
                return valid;
            }
            signers.push_back(*parsed);
        }
        std::vector<std::byte> space(musig::workspace_size(signers.size()));
        auto const aggregate = musig::key_aggregate(signers, space);
        if (!BOOST_TEST(aggregate.has_value())) {
            continue;
        }
        secp::xonly_public_key const typed = aggregate->xonly_public_key();
        valid += static_cast<int>(BOOST_TEST(typed.bytes() == fixed<32>(str(c.at("expected")))));
    }
    std::cout << "key_agg: valid=" << valid << '\n';
    auto const& valid_cases = doc.at("valid_test_cases").as_array();
    BOOST_TEST_EQ(valid, static_cast<int>(valid_cases.size()));
    return valid;
}

}  // namespace

int main() {
    bip340();
    sizes();
    bip341();
    tweak_refusals();
    key_pairs();
    key_aggregation();
    return webcpp::test::exit_status(boost::report_errors());
}
