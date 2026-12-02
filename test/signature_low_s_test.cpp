// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Low S as members of the ECDSA signatures (design D10, R29): `is_low_s()` and `low_s()` of
// curves::p256::ecdsa_signature, curves::secp256k1::ecdsa_signature and
// curves::secp256k1::recoverable_signature. RFC 6979 A.2.5's high "sample" signature on P-256 and
// a secp256k1 signature of `sign` with its s replaced by n - s: `is_low_s()` false, `low_s()` the
// original, `is_low_s()` true after; a low signature's `low_s()` is itself; an r or an s of 0 or
// n is `invalid_signature` (a recoverable id above 3 too); a recoverable signature's `low_s()`
// flips its recovery id, and `recover` under `low_s_only` of the result gives the signer's key.
// P-256's members call no backend (the seam's recorder stays empty). An Ed25519 signature has no
// such member (test/messages/low_s_on_ed25519).

#include "support/timing_seam.hpp"

#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/hex.hpp"
#include "support/p256_data.hpp"
#include "support/secp256k1_data.hpp"

#include <boost/core/lightweight_test.hpp>
#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <ranges>
#include <span>
#include <type_traits>
#include <utility>
#include <vector>

namespace crypto = webcpp::crypto;
namespace p256 = webcpp::crypto::curves::p256;
namespace secp = webcpp::crypto::curves::secp256k1;
namespace test = webcpp::test;

namespace {

using bytes32 = std::array<std::uint8_t, 32>;

template <class Signature>
concept has_low_s = requires(Signature const& value) {
    value.is_low_s();
    value.low_s();
};

// An Ed25519 signature and a Schnorr one have no low S: the members' constraint is not satisfied.
static_assert(!has_low_s<webcpp::crypto::curves::ed25519::signature>);
static_assert(!has_low_s<secp::schnorr_signature>);
static_assert(has_low_s<p256::ecdsa_signature>);
static_assert(has_low_s<secp::ecdsa_signature>);
static_assert(has_low_s<secp::recoverable_signature>);
static_assert(
    std::is_same_v<decltype(std::declval<p256::ecdsa_signature const&>().is_low_s()), bool>);
static_assert(std::is_same_v<decltype(std::declval<secp::recoverable_signature const&>().low_s()),
                             boost::system::result<secp::recoverable_signature>>);

// secp256k1's group order n and (n - 1) / 2, SEC 2.
constexpr bytes32 secp_order =
    test::hex<32>("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
constexpr bytes32 secp_half_order =
    test::hex<32>("7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0");

/** Adds one to a big-endian number, which does not overflow in these tests. */
bytes32 plus_one(bytes32 value) {
    for (std::size_t index = value.size(); index-- > 0;) {
        if (++value[index] != 0) {
            break;
        }
    }
    return value;
}

/** A signature of the type from r and s, and the recovery id where the type has one. */
template <class Signature>
Signature made(bytes32 const& r_value, bytes32 const& s_value, std::uint8_t recovery_id = 0) {
    std::array<std::uint8_t, Signature::size> wire_bytes{};
    std::ranges::copy(r_value, wire_bytes.begin());
    std::ranges::copy(s_value, wire_bytes.begin() + 32);
    if constexpr (Signature::size == 65) {
        wire_bytes[64] = recovery_id;
    }
    auto const signature = Signature::from_bytes(wire_bytes);
    BOOST_TEST(signature.has_value());
    return signature ? *signature : Signature{};
}

constexpr bytes32 one = [] {
    bytes32 value{};
    value.back() = 1;
    return value;
}();
constexpr bytes32 zero{};
constexpr bytes32 all_ones = [] {
    bytes32 value{};
    value.fill(0xff);
    return value;
}();

/**
 * The boundaries of one curve: s at (n - 1) / 2 is low and one above it is not; r and s of 0, of
 * n, of n + 1 and of all ones are out of range, so that `is_low_s()` is false and `low_s()` is
 * `invalid_signature` (a check of `!= n` in place of `< n` fails here).
 */
template <class Signature>
void boundaries(bytes32 const& order, bytes32 const& half_order) {
    BOOST_TEST(made<Signature>(one, one).is_low_s());
    BOOST_TEST(made<Signature>(one, half_order).is_low_s());
    BOOST_TEST(!made<Signature>(one, plus_one(half_order)).is_low_s());
    auto const above_half = made<Signature>(one, plus_one(half_order)).low_s();
    if (BOOST_TEST(above_half.has_value())) {
        // n - ((n - 1) / 2 + 1) = (n - 1) / 2: the other side of the boundary.
        BOOST_TEST(above_half->is_low_s());
        // The recovery id of a recoverable signature is the one flipped with s.
        BOOST_TEST(
            std::ranges::equal(made<Signature>(one, half_order).bytes() | std::views::take(64),
                               above_half->bytes() | std::views::take(64)));
    }
    auto const lowest = made<Signature>(one, one).low_s();
    BOOST_TEST(lowest.has_value() && *lowest == made<Signature>(one, one));
    for (auto const& bad : {
             made<Signature>(zero, one),
             made<Signature>(one, zero),
             made<Signature>(order, one),
             made<Signature>(one, order),
             made<Signature>(zero, zero),
             made<Signature>(order, order),
             made<Signature>(plus_one(order), one),
             made<Signature>(one, plus_one(order)),
             made<Signature>(all_ones, one),
             made<Signature>(one, all_ones),
         }) {
        BOOST_TEST(!bad.is_low_s());
        BOOST_TEST(bad.low_s().error() == crypto::error::invalid_signature);
    }
}

/** P-256: RFC 6979 A.2.5's high "sample", its low form, and "test", which is low. */
void p256_members() {
    auto const sample = p256::ecdsa_signature::from_bytes(test::p256::rfc6979_sample);
    auto const sample_low = p256::ecdsa_signature::from_bytes(test::p256::rfc6979_sample_low_s);
    auto const low = p256::ecdsa_signature::from_bytes(test::p256::rfc6979_test);
    if (!BOOST_TEST(sample.has_value()) || !BOOST_TEST(sample_low.has_value()) ||
        !BOOST_TEST(low.has_value())) {
        return;
    }
    // The members call no backend, and hold no guard of crypto's.
    test::uncovered("p256::ecdsa_signature::is_low_s of a high signature",
                    [&] { BOOST_TEST(!sample->is_low_s()); });
    test::uncovered("p256::ecdsa_signature::low_s of a high signature", [&] {
        auto const lowered = sample->low_s();
        BOOST_TEST(lowered.has_value() && *lowered == *sample_low);
    });
    test::uncovered("p256::ecdsa_signature::low_s of an out-of-range signature", [&] {
        BOOST_TEST(made<p256::ecdsa_signature>(zero, one).low_s().error() ==
                   crypto::error::invalid_signature);
    });
    BOOST_TEST(sample_low->is_low_s());
    BOOST_TEST(low->is_low_s());
    auto const unchanged = low->low_s();
    BOOST_TEST(unchanged.has_value() && *unchanged == *low);
    auto const again = sample_low->low_s();
    BOOST_TEST(again.has_value() && *again == *sample_low);
    // low_s() is idempotent, and its result is low.
    auto const lowered = sample->low_s();
    if (BOOST_TEST(lowered.has_value())) {
        BOOST_TEST(lowered->is_low_s());
        BOOST_TEST(lowered->low_s().value() == *lowered);
    }
    boundaries<p256::ecdsa_signature>(test::p256::order, test::p256::half_order);
}

/** secp256k1's key pair, which signs. */
boost::system::result<secp::keypair> signer() {
    bytes32 secret{};
    for (std::size_t index = 0; index < secret.size(); ++index) {
        secret[index] = static_cast<std::uint8_t>(index + 0x21);
    }
    return secp::keypair::from_secret(secret);
}

constexpr bytes32 digest = [] {
    bytes32 value{};
    value.fill(0x5e);
    return value;
}();

/** secp256k1's ECDSA signature: sign's, its high twin, and the members between them. */
void secp256k1_ecdsa_members() {
    auto const key_pair = signer();
    if (!BOOST_TEST(key_pair.has_value())) {
        return;
    }
    auto const original = key_pair->sign(crypto::signing_schemes::ecdsa_sha256,
                                         crypto::signing_schemes::prehashed{digest});
    if (!BOOST_TEST(original.has_value())) {
        return;
    }
    auto const high = secp::ecdsa_signature::from_bytes(test::negate_s(original->bytes()));
    if (!BOOST_TEST(high.has_value())) {
        return;
    }
    BOOST_TEST(original->is_low_s());
    BOOST_TEST(!high->is_low_s());
    auto const lowered = high->low_s();
    BOOST_TEST(lowered.has_value() && *lowered == *original);
    BOOST_TEST(lowered.has_value() && lowered->is_low_s());
    auto const unchanged = original->low_s();
    BOOST_TEST(unchanged.has_value() && *unchanged == *original);
    boundaries<secp::ecdsa_signature>(secp_order, secp_half_order);
}

/** The recovery ids: above 3 refused by both members, and a high s flips the id's bit 0. */
void recovery_ids() {
    // The id above 3 is refused by both members, with a low s.
    for (unsigned const id : {4U, 5U, 255U}) {
        auto const bad = made<secp::recoverable_signature>(one, one, static_cast<std::uint8_t>(id));
        BOOST_TEST(!bad.is_low_s());
        BOOST_TEST(bad.low_s().error() == crypto::error::invalid_signature);
    }
    for (unsigned const id : {0U, 1U, 2U, 3U}) {
        auto const fine =
            made<secp::recoverable_signature>(one, one, static_cast<std::uint8_t>(id));
        BOOST_TEST(fine.is_low_s());
        BOOST_TEST(fine.low_s().value() == fine);
        // A high s with id 2 or 3 flips to 3 or 2.
        auto const high_s = made<secp::recoverable_signature>(one, plus_one(secp_half_order),
                                                              static_cast<std::uint8_t>(id));
        auto const flipped = high_s.low_s();
        BOOST_TEST(flipped.has_value() && flipped->recovery_id() == (id ^ 1U));
    }
}

/** secp256k1's recoverable signature: low_s() flips the id with s, and the signer is recovered. */
void secp256k1_recoverable_members() {
    auto const key_pair = signer();
    if (!BOOST_TEST(key_pair.has_value())) {
        return;
    }
    auto const signer_key = key_pair->public_key();
    auto const original = key_pair->sign(crypto::signing_schemes::ecdsa_sha256_recoverable,
                                         crypto::signing_schemes::prehashed{digest});
    if (!BOOST_TEST(signer_key.has_value()) || !BOOST_TEST(original.has_value())) {
        return;
    }
    auto high_bytes = original->bytes();
    auto const negated = test::negate_s(std::span(high_bytes).first<64>());
    std::ranges::copy(negated, high_bytes.begin());
    high_bytes[64] ^= 1U;
    auto const high = secp::recoverable_signature::from_bytes(high_bytes);
    if (!BOOST_TEST(high.has_value())) {
        return;
    }
    BOOST_TEST(original->is_low_s());
    BOOST_TEST(!high->is_low_s());
    auto const refused = secp::recover(crypto::signing_schemes::ecdsa_sha256_recoverable,
                                       crypto::verification_policies::low_s_only, *high,
                                       crypto::signing_schemes::prehashed{digest});
    BOOST_TEST(refused.has_error() && refused.error() == crypto::error::invalid_signature);
    auto const lowered = high->low_s();
    if (BOOST_TEST(lowered.has_value())) {
        // The high form's id with bit 0 flipped is the original's, and so is every other byte.
        BOOST_TEST(*lowered == *original);
        BOOST_TEST(lowered->is_low_s());
        auto const recovered = secp::recover(crypto::signing_schemes::ecdsa_sha256_recoverable,
                                             crypto::verification_policies::low_s_only, *lowered,
                                             crypto::signing_schemes::prehashed{digest});
        BOOST_TEST(recovered.has_value() && *recovered == *signer_key);
    }
    auto const unchanged = original->low_s();
    BOOST_TEST(unchanged.has_value() && *unchanged == *original);
    boundaries<secp::recoverable_signature>(secp_order, secp_half_order);
    recovery_ids();
}

}  // namespace

int main() {
    p256_members();
    secp256k1_ecdsa_members();
    secp256k1_recoverable_members();
    return webcpp::test::exit_status(boost::report_errors());
}
