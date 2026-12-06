// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// P-256's sign and verify of a message on a backend whose engine has the message form alone
// (test/backends/message_only.hpp, the form WebCrypto's ECDSA has): the message reaches the
// engine's sign_message and verify_message whole, not its SHA-256, the signature comes back low S,
// and the policy is checked before the engine (backend-concepts design D9, review 3.2's I1). The
// calls ask the predicate by which supports_v counts a message signed on either form, which the
// static_asserts below check of the helpers; the stand-in is outside the table, so supports_v
// itself is not asked. Prehashed input refuses on such a backend (message test
// p256_prehashed_message_only), and can_sign and can_verify say so.

#include "backends/message_only.hpp"

#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/keypair.hpp>
#include <webcpp/crypto/signing.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>

namespace {

namespace crypto = webcpp::crypto;
using webcpp::test::message_only_backend::message_only;
using p256_keypair = crypto::curves::p256::basic_keypair<message_only>;
using p256_public_key = crypto::curves::p256::basic_public_key<message_only>;
using engine = crypto::detail::p_curve_engine<crypto::families::p256, message_only>;

// The forms the backend has: the message's alone, both ways.
static_assert(crypto::detail::backend::p256_ecdsa_message_signing<engine> &&
              !crypto::detail::backend::p256_ecdsa_signing<engine>);
static_assert(crypto::detail::backend::p256_ecdsa_message_verifying<engine> &&
              !crypto::detail::backend::p256_ecdsa_verifying<engine>);
static_assert(crypto::detail::p256_signing_checked<engine, false>() &&
              crypto::detail::p256_verifying_checked<engine, false>());

// can_sign and can_verify agree with sign and verify (final review M4): a message, yes; a digest,
// which needs the digest form the backend lacks, no, as sign and verify refuse it.
using message_view = std::span<std::uint8_t const>;
using digest_marker = crypto::signing_schemes::prehashed<32>;
static_assert(
    crypto::can_sign<p256_keypair, crypto::signing_schemes::ecdsa_sha256_t, message_view>);
static_assert(
    !crypto::can_sign<p256_keypair, crypto::signing_schemes::ecdsa_sha256_t, digest_marker>);
static_assert(crypto::can_verify<
              crypto::signing_schemes::ecdsa_sha256_t, crypto::verification_policies::low_s_only_t,
              crypto::curves::p256::ecdsa_signature, message_view, p256_public_key>);
static_assert(!crypto::can_verify<
              crypto::signing_schemes::ecdsa_sha256_t, crypto::verification_policies::low_s_only_t,
              crypto::curves::p256::ecdsa_signature, digest_marker, p256_public_key>);

// The query stays a query where no backend's header specialises P-256's engine (final re-review
// N1): on a backend without P-256 (libsodium) and on the default key pair, whose backend's header
// this test does not include, the primary engine is taken at its word and nothing stops the build;
// the key pair's own sign is what refuses it.
using sodium_keypair = crypto::curves::p256::basic_keypair<crypto::backends::sodium>;
using sodium_public_key = crypto::curves::p256::basic_public_key<crypto::backends::sodium>;
static_assert(
    crypto::can_sign<sodium_keypair, crypto::signing_schemes::ecdsa_sha256_t, digest_marker>);
static_assert(crypto::can_verify<
              crypto::signing_schemes::ecdsa_sha256_t, crypto::verification_policies::low_s_only_t,
              crypto::curves::p256::ecdsa_signature, digest_marker, sodium_public_key>);
static_assert(crypto::can_sign<crypto::curves::p256::keypair,
                               crypto::signing_schemes::ecdsa_sha256_t, digest_marker>);
static_assert(
    crypto::can_verify<
        crypto::signing_schemes::ecdsa_sha256_t, crypto::verification_policies::low_s_only_t,
        crypto::curves::p256::ecdsa_signature, digest_marker, crypto::curves::p256::public_key>);

/** A message whose SHA-256 is 32 bytes, so a signature of the digest would carry 32 in r. */
constexpr std::array<std::uint8_t, 5> message{'h', 'e', 'l', 'l', 'o'};

/** The signature the engine makes of `message`, made low S: r the message's size, S 1. */
std::array<std::uint8_t, 64> low_signature_bytes() {
    std::array<std::uint8_t, 64> expected{};
    expected[31] = static_cast<std::uint8_t>(message.size());
    expected[63] = 1;
    return expected;
}

/** The message's signature, by `crypto::sign` and by the key pair's member. */
void signs_the_message(p256_keypair const& key_pair) {
    auto const by_function = crypto::sign(key_pair, crypto::signing_schemes::ecdsa_sha256,
                                          std::span<std::uint8_t const>(message));
    BOOST_TEST(by_function.has_value());
    auto const by_member = key_pair.sign(crypto::signing_schemes::ecdsa_sha256,
                                         std::span<std::uint8_t const>(message));
    BOOST_TEST(by_member.has_value());
    if (by_function && by_member) {
        auto const expected = low_signature_bytes();
        BOOST_TEST(std::ranges::equal(by_function->bytes(), expected));
        BOOST_TEST(std::ranges::equal(by_member->bytes(), expected));
    }
}

/** The signature verifies under both policies, by `crypto::verify` and by the key's member. */
void verifies_the_message(p256_keypair const& key_pair, p256_public_key const& public_key) {
    auto const signature = crypto::sign(key_pair, crypto::signing_schemes::ecdsa_sha256,
                                        std::span<std::uint8_t const>(message));
    if (!BOOST_TEST(signature.has_value())) {
        return;
    }
    BOOST_TEST(crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                              crypto::verification_policies::low_s_only, *signature,
                              std::span<std::uint8_t const>(message), public_key)
                   .has_value());
    BOOST_TEST(public_key
                   .verify(crypto::signing_schemes::ecdsa_sha256,
                           crypto::verification_policies::any_s, *signature,
                           std::span<std::uint8_t const>(message))
                   .has_value());

    // Another message: the engine's verdict, invalid_signature.
    std::array<std::uint8_t, 4> const other{'h', 'e', 'l', 'p'};
    auto const refused =
        crypto::verify(crypto::signing_schemes::ecdsa_sha256, crypto::verification_policies::any_s,
                       *signature, std::span<std::uint8_t const>(other), public_key);
    BOOST_TEST(!refused.has_value());
    if (!refused) {
        BOOST_TEST(refused.error() == boost::system::error_code(crypto::error::invalid_signature));
    }
}

/**
 * A high S is refused under low_s_only before the engine, which is never called, and reaches it
 * under any_s.
 */
void refuses_high_s_before_the_engine(p256_public_key const& public_key) {
    auto high_bytes = low_signature_bytes();
    std::ranges::copy(webcpp::test::message_only_backend::order_less_one,
                      std::span(high_bytes).last<32>().begin());
    auto const high_signature = crypto::curves::p256::ecdsa_signature::from_bytes(high_bytes);
    if (!BOOST_TEST(high_signature.has_value())) {
        return;
    }
    auto& engine_calls = webcpp::test::message_only_backend::verify_message_calls();
    engine_calls = 0;
    auto const refused = crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                                        crypto::verification_policies::low_s_only, *high_signature,
                                        std::span<std::uint8_t const>(message), public_key);
    BOOST_TEST(!refused.has_value());
    BOOST_TEST_EQ(engine_calls, 0U);

    // Under any_s the same signature reaches the engine, which refuses its S.
    auto const by_engine =
        crypto::verify(crypto::signing_schemes::ecdsa_sha256, crypto::verification_policies::any_s,
                       *high_signature, std::span<std::uint8_t const>(message), public_key);
    BOOST_TEST(!by_engine.has_value());
    BOOST_TEST_EQ(engine_calls, 1U);
}

}  // namespace

int main() {
    auto const key_pair = p256_keypair::generate();
    if (!BOOST_TEST(key_pair.has_value())) {
        return boost::report_errors();
    }
    auto const public_key = key_pair->public_key();
    if (!BOOST_TEST(public_key.has_value())) {
        return boost::report_errors();
    }
    signs_the_message(*key_pair);
    verifies_the_message(*key_pair, *public_key);
    refuses_high_s_before_the_engine(*public_key);
    return boost::report_errors();
}
