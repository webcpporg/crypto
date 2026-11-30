// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The scheme tags and prehashed are in crypto::signing_schemes (design D1): each of the six tags is
// a scheme of the library's one list, is made by naming it and from no braces, and a P-256 key
// pair signs a digest under the marker as it signs the message that digest hashes. The old names
// in crypto itself are gone, with no alias: test/messages/scheme_in_crypto_namespace stops a
// program that names one.

#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/hash/digest.hpp>
#include <webcpp/test/exit_status.hpp>

#include <boost/core/lightweight_test.hpp>

#include <array>
#include <cstdint>
#include <span>
#include <type_traits>

namespace crypto = webcpp::crypto;
namespace signing_schemes = webcpp::crypto::signing_schemes;

namespace probes {

// A function that takes a tag by value, declared only: the probe below never evaluates a call. It
// is in a named namespace, as the unused-template check reads an unnamed one as the file's alone.
template <class Tag>
void take_tag(Tag);

// Whether `{}` makes a `Tag` where one is expected: it does not for a tag whose default
// constructor is explicit.
template <class Tag>
concept from_braces = requires { take_tag<Tag>({}); };

}  // namespace probes

namespace {

using probes::from_braces;

static_assert(crypto::detail::is_scheme_v<signing_schemes::eddsa_t>);
static_assert(crypto::detail::is_scheme_v<signing_schemes::eddsa_prehashed_t>);
static_assert(crypto::detail::is_scheme_v<signing_schemes::ecdsa_sha256_t>);
static_assert(crypto::detail::is_scheme_v<signing_schemes::ecdsa_sha256_recoverable_t>);
static_assert(crypto::detail::is_scheme_v<signing_schemes::ecdsa_keccak256_recoverable_t>);
static_assert(crypto::detail::is_scheme_v<signing_schemes::schnorr_t>);

static_assert(std::is_default_constructible_v<signing_schemes::eddsa_t>);
static_assert(std::is_default_constructible_v<signing_schemes::eddsa_prehashed_t>);
static_assert(std::is_default_constructible_v<signing_schemes::ecdsa_sha256_t>);
static_assert(std::is_default_constructible_v<signing_schemes::ecdsa_sha256_recoverable_t>);
static_assert(std::is_default_constructible_v<signing_schemes::ecdsa_keccak256_recoverable_t>);
static_assert(std::is_default_constructible_v<signing_schemes::schnorr_t>);

static_assert(!from_braces<signing_schemes::eddsa_t>);
static_assert(!from_braces<signing_schemes::eddsa_prehashed_t>);
static_assert(!from_braces<signing_schemes::ecdsa_sha256_t>);
static_assert(!from_braces<signing_schemes::ecdsa_sha256_recoverable_t>);
static_assert(!from_braces<signing_schemes::ecdsa_keccak256_recoverable_t>);
static_assert(!from_braces<signing_schemes::schnorr_t>);

static_assert(std::is_same_v<decltype(signing_schemes::eddsa), signing_schemes::eddsa_t const>);
static_assert(std::is_same_v<decltype(signing_schemes::schnorr), signing_schemes::schnorr_t const>);

// A P-256 key pair signs a digest under the marker as it signs the message that digest hashes.
void prehashed_equals_message() {
    std::array<std::uint8_t, 32> scalar{};
    scalar.back() = 1;
    auto const key = crypto::curves::p256::keypair::from_secret(scalar);
    if (!BOOST_TEST(key.has_value())) {
        return;
    }
    std::array<std::uint8_t, 5> const message{'h', 'e', 'l', 'l', 'o'};
    std::array<std::uint8_t, 32> digest{};
    BOOST_TEST(webcpp::hash::digest_of<webcpp::hash::digests::sha2_256>(digest, std::span(message))
                   .has_value());
    auto const of_message = key->sign(signing_schemes::ecdsa_sha256, message);
    auto const of_digest =
        key->sign(signing_schemes::ecdsa_sha256, signing_schemes::prehashed{digest});
    if (BOOST_TEST(of_message.has_value()) && BOOST_TEST(of_digest.has_value())) {
        BOOST_TEST(of_message->bytes() == of_digest->bytes());
    }
    auto const free_form = crypto::sign(*key, signing_schemes::ecdsa_sha256, message);
    if (BOOST_TEST(free_form.has_value()) && BOOST_TEST(of_message.has_value())) {
        BOOST_TEST(free_form->bytes() == of_message->bytes());
    }
}

}  // namespace

int main() {
    prehashed_equals_message();
    return webcpp::test::exit_status(boost::report_errors());
}
