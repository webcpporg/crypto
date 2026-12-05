// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The single-use key authenticator's concept (design D13): authenticators::poly1305 is a
// single_use_key_authentication::single_use_key_authenticator, and neither a stream cipher nor an
// AEAD, and no object; no AEAD, secret box, stream cipher or webcpp::hash MAC is a
// single_use_key_authenticator. The static members and the free forms give the same tags and the
// same errors, and a generic function over the concept (the guide's snippet) runs it.

#include <webcpp/crypto/authenticators/poly1305.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/ciphers/aes.hpp>
#include <webcpp/crypto/ciphers/chacha20.hpp>
#include <webcpp/crypto/ciphers/chacha20_poly1305.hpp>
#include <webcpp/crypto/ciphers/gcm.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/secret_key_encryption/aead.hpp>
#include <webcpp/crypto/secret_key_encryption/secretbox.hpp>
#include <webcpp/crypto/single_use_key_authentication/authenticator.hpp>
#include <webcpp/crypto/unauthenticated_encryption/stream_cipher.hpp>
#include <webcpp/hash/config.hpp>
#include <webcpp/test/exit_status.hpp>

#include <boost/core/lightweight_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <type_traits>

namespace crypto = webcpp::crypto;
namespace hash = webcpp::hash;
namespace single_use_key_authentication = webcpp::crypto::single_use_key_authentication;

namespace {

using check = crypto::detail::concept_check_backend;
using poly1305 = crypto::authenticators::poly1305<>;

static_assert(single_use_key_authentication::single_use_key_authenticator<poly1305>);
static_assert(single_use_key_authentication::single_use_key_authenticator<
              crypto::authenticators::poly1305<check>>);
static_assert(!single_use_key_authentication::single_use_key_authenticator<
              crypto::ciphers::chacha20_poly1305<check>>);
static_assert(
    !single_use_key_authentication::single_use_key_authenticator<crypto::ciphers::chacha20<check>>);
static_assert(!single_use_key_authentication::single_use_key_authenticator<
              crypto::ciphers::gcm<crypto::ciphers::aes256<check>>>);
static_assert(!single_use_key_authentication::single_use_key_authenticator<
              crypto::secret_key_encryption::secretbox<check>>);
// HMAC-SHA-256 as webcpp::hash names it: the reusable key's MAC that the refusal points to.
static_assert(!single_use_key_authentication::single_use_key_authenticator<
              hash::macs::hmac<hash::digests::sha2_256>>);
static_assert(!crypto::unauthenticated_encryption::stream_cipher<poly1305>);
static_assert(!crypto::secret_key_encryption::aead::cipher<poly1305>);
static_assert(!std::is_default_constructible_v<poly1305>);

/**
 * Authenticates a message and verifies its tag through the concept alone: a generic program over
 * every single-use key authenticator.
 *
 * @tparam Authenticator A single-use key authenticator.
 * @param key_bytes A key derived for this message alone.
 * @return Whether the tag verified, and a tag with one bit flipped did not.
 */
// tag::generic[]
template <single_use_key_authentication::single_use_key_authenticator Authenticator>
bool authenticates_once(std::span<std::uint8_t const> key_bytes) {
    std::array<std::uint8_t, 5> const message{'h', 'e', 'l', 'l', 'o'};
    auto const tag = single_use_key_authentication::authenticate<Authenticator>(key_bytes, message);
    if (!tag) {
        return false;
    }
    auto forged = *tag;
    forged.data()[0] ^= 1U;
    return single_use_key_authentication::verify<Authenticator>(key_bytes, message, *tag) &&
           !single_use_key_authentication::verify<Authenticator>(key_bytes, message, forged);
}

// end::generic[]

/** The static members and the free forms give the same tags and the same errors. */
void forms_agree() {
    std::array<std::uint8_t, 32> key{};
    for (std::size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<std::uint8_t>((i * 13) + 1);
    }
    std::array<std::uint8_t, 150> message{};
    message.fill(0x5a);
    auto const member = poly1305::authenticate(key, message);
    auto const free = single_use_key_authentication::authenticate<poly1305>(key, message);
    if (!BOOST_TEST(member.has_value()) || !BOOST_TEST(free.has_value())) {
        return;
    }
    BOOST_TEST(*member == *free);
    std::array<std::uint8_t, 16> const zeroes{};
    BOOST_TEST(!std::ranges::equal(*member, zeroes));
    BOOST_TEST(poly1305::verify(key, message, *free).has_value());
    BOOST_TEST(single_use_key_authentication::verify<poly1305>(key, message, *member).has_value());
    auto const short_key = std::span(key).first(31);
    BOOST_TEST(poly1305::authenticate(short_key, message).error() ==
               single_use_key_authentication::authenticate<poly1305>(short_key, message).error());
    BOOST_TEST(poly1305::verify(key, message, zeroes).error() ==
               crypto::error::authentication_failed);
    BOOST_TEST(single_use_key_authentication::verify<poly1305>(key, message, zeroes).error() ==
               crypto::error::authentication_failed);
    BOOST_TEST(
        poly1305::verify(key, message, std::span(zeroes).first(15)).error() ==
        single_use_key_authentication::verify<poly1305>(key, message, std::span(zeroes).first(15))
            .error());
}

}  // namespace

int main() {
    std::array<std::uint8_t, 32> key{};
    key.fill(7);
    BOOST_TEST(authenticates_once<poly1305>(key));
    forms_agree();
    return webcpp::test::exit_status(boost::report_errors());
}
