// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The stream cipher's concept (design D3): ciphers::chacha20 is an
// unauthenticated_encryption::stream_cipher and neither an AEAD nor an authenticated box; no AEAD,
// secret box or block cipher is a stream_cipher. crypto::from_key and the static from_key make
// objects whose member apply_keystream and the free unauthenticated_encryption::apply_keystream
// give the same bytes, and a generic function over the concept (the guide's snippet) runs it.

#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/ciphers/aes.hpp>
#include <webcpp/crypto/ciphers/chacha20.hpp>
#include <webcpp/crypto/ciphers/chacha20_poly1305.hpp>
#include <webcpp/crypto/ciphers/gcm.hpp>
#include <webcpp/crypto/factories.hpp>
#include <webcpp/crypto/secret_key_encryption/aead.hpp>
#include <webcpp/crypto/secret_key_encryption/authenticated_box.hpp>
#include <webcpp/crypto/secret_key_encryption/secretbox.hpp>
#include <webcpp/crypto/unauthenticated_encryption/stream_cipher.hpp>
#include <webcpp/test/exit_status.hpp>

#include <boost/core/lightweight_test.hpp>

#include <array>
#include <cstdint>

namespace crypto = webcpp::crypto;
namespace unauthenticated_encryption = webcpp::crypto::unauthenticated_encryption;
namespace secret_key_encryption = webcpp::crypto::secret_key_encryption;

namespace {

using check = crypto::detail::concept_check_backend;
using chacha20 = crypto::ciphers::chacha20<>;

static_assert(unauthenticated_encryption::stream_cipher<chacha20>);
static_assert(unauthenticated_encryption::stream_cipher<crypto::ciphers::chacha20<check>>);
static_assert(!secret_key_encryption::aead::cipher<chacha20>);
static_assert(!secret_key_encryption::authenticated_box<chacha20>);
static_assert(
    !unauthenticated_encryption::stream_cipher<crypto::ciphers::chacha20_poly1305<check>>);
static_assert(!unauthenticated_encryption::stream_cipher<
              crypto::ciphers::gcm<crypto::ciphers::aes256<check>>>);
static_assert(!unauthenticated_encryption::stream_cipher<crypto::ciphers::aes256<check>>);
static_assert(!unauthenticated_encryption::stream_cipher<secret_key_encryption::secretbox<check>>);

/**
 * Encrypts and decrypts through the concept alone: a generic program over every stream cipher.
 *
 * @tparam Cipher A stream cipher.
 * @return Whether the message came back, and changed in between.
 */
// tag::generic[]
template <unauthenticated_encryption::stream_cipher Cipher>
bool round_trip_stream() {
    std::array<std::uint8_t, Cipher::key_size> key{};
    key.fill(7);
    std::array<std::uint8_t, Cipher::nonce_size> const nonce{1};
    auto made = Cipher::from_key(key);
    if (!made) {
        return false;
    }
    std::array<std::uint8_t, 5> data{'h', 'e', 'l', 'l', 'o'};
    auto const original = data;
    typename Cipher::counter_type const initial_counter = 1;
    if (!unauthenticated_encryption::apply_keystream(*made, nonce, data, initial_counter) ||
        data == original) {
        return false;
    }
    return unauthenticated_encryption::apply_keystream(*made, nonce, data, initial_counter) &&
           data == original;
}

// end::generic[]

/** crypto::from_key and the member make objects whose member and free form agree. */
void forms_agree() {
    std::array<std::uint8_t, 32> key{};
    key.fill(5);
    std::array<std::uint8_t, 12> const nonce{9};
    auto from_factory = crypto::from_key<chacha20>(key);
    auto from_member = chacha20::from_key(key);
    if (!BOOST_TEST(from_factory.has_value()) || !BOOST_TEST(from_member.has_value())) {
        return;
    }
    std::array<std::uint8_t, 150> member_data{};
    std::array<std::uint8_t, 150> free_data{};
    BOOST_TEST(from_member->apply_keystream(nonce, member_data, 3).has_value());
    BOOST_TEST(unauthenticated_encryption::apply_keystream(*from_factory, nonce, free_data, 3)
                   .has_value());
    BOOST_TEST(member_data == free_data);
    std::array<std::uint8_t, 150> const zeroes{};
    BOOST_TEST(member_data != zeroes);
}

}  // namespace

int main() {
    BOOST_TEST(round_trip_stream<chacha20>());
    forms_agree();
    return webcpp::test::exit_status(boost::report_errors());
}
