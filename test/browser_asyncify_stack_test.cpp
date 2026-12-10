// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Asyncify's stack under the browser's synchronous calls (design D15; the lane asyncify): each
// call below suspends main's stack while WebCrypto answers, and the deepest unwind it makes,
// read from Asyncify's own data as asio's asyncify_stack test reads it, must leave half of the
// stack Asyncify saves it in to the program's frames: P-256's sign, AES-256-GCM's seal and HPKE's
// begin_sending on the browser. Built in debug and release, exceptions on and off; each path
// prints its bytes.

#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/ciphers/aes.hpp>
#include <webcpp/crypto/ciphers/gcm.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/test/asyncify_watch.hpp>
#include <webcpp/test/exit_status.hpp>

#include <boost/core/lightweight_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>

namespace {

namespace crypto = webcpp::crypto;
namespace hpke = crypto::public_key_encryption::hpke;
using crypto::backends::browser;
using webcpp::test::measure;
using webcpp::test::unwinds;

/** HPKE's suite wholly on the browser: X25519 with AES-128-GCM. */
using suite = hpke::suite<hpke::key_encapsulation::x25519_hkdf_sha256,
                          hpke::key_derivation::hkdf_sha256, hpke::cipher::aes128_gcm, browser>;

/** The half of Asyncify's 8192-byte stack a synchronous browser call may use, at most. */
constexpr std::size_t half_of_the_stack = 4096;

/** Measures one path and checks it against half of 8192 bytes, whatever the program links. */
template <class Call>
void measured(char const* path, Call call) {
    measure(path, call, false);
    BOOST_TEST_LE(unwinds::deepest(), half_of_the_stack);
}

void every_synchronous_call_leaves_half_the_stack() {
    std::array<std::uint8_t, 5> const message{'h', 'e', 'l', 'l', 'o'};
    auto const key_pair = crypto::curves::p256::basic_keypair<browser>::generate();
    if (!BOOST_TEST(key_pair.has_value())) {
        return;
    }
    measured("P-256's sign", [&] {
        BOOST_TEST(key_pair->sign(crypto::signing_schemes::ecdsa_sha256, message).has_value());
    });
    std::array<std::uint8_t, 32> key{};
    key.fill(0x42);
    auto cipher = crypto::ciphers::gcm<crypto::ciphers::aes256<browser>>::from_key(key);
    if (!BOOST_TEST(cipher.has_value())) {
        return;
    }
    measured("AES-256-GCM's seal", [&] {
        std::array<std::uint8_t, 12> const nonce{1};
        std::array<std::uint8_t, 5> data = message;
        BOOST_TEST(cipher->seal(nonce, {}, data).has_value());
    });
    auto const recipient = suite::recipient_keypair_type::generate();
    auto const recipient_key = recipient ? recipient->public_key() : recipient.error();
    if (!BOOST_TEST(recipient_key.has_value())) {
        return;
    }
    measured("HPKE's begin_sending", [&] {
        std::array<std::uint8_t, 4> const info{'i', 'n', 'f', 'o'};
        BOOST_TEST(suite::begin_sending(*recipient_key, info).has_value());
    });
}

}  // namespace

int main() {
    test_watch_unwinds();
    every_synchronous_call_leaves_half_the_stack();
    return webcpp::test::exit_status(boost::report_errors());
}
