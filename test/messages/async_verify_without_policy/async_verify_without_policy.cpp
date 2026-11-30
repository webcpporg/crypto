// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// crypto::async_verify of crypto::signing_schemes::ecdsa_sha256 against a P-256 public key in the
// arity before the verification policies, async_verify(executor, scheme, signature, message,
// public_key, token), stops at the catch-all, whose message names the policies P-256's ECDSA
// takes, low_s_only or any_s, and with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/signing.hpp:* {{webcpp::crypto: verify takes a verification policy after the scheme: crypto::signing_schemes::ecdsa_sha256 on a P-256 key takes crypto::verification_policies::low_s_only or any_s.}}
// clang-format on

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/signing.hpp>

#include <webcpp/asio/io_context.hpp>

#include <boost/system/error_code.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace crypto = webcpp::crypto;
    std::array<std::uint8_t, 32> const scalar{1};
    std::array<std::uint8_t, 5> const message{'h', 'e', 'l', 'l', 'o'};
    auto const made = crypto::curves::p256::keypair::from_secret(scalar);
    if (!made) {
        return 1;
    }
    auto const public_key = made->public_key();
    auto const signature = made->sign(crypto::signing_schemes::ecdsa_sha256, message);
    if (!public_key || !signature) {
        return 1;
    }
    webcpp::asio::io_context context;
    crypto::async_verify(context.get_executor(), crypto::signing_schemes::ecdsa_sha256, *signature,
                         message, *public_key, [](boost::system::error_code) {});
    return 0;
}
