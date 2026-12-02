// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// async_verify of crypto::signing_schemes::ecdsa_sha256 against a secp256k1 public key, an
// algorithm WebCrypto lacks, in the arity before the verification policies, stops with the message
// that names the keys async_verify takes, not with the policy, which would meet that refusal next,
// and with that error alone. On MSVC the compile fails; the text is checked on clang, in
// test/messages/async_verify_secp256k1_without_policy.
#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/signing.hpp>

#include <webcpp/asio/io_context.hpp>

#include <boost/system/error_code.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace crypto = webcpp::crypto;
    std::array<std::uint8_t, 32> const seed{1};
    std::array<std::uint8_t, 5> const message{'h', 'e', 'l', 'l', 'o'};
    auto const made = crypto::curves::secp256k1::keypair::from_secret(seed);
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
