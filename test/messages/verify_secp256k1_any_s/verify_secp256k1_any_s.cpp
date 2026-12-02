// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// crypto::verify of crypto::signing_schemes::ecdsa_sha256 against a secp256k1 public key under
// crypto::verification_policies::any_s, a policy secp256k1's ECDSA does not take, stops with the
// message that names the one it takes, low_s_only, and with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/signing.hpp:* {{webcpp::crypto: verify: crypto::signing_schemes::ecdsa_sha256 on a secp256k1 key takes crypto::verification_policies::low_s_only.}}
// clang-format on

#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/signing.hpp>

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
    return crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                          crypto::verification_policies::any_s, *signature, message, *public_key)
               ? 0
               : 1;
}
