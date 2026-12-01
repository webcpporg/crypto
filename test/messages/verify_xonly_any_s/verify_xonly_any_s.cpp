// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// crypto::signing_schemes::schnorr against an x-only key under a policy BIP340 does not take,
// any_s on the member and low_s_only on crypto::verify, stops with the message that names the one
// it takes, canonical, once for each call and with no other error: both reach check_policy's
// assertion for curves::secp256k1::xonly_public_key, though the key's own forms take canonical_t
// alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/signing.hpp:* 2 {{webcpp::crypto: verify: crypto::signing_schemes::schnorr takes crypto::verification_policies::canonical.}}
// clang-format on

#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/signing.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace crypto = webcpp::crypto;
    namespace secp256k1 = webcpp::crypto::curves::secp256k1;
    std::array<std::uint8_t, 32> const seed{1};
    std::array<std::uint8_t, 5> const message{'h', 'e', 'l', 'l', 'o'};
    auto const made = secp256k1::keypair::from_secret(seed);
    if (!made) {
        return 1;
    }
    auto const xonly_key = made->xonly_public_key();
    auto const signature = made->sign(crypto::signing_schemes::schnorr, message);
    if (!xonly_key || !signature) {
        return 1;
    }
    auto const member =
        xonly_key->verify(crypto::signing_schemes::schnorr, crypto::verification_policies::any_s,
                          *signature, message);
    auto const free_form =
        crypto::verify(crypto::signing_schemes::schnorr, crypto::verification_policies::low_s_only,
                       *signature, message, *xonly_key);
    return member && free_form ? 0 : 1;
}
