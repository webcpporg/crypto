// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// crypto::verify asked to verify Ethereum's recoverable ECDSA against a secp256k1 public key, a
// scheme that has no verify (its signature gives its key to recover, design R18), stops at the
// catch-all, which names recover, and with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/signing.hpp:* {{webcpp::crypto: verify: this public key does not go with this scheme: crypto::signing_schemes::eddsa and crypto::signing_schemes::eddsa_prehashed take a curves::ed25519::public_key, crypto::signing_schemes::ecdsa_sha256 a curves::p256::basic_public_key or a curves::secp256k1::public_key, crypto::signing_schemes::schnorr a curves::secp256k1::public_key or a curves::secp256k1::xonly_public_key; a crypto::signing_schemes::ecdsa_sha256_recoverable or a crypto::signing_schemes::ecdsa_keccak256_recoverable signature gives its key to curves::secp256k1::recover.}}
// clang-format on
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/signing.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace crypto = webcpp::crypto;
    std::array<std::uint8_t, 32> secret_key{};
    secret_key.back() = 1;
    auto const key = crypto::curves::secp256k1::keypair::from_secret(secret_key);
    if (!key) {
        return 1;
    }
    auto const public_key = key->public_key();
    std::array<std::uint8_t, 32> const digest{};
    auto const signature = key->sign(crypto::signing_schemes::ecdsa_keccak256_recoverable,
                                     crypto::signing_schemes::prehashed{digest});
    return public_key && signature &&
                   crypto::verify(crypto::signing_schemes::ecdsa_keccak256_recoverable,
                                  crypto::verification_policies::low_s_only, *signature,
                                  crypto::signing_schemes::prehashed{digest}, *public_key)
               ? 0
               : 1;
}
