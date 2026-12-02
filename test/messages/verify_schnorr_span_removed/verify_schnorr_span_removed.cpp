// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// crypto::verify of crypto::signing_schemes::schnorr over a 32-byte span is removed (design D12,
// R30): verification is typed, so 32 bytes are made into a curves::secp256k1::xonly_public_key by
// its from_bytes first. The span names no overload of secp256k1's: the call stops at the
// catch-all verify, which names the keys schnorr takes, and with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/signing.hpp:* {{webcpp::crypto: verify: this public key does not go with this scheme: crypto::signing_schemes::eddsa and crypto::signing_schemes::eddsa_prehashed take a curves::ed25519::public_key, crypto::signing_schemes::ecdsa_sha256 a curves::p256::basic_public_key or a curves::secp256k1::public_key, crypto::signing_schemes::schnorr a curves::secp256k1::public_key or a curves::secp256k1::xonly_public_key; a crypto::signing_schemes::ecdsa_sha256_recoverable or a crypto::signing_schemes::ecdsa_keccak256_recoverable signature gives its key to curves::secp256k1::recover.}}
// clang-format on
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/signing.hpp>

#include <array>
#include <cstdint>
#include <span>

int main() {
    namespace crypto = webcpp::crypto;
    crypto::curves::secp256k1::schnorr_signature const signature{};
    std::array<std::uint8_t, 5> const message{'h', 'e', 'l', 'l', 'o'};
    std::array<std::uint8_t, 32> const xonly_bytes{};
    return crypto::verify(crypto::signing_schemes::schnorr,
                          crypto::verification_policies::canonical, signature, message,
                          std::span<std::uint8_t const, 32>(xonly_bytes))
               ? 0
               : 1;
}
