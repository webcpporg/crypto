// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The MSVC twin of test/messages/verify_member_p256_eddsa/verify_member_p256_eddsa.cpp: the same
// program does not compile on MSVC, whose text is not checked; clang checks it there.
//
// A P-256 public key's own verify given Ed25519's scheme stops at its verify with the scheme it
// has, and with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// clang-format on
#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/signing.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace crypto = webcpp::crypto;
    std::array<std::uint8_t, 32> scalar{};
    scalar.back() = 1;
    auto const key = crypto::curves::p256::keypair::from_secret(scalar);
    if (!key) {
        return 1;
    }
    auto const public_key = key->public_key();
    crypto::curves::p256::ecdsa_signature const signature{};
    std::array<std::uint8_t, 5> const message{'h', 'e', 'l', 'l', 'o'};
    return public_key &&
                   public_key->verify(crypto::signing_schemes::eddsa,
                                      crypto::verification_policies::canonical, signature, message)
               ? 0
               : 1;
}
