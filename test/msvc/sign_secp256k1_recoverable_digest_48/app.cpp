// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The MSVC twin of
// test/messages/sign_secp256k1_recoverable_digest_48/sign_secp256k1_recoverable_digest_48.cpp: the
// same program does not compile on MSVC, whose text is not checked; clang checks it there.
//
// A secp256k1 key pair asked to sign a 48-byte digest, SHA-384's size, with recoverable ECDSA over
// SHA-256 stops at the input's check, which names the recoverable scheme and the 32-byte digest it
// takes, and with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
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
    return key && key->sign(crypto::signing_schemes::ecdsa_sha256_recoverable,
                            crypto::signing_schemes::prehashed{std::array<std::uint8_t, 48>{}})
               ? 0
               : 1;
}
