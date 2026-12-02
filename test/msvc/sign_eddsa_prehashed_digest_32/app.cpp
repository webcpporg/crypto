// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The MSVC twin of test/messages/sign_eddsa_prehashed_digest_32/sign_eddsa_prehashed_digest_32.cpp:
// the same program does not compile on MSVC, whose text is not checked; clang checks it there.
//
// An Ed25519 key pair asked to sign a 32-byte digest under crypto::signing_schemes::eddsa_prehashed
// stops at the input's check, which names SHA-512's 64 bytes, and with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// clang-format on
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/signing.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace crypto = webcpp::crypto;
    std::array<std::uint8_t, 32> const seed{};
    std::array<std::uint8_t, 32> const digest{};
    auto const key = crypto::curves::ed25519::keypair::from_secret(seed);
    return key && key->sign(crypto::signing_schemes::eddsa_prehashed,
                            crypto::signing_schemes::prehashed{digest})
               ? 0
               : 1;
}
