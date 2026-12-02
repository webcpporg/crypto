// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The MSVC twin of test/messages/verify_member_ed25519_ecdsa/verify_member_ed25519_ecdsa.cpp: the
// same program does not compile on MSVC, whose text is not checked; clang checks it there.
//
// An Ed25519 public key's own verify given ECDSA's scheme stops at its verify with the schemes
// it has, and with that error alone.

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
    auto const public_key =
        crypto::curves::ed25519::public_key::from_bytes(std::array<std::uint8_t, 32>{});
    crypto::curves::ed25519::signature const signature{};
    std::array<std::uint8_t, 5> const message{'h', 'e', 'l', 'l', 'o'};
    return public_key &&
                   public_key->verify(crypto::signing_schemes::ecdsa_sha256,
                                      crypto::verification_policies::low_s_only, signature, message)
               ? 0
               : 1;
}
