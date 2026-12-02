// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The MSVC twin of test/messages/verify_eddsa_bytes_key/verify_eddsa_bytes_key.cpp: the same
// program does not compile on MSVC, whose text is not checked; clang checks it there.
//
// Ed25519's verification given the public key as its 32 bytes, not as a
// curves::ed25519::public_key, stops at the catch-all verify, which says which key goes with
// which scheme, and with that error alone (design R17): as every ECDSA key, Ed25519's is typed.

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
    crypto::curves::ed25519::signature const signature{};
    std::array<std::uint8_t, 5> const message{'h', 'e', 'l', 'l', 'o'};
    return crypto::verify(crypto::signing_schemes::eddsa, crypto::verification_policies::canonical,
                          signature, message, std::array<std::uint8_t, 32>{})
               ? 0
               : 1;
}
