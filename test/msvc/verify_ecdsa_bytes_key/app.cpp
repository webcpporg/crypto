// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The MSVC twin of test/messages/verify_ecdsa_bytes_key/verify_ecdsa_bytes_key.cpp: the same
// program does not compile on MSVC, whose text is not checked; clang checks it there.
//
// ECDSA's verification given a public key as 33 bytes, not as a parsed key, stops at the
// catch-all verify, which says which key goes with which scheme, and with that error alone:
// bytes never decide between P-256 and secp256k1 under crypto::signing_schemes::ecdsa_sha256.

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
    crypto::curves::secp256k1::ecdsa_signature const signature{};
    std::array<std::uint8_t, 5> const message{'h', 'e', 'l', 'l', 'o'};
    return crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                          crypto::verification_policies::low_s_only, signature, message,
                          std::array<std::uint8_t, 33>{})
               ? 0
               : 1;
}
