// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// codecs::encode of a BIP340 signature in formats::der stops at the pair's own reason (design D3),
// before the signature's list, with the sentence that says its 64 bytes are the signature, and with
// that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/formats.hpp:* {{webcpp::crypto: Ed25519 and BIP340 signatures have no DER form; their 64 bytes are the signature}}
// clang-format on
#include <webcpp/codecs.hpp>
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1/formats.hpp>
#include <webcpp/crypto/formats.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace codecs = webcpp::codecs;
    namespace crypto = webcpp::crypto;
    auto const encoded =
        codecs::encode(crypto::formats::der, crypto::curves::secp256k1::schnorr_signature{});
    return encoded ? 0 : 1;
}
