// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// codecs::decode of 32 bytes in formats::raw(formats::xonly) into a secp256k1 public key stops at
// the pair's own reason for decoding (design D3, ruling F14), with the sentence that names the
// x-only key's type, and with that error alone; the same pair encodes
// (curves/secp256k1/formats.hpp).

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/formats.hpp:* {{webcpp::crypto: an x-only key decodes into curves::secp256k1::xonly_public_key}}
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
    std::array<std::uint8_t, 32> const x{};
    auto const decoded = codecs::decode<crypto::curves::secp256k1::public_key>(
        crypto::formats::raw(crypto::formats::xonly), x);
    return decoded ? 0 : 1;
}
