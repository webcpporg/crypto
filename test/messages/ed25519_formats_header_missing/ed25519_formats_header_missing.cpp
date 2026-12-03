// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A program that includes Ed25519's header and crypto's formats, and not Ed25519's formats header,
// encodes a public key: crypto's declaration to codecs names the header to include (design D3), and
// with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/formats.hpp:* {{webcpp::crypto: include <webcpp/crypto/curves/ed25519/formats.hpp> to encode or decode this type}}
// clang-format on
#include <webcpp/codecs.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/formats.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace codecs = webcpp::codecs;
    namespace crypto = webcpp::crypto;
    namespace ed25519 = webcpp::crypto::curves::ed25519;
    std::array<std::uint8_t, 32> const key_bytes{};
    auto const key = ed25519::public_key::from_bytes(key_bytes);
    if (!key) {
        return 1;
    }
    auto const encoded = codecs::encode(crypto::formats::spki, *key);
    return encoded ? 0 : 1;
}
