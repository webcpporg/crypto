// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// An Ed25519 public key encoded without Ed25519's formats header does not compile on MSVC. The
// text is checked on clang, in test/messages/ed25519_formats_header_missing.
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
