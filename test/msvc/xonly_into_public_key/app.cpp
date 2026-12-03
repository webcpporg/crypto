// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// 32 bytes decoded in formats::raw(formats::xonly) into a secp256k1 public key does not
// compile on MSVC. The text is checked on clang, in test/messages/xonly_into_public_key.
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
