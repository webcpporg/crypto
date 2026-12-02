// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A secp256k1 recoverable signature encoded in formats::der does not
// compile on MSVC. The text is checked on clang, in test/messages/der_on_recoverable.
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1/formats.hpp>
#include <webcpp/crypto/formats.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace crypto = webcpp::crypto;
    auto const encoded =
        crypto::encode(crypto::formats::der, crypto::curves::secp256k1::recoverable_signature{});
    return encoded ? 0 : 1;
}
