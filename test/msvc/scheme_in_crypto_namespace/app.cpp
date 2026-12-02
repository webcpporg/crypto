// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A program that names a scheme tag in crypto, crypto::ecdsa_sha256, where crypto::signing_schemes
// holds it with no alias, does not compile on MSVC. The text is checked on clang, in
// test/messages/scheme_in_crypto_namespace.
#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/signing.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace crypto = webcpp::crypto;
    std::array<std::uint8_t, 32> scalar{};
    scalar.back() = 1;
    auto const key = crypto::curves::p256::keypair::from_secret(scalar);
    std::array<std::uint8_t, 5> const message{'h', 'e', 'l', 'l', 'o'};
    return key && key->sign(crypto::ecdsa_sha256, message) ? 0 : 1;
}
