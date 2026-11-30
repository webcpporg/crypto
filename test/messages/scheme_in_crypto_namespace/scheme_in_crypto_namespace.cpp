// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The scheme tags live in crypto::signing_schemes, with no alias in crypto (design D1): a program
// that still names one in crypto stops at that name, with that error alone.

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
    // expected-error@+1 {{no member named 'ecdsa_sha256' in namespace 'webcpp::crypto'}}
    return key && key->sign(crypto::ecdsa_sha256, message) ? 0 : 1;
}
