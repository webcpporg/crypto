// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// P-256's free to_der and from_der are gone, with no alias (design D6, D8): a signature's DER is
// written by codecs::encode(crypto::formats::der, signature) and read by
// codecs::decode<p256::ecdsa_signature>(crypto::formats::der, bytes), or the signature's members.
// A program that still calls them stops at each call, with those errors alone.

#include <webcpp/crypto/curves/p256.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace p256 = webcpp::crypto::curves::p256;
    std::array<std::uint8_t, 72> der{};
    // expected-error@+1 {{no member named 'to_der' in namespace 'webcpp::crypto::curves::p256'}}
    auto const written = p256::to_der(p256::ecdsa_signature{}, der);
    // expected-error@+1 {{no member named 'from_der' in namespace 'webcpp::crypto::curves::p256'}}
    auto const read = p256::from_der(der);
    return 0;
}
