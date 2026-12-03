// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// crypto::decode is gone, with no alias (owner decision 29): a key is read by codecs::decode, or by
// the key type's member decode. A program that still calls crypto::decode stops at the call.
// With the name unknown, clang reads `<` as a comparison and the key's type where a value goes:
// two errors for the line, as a program that still calls it sees them.

#include <webcpp/crypto/curves/p256/formats.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace crypto = webcpp::crypto;
    using public_key = crypto::curves::p256::public_key;
    std::array<std::uint8_t, 91> const bytes{};
    // expected-error@+2 {{no member named 'decode' in namespace 'webcpp::crypto'}}
    // expected-error@+1 {{unexpected type name 'public_key': expected expression}} (knock-on)
    auto const read = crypto::decode<public_key>(bytes);
    return read ? 0 : 1;
}
