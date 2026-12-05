// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// ciphers::basic_chacha20 given a family that is no stream cipher's, ChaCha20-Poly1305's, stops
// with the family it takes, and with that error alone.

// clang-format off
// expected-error@webcpp/crypto/ciphers/stream_cipher.hpp:* {{webcpp::crypto: ciphers::basic_chacha20 takes a stream family: families::chacha20.}}
// clang-format on
#include <webcpp/crypto/ciphers/stream_cipher.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace crypto = webcpp::crypto;
    using cipher = crypto::ciphers::basic_chacha20<crypto::families::chacha20_poly1305,
                                                   crypto::backends::sodium>;
    std::array<std::uint8_t, 32> const key{};
    return cipher::from_key(key) ? 0 : 1;
}
