// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// unauthenticated_encryption::apply_keystream given an AEAD, ChaCha20-Poly1305, which is no stream
// cipher, stops with what it takes and where an AEAD seals, and with that error alone.

// clang-format off
// expected-error@webcpp/crypto/unauthenticated_encryption/stream_cipher.hpp:* {{webcpp::crypto: unauthenticated_encryption::apply_keystream takes a stream cipher (ciphers::chacha20); an AEAD seals and opens through secret_key_encryption::aead.}}
// clang-format on
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/ciphers/chacha20_poly1305.hpp>
#include <webcpp/crypto/unauthenticated_encryption/stream_cipher.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace crypto = webcpp::crypto;
    std::array<std::uint8_t, 32> const key{};
    std::array<std::uint8_t, 12> const nonce{};
    std::array<std::uint8_t, 4> data{};
    auto made = crypto::ciphers::chacha20_poly1305<crypto::backends::sodium>::from_key(key);
    if (!made) {
        return 1;
    }
    crypto::unauthenticated_encryption::apply_keystream(*made, nonce, data, 0U);
    return 0;
}
