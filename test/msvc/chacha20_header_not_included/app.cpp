// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A program that links libsodium and names it in ChaCha20's type through the stream cipher's own
// header, without libsodium's, stops where it makes the cipher, with the header to include.

#include <webcpp/crypto/ciphers/stream_cipher.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace crypto = webcpp::crypto;
    std::array<std::uint8_t, 32> const key{};
    using cipher =
        crypto::ciphers::basic_chacha20<crypto::families::chacha20, crypto::backends::sodium>;
    return cipher::from_key(key) ? 0 : 1;
}
