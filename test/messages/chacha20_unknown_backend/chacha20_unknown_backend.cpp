// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A program that names a type of its own as ChaCha20's backend stops where it makes the cipher,
// with the backends that have the family.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/ciphers/stream_cipher.hpp:* {{webcpp::crypto: ChaCha20 has no backend of that name. The backends that have it: sodium (native, wasip2, wasip3, emscripten), bearssl (native, wasip2, wasip3, emscripten), openssl (native, wasip2, wasip3), bitcoin_crypto (native).}}
// clang-format on

#include <webcpp/crypto/ciphers/chacha20.hpp>

#include <array>
#include <cstdint>

namespace {

/** A type of the program's own, which is no backend. */
struct my_backend {};

}  // namespace

int main() {
    std::array<std::uint8_t, 32> const key{};
    return webcpp::crypto::ciphers::chacha20<my_backend>::from_key(key) ? 0 : 1;
}
