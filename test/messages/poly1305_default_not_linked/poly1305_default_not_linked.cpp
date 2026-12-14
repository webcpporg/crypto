// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A program that calls Poly1305 on its default backend, libsodium on every target, without linking
// it, stops where it calls it, with the line that links libsodium.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/authenticators/poly1305.hpp:* {{webcpp::crypto: Poly1305's default backend on this target is libsodium, which is not linked. Add /webcpp/crypto//poly1305-default, the default's library on every target, to the program's Jamfile, as in: exe app : app.cpp /webcpp/crypto//crypto /webcpp/crypto//poly1305-default ; or name another backend in the type, as in authenticators::poly1305<backends::openssl>. The backends that have it: sodium (native, wasip2, wasip3, emscripten), openssl (native, wasip2, wasip3), bitcoin_crypto (native). (without b2: define WEBCPP_CRYPTO_HAS_SODIUM=1 and link libsodium built with webcpp's src/canary_sodium.c)}}
// clang-format on

#include <webcpp/crypto/authenticators/poly1305.hpp>

#include <array>
#include <cstdint>

int main() {
    std::array<std::uint8_t, 32> const key{};
    std::array<std::uint8_t, 4> const message{};
    return webcpp::crypto::authenticators::poly1305<>::authenticate(key, message) ? 0 : 1;
}
