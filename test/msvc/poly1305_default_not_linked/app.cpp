// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A program that calls Poly1305 on its default backend, libsodium on every target, without linking
// it, stops where it calls it, with the line that links libsodium.

#include <webcpp/crypto/authenticators/poly1305.hpp>

#include <array>
#include <cstdint>

int main() {
    std::array<std::uint8_t, 32> const key{};
    std::array<std::uint8_t, 4> const message{};
    return webcpp::crypto::authenticators::poly1305<>::authenticate(key, message) ? 0 : 1;
}
