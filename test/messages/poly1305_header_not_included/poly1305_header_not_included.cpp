// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A program that names OpenSSL in Poly1305's type, links OpenSSL and does not include OpenSSL's
// header stops where it calls the authenticator, with the header to include and the line that
// links OpenSSL.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/authenticators/poly1305.hpp:* {{webcpp::crypto: openssl's Poly1305 is in <webcpp/crypto/backends/openssl.hpp>, which the program does not include. Include it, and add /webcpp/crypto//openssl to the program's Jamfile.}}
// clang-format on

#include <webcpp/crypto/authenticators/poly1305.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace crypto = webcpp::crypto;
    std::array<std::uint8_t, 32> const key{};
    std::array<std::uint8_t, 4> const message{};
    return crypto::authenticators::poly1305<crypto::backends::openssl>::authenticate(key, message)
               ? 0
               : 1;
}
