// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A program that names OpenSSL in Poly1305's type, links OpenSSL and does not include OpenSSL's
// header stops where it calls the authenticator, with the header to include and the line that
// links OpenSSL.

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
