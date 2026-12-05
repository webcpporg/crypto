// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Poly1305 on BearSSL, whose Poly1305 is inside its ChaCha20-Poly1305 alone, which derives the key
// itself, is refused where it is called, with the backends that have it and their targets (the
// generated refusal, detail/capabilities.hpp).

#include <webcpp/crypto/authenticators/poly1305.hpp>
#include <webcpp/crypto/backends/bearssl.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace crypto = webcpp::crypto;
    std::array<std::uint8_t, 32> const key{};
    std::array<std::uint8_t, 4> const message{};
    return crypto::authenticators::poly1305<crypto::backends::bearssl>::authenticate(key, message)
               ? 0
               : 1;
}
