// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The namespace crypto::pem is gone with its header, with no alias (design D8, R23): a program
// that includes the convenience header, which gives crypto::formats::pem, and still names
// crypto::pem::armour stops at that name, with that error alone.

#include <webcpp/crypto.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace crypto = webcpp::crypto;
    std::array<std::uint8_t, 1> const der{};
    std::array<char, 64> text{};
    // expected-error@+1 {{no member named 'pem' in namespace 'webcpp::crypto'}}
    return crypto::pem::armour("PUBLIC KEY", der, text) ? 0 : 1;
}
