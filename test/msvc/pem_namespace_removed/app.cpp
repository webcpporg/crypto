// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A program that names the removed crypto::pem::armour does not compile on MSVC. The text is
// checked on clang, in test/messages/pem_namespace_removed.
#include <webcpp/crypto.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace crypto = webcpp::crypto;
    std::array<std::uint8_t, 1> const der{};
    std::array<char, 64> text{};
    return crypto::pem::armour("PUBLIC KEY", der, text) ? 0 : 1;
}
