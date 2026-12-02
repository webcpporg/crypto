// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// P-256's free to_der, gone with no alias, does not compile on MSVC. The text is checked on clang,
// in test/messages/der_short_name_removed_p256.
#include <webcpp/crypto/curves/p256.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace p256 = webcpp::crypto::curves::p256;
    std::array<std::uint8_t, 72> der{};
    auto const written = p256::to_der(p256::ecdsa_signature{}, der);
    return written ? 0 : 1;
}
