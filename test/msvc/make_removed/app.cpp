// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The MSVC twin of test/messages/make_removed/make_removed.cpp: the same program does not compile
// on MSVC, whose text is not checked; clang checks it there.
//
// make is gone, member and free, with no alias (design D3c): a key pair is made by from_secret,
// and a program that still calls P-256's key pair's make or crypto::make stops at each call, with
// those errors alone.

#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/factories.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace crypto = webcpp::crypto;
    std::array<std::uint8_t, 32> const scalar{1};
    auto const member_made = crypto::curves::p256::keypair::make(scalar);
    // With the name unknown, clang reads `<` as a comparison and the key pair's type where a value
    // goes: two errors for the line, as a program that still calls it sees them.
    using keypair = crypto::curves::p256::keypair;
    auto const free_made = crypto::make<keypair>(scalar);
    return member_made && free_made ? 0 : 1;
}
