// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// single_use_key_authentication::verify given HMAC-SHA256, webcpp::hash's MAC, whose key is used
// for many messages and which is no single-use key authenticator, stops with what it takes and
// where a reusable key's MAC is, and with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/single_use_key_authentication/authenticator.hpp:* {{webcpp::crypto: single_use_key_authentication::verify takes a single-use key authenticator (authenticators::poly1305); a reusable key's MAC is webcpp::hash::mac (HMAC).}}
// clang-format on

#include <webcpp/crypto/single_use_key_authentication/authenticator.hpp>
#include <webcpp/hash/config.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace hash = webcpp::hash;
    std::array<std::uint8_t, 32> const key{};
    std::array<std::uint8_t, 4> const message{};
    std::array<std::uint8_t, 16> const tag{};
    webcpp::crypto::single_use_key_authentication::verify<
        hash::macs::hmac<hash::digests::sha2_256>>(key, message, tag);
    return 0;
}
