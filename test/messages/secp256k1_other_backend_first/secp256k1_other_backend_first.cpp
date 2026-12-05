// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// secp256k1's key pair and public key refuse a backend other than libsecp256k1 with the family's
// generated refusal (secp256k1_refuses_others), and with that error alone: no secp256k1_engine is
// named, since it has no primary template, and no capability assertion speaks after it
// (backend-concepts design D9, review 2.2 M5).

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/curves/secp256k1.hpp:* {{webcpp::crypto: bearssl has no secp256k1. The backends that have it: secp256k1 (native, wasip2, wasip3, emscripten).}}
// clang-format on
#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/curves/secp256k1.hpp>

#include <array>
#include <cstdint>

namespace {

namespace secp256k1 = webcpp::crypto::curves::secp256k1;
using webcpp::crypto::backends::bearssl;

/** Makes a key pair from a scalar on BearSSL. */
bool imported() {
    std::array<std::uint8_t, 32> const scalar{1};
    return secp256k1::basic_keypair<bearssl>::from_secret(scalar).has_value();
}

/** Makes a public key from a point on BearSSL. */
bool parsed() {
    std::array<std::uint8_t, 33> const point_bytes{};
    return secp256k1::public_key::from_bytes<bearssl>(point_bytes).has_value();
}

}  // namespace

// The functions are compiled, which is the test; they are never run.
int main() {
    static_cast<void>(&imported);
    static_cast<void>(&parsed);
    return 0;
}
