// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A program that names a policy of its own in Ed25519's crypto::verify, in the policy's place after
// the scheme, on its default backend linked, stops where it calls it, with the one policy Ed25519
// takes.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/signing.hpp:* {{webcpp::crypto: verify: crypto::signing_schemes::eddsa and eddsa_prehashed take crypto::verification_policies::canonical.}}
// clang-format on

#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/signing.hpp>

#include <array>
#include <cstdint>
#include <span>

namespace {

/** A verification policy of the program's own. */
struct lenient {};

}  // namespace

int main() {
    auto const public_key =
        webcpp::crypto::curves::ed25519::public_key::from_bytes(std::array<std::uint8_t, 32>{});
    webcpp::crypto::curves::ed25519::signature const signature{};
    return public_key &&
                   webcpp::crypto::verify(webcpp::crypto::signing_schemes::eddsa, lenient{},
                                          signature, std::span<std::uint8_t const>{}, *public_key)
               ? 0
               : 1;
}
