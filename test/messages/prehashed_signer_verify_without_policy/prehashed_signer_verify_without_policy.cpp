// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Ed25519ph's streaming signer verified in the arity before the verification policies,
// signer.verify(signature, public_key), stops with the message that the policy comes first,
// crypto::verification_policies::canonical, and with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/curves/ed25519.hpp:* {{webcpp::crypto: curves::ed25519::prehashed_signer::verify takes a verification policy first: crypto::verification_policies::canonical.}}
// clang-format on

#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/hash/algorithms.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace ed25519 = webcpp::crypto::curves::ed25519;
    auto signer = ed25519::prehashed_signer<webcpp::hash::sha2_512>::begin();
    auto const public_key = ed25519::public_key::from_bytes(std::array<std::uint8_t, 32>{});
    ed25519::signature const signature{};
    return signer && public_key && signer->verify(signature, *public_key) ? 0 : 1;
}
