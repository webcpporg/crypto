// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// crypto::verify of crypto::signing_schemes::eddsa under crypto::verification_policies::low_s_only,
// ECDSA's policy, which Ed25519 does not take, stops with the message that names the one it takes,
// canonical, and with that error alone.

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

int main() {
    namespace crypto = webcpp::crypto;
    auto const public_key =
        crypto::curves::ed25519::public_key::from_bytes(std::array<std::uint8_t, 32>{});
    crypto::curves::ed25519::signature const signature{};
    return public_key && crypto::verify(crypto::signing_schemes::eddsa,
                                        crypto::verification_policies::low_s_only, signature,
                                        std::span<std::uint8_t const>{}, *public_key)
               ? 0
               : 1;
}
