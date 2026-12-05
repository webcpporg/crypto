// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// On a test-only P-256 backend whose engine signs and verifies a message, never a digest
// (test/backends/message_only.hpp, the form WebCrypto's ECDSA has), sign and verify of
// crypto::signing_schemes::prehashed each stop with the assertion that names the digest form's
// capability, p256_ecdsa_signing or p256_ecdsa_verifying, and with those errors alone
// (backend-concepts design D9, ruling 1.2-I2). The key pair and the public key are parameters of
// their callers.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/curves/p256.hpp:* {{webcpp::crypto: this backend has P-256 but not p256_ecdsa_signing: it signs no digest, so neither sign of a message, which hashes first, nor of crypto::signing_schemes::prehashed is available on it.}}
// expected-error@webcpp/crypto/curves/p256.hpp:* {{webcpp::crypto: this backend has P-256 but not p256_ecdsa_verifying: it verifies no digest, so neither verify of a message, which hashes first, nor of crypto::signing_schemes::prehashed is available on it.}}
// clang-format on
#include "../../backends/message_only.hpp"

#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/keypair.hpp>
#include <webcpp/crypto/signing.hpp>

#include <array>
#include <cstdint>

namespace {

namespace crypto = webcpp::crypto;
using webcpp::test::message_only_backend::message_only;
using p256_keypair = crypto::curves::p256::basic_keypair<message_only>;
using p256_public_key = crypto::curves::p256::basic_public_key<message_only>;

/** Signs a digest with a key pair of the message-only backend. */
bool signed_digest(p256_keypair const& key_pair) {
    std::array<std::uint8_t, 32> const digest{};
    return crypto::sign(key_pair, crypto::signing_schemes::ecdsa_sha256,
                        crypto::signing_schemes::prehashed{digest})
        .has_value();
}

/** Verifies a signature of a digest with a public key of the message-only backend. */
bool verified_digest(p256_public_key const& public_key,
                     crypto::curves::p256::ecdsa_signature const& signature) {
    std::array<std::uint8_t, 32> const digest{};
    return crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                          crypto::verification_policies::any_s, signature,
                          crypto::signing_schemes::prehashed{digest}, public_key)
        .has_value();
}

}  // namespace

// The functions are compiled, which is the test; they are never run.
int main() {
    static_cast<void>(&signed_digest);
    static_cast<void>(&verified_digest);
    return 0;
}
