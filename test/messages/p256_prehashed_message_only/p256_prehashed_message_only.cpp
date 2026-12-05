// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// On a test-only P-256 backend whose engine signs and verifies a message, never a digest
// (test/backends/message_only.hpp, the form WebCrypto's ECDSA has), sign and verify of
// crypto::signing_schemes::prehashed each stop with the assertion that names the digest form's
// capability, crypto::capabilities::p256_ecdsa_signing or p256_ecdsa_verifying, once though each
// is asked by crypto's function and by the member, and with those errors alone (backend-concepts
// design D9, ruling 1.2-I2); a message signs and verifies there, which p256_message_form_test
// runs. The key pair and the public key are parameters of their callers.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/curves/p256.hpp:* {{webcpp::crypto: this backend has P-256 but not crypto::capabilities::p256_ecdsa_signing: sign of crypto::signing_schemes::prehashed is not available on it; sign the message.}}
// expected-error@webcpp/crypto/curves/p256.hpp:* {{webcpp::crypto: this backend has P-256 but not crypto::capabilities::p256_ecdsa_verifying: verify of crypto::signing_schemes::prehashed is not available on it; verify the message.}}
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

/** Signs a digest with a key pair of the message-only backend, by crypto's function. */
bool signed_digest(p256_keypair const& key_pair) {
    std::array<std::uint8_t, 32> const digest{};
    return crypto::sign(key_pair, crypto::signing_schemes::ecdsa_sha256,
                        crypto::signing_schemes::prehashed{digest})
        .has_value();
}

/** Signs a digest with a key pair of the message-only backend, by the member. */
bool member_signed_digest(p256_keypair const& key_pair) {
    std::array<std::uint8_t, 32> const digest{};
    return key_pair
        .sign(crypto::signing_schemes::ecdsa_sha256, crypto::signing_schemes::prehashed{digest})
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

/** Verifies a signature of a digest by the member, under the other policy. */
bool member_verified_digest(p256_public_key const& public_key,
                            crypto::curves::p256::ecdsa_signature const& signature) {
    std::array<std::uint8_t, 32> const digest{};
    return public_key
        .verify(crypto::signing_schemes::ecdsa_sha256, crypto::verification_policies::low_s_only,
                signature, crypto::signing_schemes::prehashed{digest})
        .has_value();
}

}  // namespace

// The functions are compiled, which is the test; they are never run.
int main() {
    static_cast<void>(&signed_digest);
    static_cast<void>(&member_signed_digest);
    static_cast<void>(&verified_digest);
    static_cast<void>(&member_verified_digest);
    return 0;
}
