// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// curves::ed25519::prehashed_signer, Ed25519ph's streaming form, on the browser's backend: begun,
// then signing with a key pair and verifying with a public key. WebCrypto has no Ed25519ph, so the
// build stops with the refusal that says so and names both forms and the backends that have it, the
// same text as an Ed25519 key pair's sign under crypto::signing_schemes::eddsa_prehashed
// (browser_sign_ed25519_prehashed), written once and alone: never the family's refusal that says
// the program does not include <webcpp/crypto/backends/browser.hpp>, which it includes (review 7
// I1). The key pair and the public key are parameters of their caller.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/signing.hpp:* {{webcpp::crypto: WebCrypto has no Ed25519ph: crypto::signing_schemes::eddsa_prehashed's sign, verify, async_sign and async_verify, and curves::ed25519::prehashed_signer run on a backend that has it. The backends that have it: sodium (native, wasip2, wasip3, emscripten).}}
// clang-format on
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/hash/algorithms.hpp>

#include <array>
#include <cstdint>

namespace {

namespace crypto = webcpp::crypto;
using keypair = crypto::curves::ed25519::basic_keypair<crypto::backends::browser>;
using signer =
    crypto::curves::ed25519::prehashed_signer<webcpp::hash::sha2_512, crypto::backends::browser>;

/** Signs a message in one piece, then verifies the signature under a public key. */
bool signed_and_verified(keypair const& key_pair,
                         crypto::curves::ed25519::public_key const& verifying_key) {
    std::array<std::uint8_t, 3> const message{1, 2, 3};
    auto signing = signer::begin();
    if (!signing || !signing->update(message)) {
        return false;
    }
    auto const made = signing->sign(key_pair);
    auto verifying = signer::begin();
    if (!made || !verifying || !verifying->update(message)) {
        return false;
    }
    return verifying->verify(crypto::verification_policies::canonical, *made, verifying_key)
        .has_value();
}

}  // namespace

int main() {
    std::array<std::uint8_t, 32> const key_bytes{};
    auto made = keypair::generate();
    auto const verifying_key = crypto::curves::ed25519::public_key::from_bytes(key_bytes);
    return made && verifying_key && signed_and_verified(*made, *verifying_key) ? 0 : 1;
}
