// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// An Ed25519 key pair's to_x25519() on the browser's backend (owner decision 6, design D16;
// review 7 fix m1'): the conversion gives the key pair's X25519 secret, which never leaves
// WebCrypto, so the build stops with the text of the secret-key trait, a policy, and with that
// error alone. A public key's conversion, an algorithm WebCrypto lacks, has its own test,
// browser_public_key_to_x25519 (T108). The key pair is a parameter of its caller.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/curves/ed25519.hpp:* {{webcpp::crypto: this backend keeps its keys: no secret key leaves it (crypto::exports_secret_keys_v is false), so an Ed25519 key pair's to_x25519(), which needs crypto::capabilities::ed25519_to_x25519, is not available on it.}}
// clang-format on
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/x25519.hpp>

namespace {

namespace crypto = webcpp::crypto;
using keypair = crypto::curves::ed25519::basic_keypair<crypto::backends::browser>;

/** Converts the key pair. */
bool key_pair_converted(keypair const& key_pair) {
    return key_pair.to_x25519().has_value();
}

}  // namespace

int main() {
    auto made = keypair::generate();
    if (!made) {
        return 1;
    }
    return key_pair_converted(*made) ? 0 : 1;
}
