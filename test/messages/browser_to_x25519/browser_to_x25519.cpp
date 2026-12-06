// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Ed25519's to_x25519() on the browser's backend (owner decision 6, design D16; review 7 fix
// m1'): a key pair's conversion gives its X25519 secret, which never leaves WebCrypto, so the
// build stops with the text of the secret-key trait; a public key's conversion needs
// crypto::capabilities::ed25519_to_x25519, which the browser lacks, so the build stops with that
// capability's text. Each conversion gives its one error. The key pair and the public key are
// parameters of their callers.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/curves/ed25519.hpp:* {{webcpp::crypto: this backend keeps its keys: no secret key leaves it (crypto::exports_secret_keys_v is false), so an Ed25519 key pair's to_x25519(), which needs crypto::capabilities::ed25519_to_x25519, is not available on it.}}
// expected-error@webcpp/crypto/curves/ed25519.hpp:* {{webcpp::crypto: this backend has Ed25519 but not crypto::capabilities::ed25519_to_x25519: a public key's to_x25519() is not available on it.}}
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

/** Converts the public key on the browser. */
bool public_key_converted(crypto::curves::ed25519::public_key const& public_key) {
    return public_key.to_x25519<crypto::backends::browser>().has_value();
}

}  // namespace

int main() {
    auto made = keypair::generate();
    if (!made) {
        return 1;
    }
    auto const public_key = made->public_key();
    return key_pair_converted(*made) && public_key && public_key_converted(*public_key) ? 0 : 1;
}
