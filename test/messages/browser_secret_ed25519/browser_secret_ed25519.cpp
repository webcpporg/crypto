// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// An Ed25519 key pair's secret() on the browser's backend (owner decision 6, design D16): its
// secret key never leaves WebCrypto, so the build stops with the text of the secret-key trait,
// exports_secret_keys_v, and with that error alone. The key pair is a parameter of its caller.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/curves/ed25519.hpp:* {{webcpp::crypto: this backend keeps its keys: no secret key leaves it (crypto::exports_secret_keys_v is false), so Ed25519's secret(), which needs crypto::capabilities::ed25519_export, is not available on it.}}
// clang-format on
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>

namespace {

namespace crypto = webcpp::crypto;
using keypair = crypto::curves::ed25519::basic_keypair<crypto::backends::browser>;

/** Reads the key pair's secret key. */
bool secret_read(keypair const& key_pair) {
    return key_pair.secret().has_value();
}

}  // namespace

int main() {
    auto made = keypair::generate();
    return made && secret_read(*made) ? 0 : 1;
}
