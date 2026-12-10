// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// An Ed25519 key pair's PKCS#8 encoded on the browser's backend (design D10, D16): its secret key
// never leaves WebCrypto, so the build stops with the trait's one text, which names
// exports_secret_keys_v and from_secret, and with that error alone; the decode of the same format
// builds (browser_ed25519_test). The key pair is a parameter of its caller. No static_assert text
// can name the backend (T52): the compiler's instantiation note does, and the note below pins that
// it names backends::browser (the spec's scenario "The secret stays in the browser"; final review
// B, m5).

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/formats.hpp:* {{webcpp::crypto: this backend keeps its secret keys (crypto::exports_secret_keys_v is false for it): secret(), the private formats (pkcs8, pem(pkcs8), a key pair's raw) and every call that hands out a secret key's bytes are not available. Generate the key on a backend that exports secret keys and import it with from_secret where you must keep its secret}}
// expected-note@browser_pkcs8_encode_ed25519.cpp:* {{in instantiation of function template specialization 'webcpp::codecs::encode<webcpp::crypto::formats::pkcs8_t, webcpp::crypto::curves::ed25519::basic_keypair<webcpp::crypto::backends::browser>>' requested here}}
// clang-format on
#include <webcpp/crypto/backends/browser.hpp>

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/ed25519/formats.hpp>
#include <webcpp/crypto/formats.hpp>

namespace {

namespace crypto = webcpp::crypto;
using keypair = crypto::curves::ed25519::basic_keypair<crypto::backends::browser>;

/** Encodes the key pair's PKCS#8. */
bool pkcs8_written(keypair const& key_pair) {
    return webcpp::codecs::encode(crypto::formats::pkcs8, key_pair).has_value();
}

}  // namespace

int main() {
    auto made = keypair::generate();
    return made && pkcs8_written(*made) ? 0 : 1;
}
