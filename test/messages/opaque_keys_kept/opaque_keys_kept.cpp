// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// On the test-only opaque backend (test/backends/opaque.hpp), whose keys never leave it, a P-256
// key pair's from_secret and secret(), an X25519 key pair's from_secret and secret(), a P-256 key
// pair's pkcs8 and an X25519 key pair's raw form each stop with the refusal of the secret-key
// trait, which names crypto::imports_secret_keys_v or crypto::exports_secret_keys_v (raw with its
// own sentence, pkcs8 with the one pem(pkcs8) shares), and with those errors alone: the trait
// speaks before the capability its engine lacks (p256_import, p256_export, x25519_import,
// x25519_export), whose assertion would name it (backend-concepts design D3's and D6's amendments,
// D9). The key pairs are parameters of their callers.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/curves/p256.hpp:* {{webcpp::crypto: this backend keeps its keys: no secret key enters it (crypto::imports_secret_keys_v is false), so P-256's from_secret, which needs crypto::capabilities::p256_import, is not available on it; make a key with generate.}}
// expected-error@webcpp/crypto/curves/p256.hpp:* {{webcpp::crypto: this backend keeps its keys: no secret key leaves it (crypto::exports_secret_keys_v is false), so P-256's secret(), which needs crypto::capabilities::p256_export, is not available on it.}}
// expected-error@webcpp/crypto/curves/x25519.hpp:* {{webcpp::crypto: this backend keeps its keys: no secret key enters it (crypto::imports_secret_keys_v is false), so X25519's from_secret, which needs crypto::capabilities::x25519_import, is not available on it; make a key with generate.}}
// expected-error@webcpp/crypto/curves/x25519.hpp:* {{webcpp::crypto: this backend keeps its keys: no secret key leaves it (crypto::exports_secret_keys_v is false), so X25519's secret(), which needs crypto::capabilities::x25519_export, is not available on it.}}
// expected-error@webcpp/crypto/formats.hpp:* {{webcpp::crypto: this backend keeps its keys: no secret key leaves or enters it (crypto::exports_secret_keys_v or crypto::imports_secret_keys_v is false), so a key pair's formats::raw, its secret key's bytes, is not available on it}}
// expected-error@webcpp/crypto/formats.hpp:* {{webcpp::crypto: this backend keeps its keys: no secret key leaves or enters it (crypto::exports_secret_keys_v or crypto::imports_secret_keys_v is false), so a key pair's formats::pkcs8 and formats::pem(formats::pkcs8) are not available on it}}
// clang-format on
#include "../../backends/opaque.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/p256/formats.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/curves/x25519/formats.hpp>
#include <webcpp/crypto/formats.hpp>

#include <array>
#include <cstdint>

namespace {

namespace codecs = webcpp::codecs;
namespace crypto = webcpp::crypto;
using webcpp::test::opaque_backend::opaque;
using p256_keypair = crypto::curves::p256::basic_keypair<opaque>;
using x25519_keypair = crypto::curves::x25519::basic_keypair<opaque>;

/** Makes a P-256 key pair from a scalar on the opaque backend. */
bool imported_p256() {
    std::array<std::uint8_t, 32> const scalar{1};
    return p256_keypair::from_secret(scalar).has_value();
}

/** Asks a P-256 key pair of the opaque backend for its scalar. */
bool exported_p256(p256_keypair const& key_pair) {
    return key_pair.secret().has_value();
}

/** Makes an X25519 key pair from a secret key on the opaque backend. */
bool imported_x25519() {
    std::array<std::uint8_t, 32> const secret_key{1};
    return x25519_keypair::from_secret(secret_key).has_value();
}

/** Asks an X25519 key pair of the opaque backend for its secret key. */
bool exported_x25519(x25519_keypair const& key_pair) {
    return key_pair.secret().has_value();
}

/** Encodes a P-256 key pair of the opaque backend in PKCS#8. */
bool p256_pkcs8(p256_keypair const& key_pair) {
    return codecs::encode(crypto::formats::pkcs8, key_pair).has_value();
}

/** Encodes an X25519 key pair of the opaque backend in its raw form. */
bool x25519_raw(x25519_keypair const& key_pair) {
    return codecs::encode(crypto::formats::raw, key_pair).has_value();
}

}  // namespace

// The functions are compiled, which is the test; they are never run.
int main() {
    static_cast<void>(&imported_p256);
    static_cast<void>(&exported_p256);
    static_cast<void>(&imported_x25519);
    static_cast<void>(&exported_x25519);
    static_cast<void>(&p256_pkcs8);
    static_cast<void>(&x25519_raw);
    return 0;
}
