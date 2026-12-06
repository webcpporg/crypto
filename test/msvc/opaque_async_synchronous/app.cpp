// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The MSVC twin of test/messages/opaque_async_synchronous/opaque_async_synchronous.cpp: the same
// program does not compile on MSVC, whose text is not checked; clang checks it there.
//
// On the test-only opaque backend's form that completes by itself (test/backends/opaque.hpp,
// whose engines do draw, sign and agree), a P-256 key pair's generate, sign and agree, and an
// X25519 key pair's generate and agree, each stop with the refusal that names its asynchronous
// form, and with those errors alone: the refusal speaks before the engine, which has the operation,
// is reached. The key pairs and the peer are parameters of their callers.

#include "../../backends/opaque.hpp"

#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/keypair.hpp>
#include <webcpp/crypto/signing.hpp>

#include <array>
#include <cstdint>

namespace {

namespace crypto = webcpp::crypto;
using webcpp::test::opaque_backend::opaque_async;
using p256_keypair = crypto::curves::p256::basic_keypair<opaque_async>;

/** Draws a P-256 key pair on the form that completes by itself. */
bool drawn_p256() {
    return p256_keypair::generate().has_value();
}

/** Signs with a P-256 key pair of that form. */
bool signed_message(p256_keypair const& key) {
    std::array<std::uint8_t, 5> const message{'h', 'e', 'l', 'l', 'o'};
    return crypto::sign(key, crypto::signing_schemes::ecdsa_sha256, message).has_value();
}

/** Agrees with a P-256 key pair and a peer of that form. */
bool agreed(p256_keypair const& key,
            crypto::curves::p256::basic_public_key<opaque_async> const& peer) {
    return crypto::agree(key, peer).has_value();
}

/** Draws an X25519 key pair on that form. */
bool drawn_x25519() {
    return crypto::curves::x25519::basic_keypair<opaque_async>::generate().has_value();
}

/** Agrees with an X25519 key pair of that form. */
bool agreed_x25519(crypto::curves::x25519::basic_keypair<opaque_async> const& key,
                   crypto::curves::x25519::public_key const& peer) {
    return crypto::agree(key, peer).has_value();
}

}  // namespace

// The functions are compiled, which is the test; they are never run.
int main() {
    static_cast<void>(&drawn_p256);
    static_cast<void>(&signed_message);
    static_cast<void>(&agreed);
    static_cast<void>(&drawn_x25519);
    static_cast<void>(&agreed_x25519);
    return 0;
}
