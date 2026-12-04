// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A sender's HPKE context is move-only: a copy would seal two messages under one nonce (design
// D6). The copy stops the build at its line.
// On MSVC the compile fails; the text is checked on clang, in test/messages/hpke_context_copied.

#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>

#include <array>
#include <cstdint>

namespace hpke = webcpp::crypto::public_key_encryption::hpke;
using suite = hpke::suite<hpke::key_encapsulation::x25519_hkdf_sha256,
                          hpke::key_derivation::hkdf_sha256, hpke::cipher::chacha20_poly1305>;

namespace {

/** Copies a sender's context. */
void copied(suite::sender_context_type const& sender) {
    suite::sender_context_type const copy = sender;
    static_cast<void>(copy);
}

}  // namespace

int main() {
    static_cast<void>(&copied);
    return 0;
}
