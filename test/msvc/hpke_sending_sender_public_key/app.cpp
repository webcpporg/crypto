// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// begin_sending given a public key where auth mode takes the sender's key pair finds none of its
// four argument lists: the build stops with the message listing them (design B2).
// On MSVC the compile fails; the text is checked on clang, in
// test/messages/hpke_sending_sender_public_key.

#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>

#include <array>
#include <cstdint>
#include <span>

namespace hpke = webcpp::crypto::public_key_encryption::hpke;
using suite = hpke::suite<hpke::key_encapsulation::x25519_hkdf_sha256,
                          hpke::key_derivation::hkdf_sha256, hpke::cipher::chacha20_poly1305>;

namespace {

/** Sets up a sender with a public key as the sender's key. */
void sent(suite::public_key_type const& recipient_public_key,
          suite::public_key_type const& sender_public_key) {
    std::span<std::uint8_t const> const info{};
    auto const context = suite::begin_sending(recipient_public_key, info, sender_public_key);
    static_cast<void>(context);
}

}  // namespace

int main() {
    static_cast<void>(&sent);
    return 0;
}
