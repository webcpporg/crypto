// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// begin_sending in auth_psk mode with the pre-shared key after the sender's key pair: RFC 9180's
// order (SetupAuthPSKS(pkR, info, psk, psk_id, skS)) is the only one, so the build stops with the
// message listing the four argument lists (design B2).
// On MSVC the compile fails; the text is checked on clang, in test/messages/hpke_psk_after_sender.

#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>

#include <array>
#include <cstdint>
#include <span>

namespace hpke = webcpp::crypto::public_key_encryption::hpke;
using suite = hpke::suite<hpke::key_encapsulation::x25519_hkdf_sha256,
                          hpke::key_derivation::hkdf_sha256, hpke::cipher::chacha20_poly1305>;

namespace {

/** Sets up a sender with its arguments out of order. */
void sent(suite::public_key_type const& recipient_public_key,
          suite::sender_keypair_type const& sender, hpke::pre_shared_key const& pre_shared_key) {
    std::span<std::uint8_t const> const info{};
    auto const context = suite::begin_sending(recipient_public_key, info, sender, pre_shared_key);
    static_cast<void>(context);
}

}  // namespace

int main() {
    static_cast<void>(&sent);
    return 0;
}
