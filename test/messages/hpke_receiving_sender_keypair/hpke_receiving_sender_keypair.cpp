// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// begin_receiving given the sender's key pair, where auth mode takes the sender's public key, finds
// none of its four argument lists: the build stops with the message listing them (design B2), and
// with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/public_key_encryption/hpke.hpp:* {{webcpp::crypto: hpke begin_receiving takes one of four argument lists, the mode following from them: (encapsulated_key, recipient_keypair, application_info) for base; (encapsulated_key, recipient_keypair, application_info, pre_shared_key) for psk; (encapsulated_key, recipient_keypair, application_info, sender_public_key) for auth; (encapsulated_key, recipient_keypair, application_info, pre_shared_key, sender_public_key) for auth_psk; each key of the suite's own types, the pre-shared key written hpke::pre_shared_key{key, id}.}}
// clang-format on
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>

#include <array>
#include <cstdint>
#include <span>

namespace hpke = webcpp::crypto::public_key_encryption::hpke;
using suite = hpke::suite<hpke::key_encapsulation::x25519_hkdf_sha256,
                          hpke::key_derivation::hkdf_sha256, hpke::cipher::chacha20_poly1305>;

namespace {

/** Sets up a recipient with the sender's key pair. */
void received(suite::encapsulated_key_type const& encapsulated_key,
              suite::recipient_keypair_type const& recipient,
              suite::sender_keypair_type const& sender) {
    std::span<std::uint8_t const> const info{};
    auto const context = suite::begin_receiving(encapsulated_key, recipient, info, sender);
    static_cast<void>(context);
}

}  // namespace

int main() {
    static_cast<void>(&received);
    return 0;
}
