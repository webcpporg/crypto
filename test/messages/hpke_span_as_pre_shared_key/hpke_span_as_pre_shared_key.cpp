// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A single span where psk mode takes the pre-shared key and its id: the span does not convert to
// hpke::pre_shared_key, so begin_sending finds none of its four argument lists and the build stops
// with the message listing them (design B2), and with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/public_key_encryption/hpke.hpp:* {{webcpp::crypto: hpke begin_sending takes one of four argument lists, the mode following from them: (recipient_public_key, application_info) for base; (recipient_public_key, application_info, pre_shared_key) for psk; (recipient_public_key, application_info, sender_keypair) for auth; (recipient_public_key, application_info, pre_shared_key, sender_keypair) for auth_psk; each key of the suite's own types, the pre-shared key written hpke::pre_shared_key{key, id}.}}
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

/** Sets up a sender with a bare key. */
void sent(suite::public_key_type const& recipient_public_key) {
    std::span<std::uint8_t const> const info{};
    std::array<std::uint8_t, 32> const key{};
    auto const context =
        suite::begin_sending(recipient_public_key, info, std::span<std::uint8_t const>(key));
    static_cast<void>(context);
}

}  // namespace

int main() {
    static_cast<void>(&sent);
    return 0;
}
