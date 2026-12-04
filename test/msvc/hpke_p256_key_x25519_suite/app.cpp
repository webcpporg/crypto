// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A P-256 public key given to an X25519 suite's begin_sending finds none of its four argument
// lists: the build stops with the message listing them (design B2).
// On MSVC the compile fails; the text is checked on clang, in
// test/messages/hpke_p256_key_x25519_suite.

#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>

#include <array>
#include <cstdint>
#include <span>

namespace hpke = webcpp::crypto::public_key_encryption::hpke;
using suite = hpke::suite<hpke::key_encapsulation::x25519_hkdf_sha256,
                          hpke::key_derivation::hkdf_sha256, hpke::cipher::chacha20_poly1305>;

namespace {

/** Sets up an X25519 sender with a P-256 key. */
void sent(webcpp::crypto::curves::p256::public_key const& recipient_public_key) {
    std::span<std::uint8_t const> const info{};
    auto const context = suite::begin_sending(recipient_public_key, info);
    static_cast<void>(context);
}

}  // namespace

int main() {
    static_cast<void>(&sent);
    return 0;
}
