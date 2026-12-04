// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// seal on the sender's context of an export-only HPKE suite stops the build with the message that
// says an export-only suite only exports (design D7), and with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/public_key_encryption/hpke/context.hpp:* {{webcpp::crypto: an export-only HPKE suite only exports: it has no seal or open. Call export_secret, or name a cipher that seals (hpke::cipher::aes128_gcm, aes256_gcm or chacha20_poly1305).}}
// clang-format on
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>

#include <array>
#include <cstdint>

namespace hpke = webcpp::crypto::public_key_encryption::hpke;
using suite = hpke::suite<hpke::key_encapsulation::x25519_hkdf_sha256,
                          hpke::key_derivation::hkdf_sha256, hpke::cipher::export_only>;

namespace {

/** Seals on an export-only sender's context. */
void sealed(suite::sender_context_type& sender) {
    std::array<std::uint8_t, 4> const plaintext{};
    std::array<std::uint8_t, 20> ciphertext{};
    auto const done = sender.seal({}, plaintext, ciphertext);
    static_cast<void>(done);
}

}  // namespace

int main() {
    static_cast<void>(&sealed);
    return 0;
}
