// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The single-shot seal of an export-only HPKE suite stops the build with the message that says an
// export-only suite only exports (design D7), and with that error alone. The call is in a function
// that is compiled, never run.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/public_key_encryption/hpke.hpp:* {{webcpp::crypto: an export-only HPKE suite only exports: it has no seal or open. Call export_secret, or name a cipher that seals (hpke::cipher::aes128_gcm, aes256_gcm or chacha20_poly1305).}}
// clang-format on
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>

#include <array>
#include <cstdint>
#include <span>

namespace hpke = webcpp::crypto::public_key_encryption::hpke;
using suite = hpke::suite<hpke::key_encapsulation::x25519_hkdf_sha256,
                          hpke::key_derivation::hkdf_sha256, hpke::cipher::export_only>;

namespace {

/** Seals with an export-only suite. */
void sealed(suite::public_key_type const& recipient_public_key) {
    std::span<std::uint8_t const> const info{};
    std::array<std::uint8_t, 4> const plaintext{};
    std::array<std::uint8_t, 20> ciphertext{};
    auto const key = suite::seal(recipient_public_key, info, info, plaintext, ciphertext);
    static_cast<void>(key);
}

}  // namespace

int main() {
    static_cast<void>(&sealed);
    return 0;
}
