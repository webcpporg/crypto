// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A sender's HPKE context has no open (RFC 9180 section 5.2: a sender context MUST NOT decrypt):
// the call stops the build at its line.
// On MSVC the compile fails; the text is checked on clang, in test/messages/hpke_open_on_sender.

#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>

#include <array>
#include <cstdint>

namespace hpke = webcpp::crypto::public_key_encryption::hpke;
using suite = hpke::suite<hpke::key_encapsulation::x25519_hkdf_sha256,
                          hpke::key_derivation::hkdf_sha256, hpke::cipher::chacha20_poly1305>;

namespace {

/** Opens on a sender's context. */
void opened(suite::sender_context_type& sender) {
    std::array<std::uint8_t, 20> const ciphertext{};
    std::array<std::uint8_t, 4> plaintext{};
    auto const done = sender.open({}, ciphertext, plaintext);
    static_cast<void>(done);
}

}  // namespace

int main() {
    static_cast<void>(&opened);
    return 0;
}
