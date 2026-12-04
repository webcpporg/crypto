// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// export_secret<0> and export_secret<8161> on an HKDF-SHA256 suite's context, whose longest export
// is 255 * 32 = 8160 bytes (HKDF-SHA512's, 16320), stop the build with the message that gives the
// bounds (design D6), once each.
// On MSVC the compile fails; the text is checked on clang, in test/messages/hpke_export_length.

#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>

#include <array>
#include <cstdint>

namespace hpke = webcpp::crypto::public_key_encryption::hpke;
using suite = hpke::suite<hpke::key_encapsulation::x25519_hkdf_sha256,
                          hpke::key_derivation::hkdf_sha256, hpke::cipher::chacha20_poly1305>;

namespace {

/** Exports nothing, then too much. */
void exported(suite::recipient_context_type const& recipient) {
    auto const none = recipient.export_secret<0>({});
    auto const too_long = recipient.export_secret<suite::max_export_size + 1>({});
    static_cast<void>(none);
    static_cast<void>(too_long);
}

}  // namespace

int main() {
    static_cast<void>(&exported);
    return 0;
}
