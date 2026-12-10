// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The sealed box on the browser's backend, which WebCrypto lacks (design D12): its seal stops the
// build with the family's generated refusal, which names the native backends that have it, and with
// that error alone. The recipient's public key is a parameter.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/public_key_encryption/sealed_box.hpp:* {{webcpp::crypto: browser has no X25519-XSalsa20-Poly1305 sealed box. The backends that have it: sodium (native, wasip2, wasip3, emscripten).}}
// clang-format on
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/public_key_encryption/sealed_box.hpp>

#include <array>
#include <cstdint>

namespace {

namespace crypto = webcpp::crypto;
/** The sealed box on the browser's backend. */
using sealed_box = crypto::public_key_encryption::basic_sealed_box<crypto::backends::browser>;

/** Seals a message to the recipient. */
bool sealed(sealed_box::public_key_type const& recipient) {
    std::array<std::uint8_t, 5> const message{'h', 'e', 'l', 'l', 'o'};
    std::array<std::uint8_t, 5 + 48> out{};
    return sealed_box::seal(recipient, message, out).has_value();
}

}  // namespace

// The function is compiled, which is the test; it is never run.
int main() {
    static_cast<void>(&sealed);
    return 0;
}
