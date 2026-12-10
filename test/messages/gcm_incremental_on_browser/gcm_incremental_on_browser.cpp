// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// AES-GCM's incremental seal and open on the browser's backend (design D2): WebCrypto has no
// incremental AES-GCM, so the build stops with the message that names the one-shot members and
// the native backends, and with that error alone: one per engine, whichever incremental member
// is called first. The object is a parameter of its callers.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/ciphers/gcm.hpp:* {{webcpp::crypto: WebCrypto's AES-GCM is one-shot: seal and open the whole message, or use a backend that has the incremental open. The backends that have it: bearssl (native, wasip2, wasip3, emscripten), openssl (native, wasip2, wasip3).}}
// clang-format on
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/ciphers/aes.hpp>
#include <webcpp/crypto/ciphers/gcm.hpp>

#include <array>
#include <cstdint>

namespace {

namespace crypto = webcpp::crypto;
using gcm = crypto::ciphers::gcm<crypto::ciphers::aes256<crypto::backends::browser>>;

/** Seals in pieces. */
bool sealed_in_pieces(gcm& keyed) {
    std::array<std::uint8_t, 12> const nonce{};
    return keyed.begin_seal(nonce, {}).has_value();
}

/** Opens in pieces. */
bool opened_in_pieces(gcm& keyed) {
    std::array<std::uint8_t, 12> const nonce{};
    return keyed.begin_open(nonce, {}).has_value();
}

}  // namespace

int main() {
    auto made = gcm::from_key(std::array<std::uint8_t, 32>{});
    return made && sealed_in_pieces(*made) && opened_in_pieces(*made) ? 0 : 1;
}
