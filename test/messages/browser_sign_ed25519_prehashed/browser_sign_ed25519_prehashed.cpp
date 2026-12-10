// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// An Ed25519 key pair's sign under crypto::signing_schemes::eddsa_prehashed on the browser's
// backend itself, whose synchronous forms wait (detail::waits_synchronously_v is true, unlike the
// native stand-in of sign_eddsa_prehashed_asynchronous_backend): the build stops with the refusal
// that says WebCrypto has no Ed25519ph, and with that error alone, so that neither the text that
// names async_sign nor an engine's error comes beside it. The key pair is a parameter of its
// caller.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/signing.hpp:* {{webcpp::crypto: WebCrypto has no Ed25519ph: crypto::signing_schemes::eddsa_prehashed's sign, verify, async_sign and async_verify, and curves::ed25519::prehashed_signer run on a backend that has it. The backends that have it: sodium (native, wasip2, wasip3, emscripten).}}
// clang-format on
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>

#include <array>
#include <cstdint>

namespace {

namespace crypto = webcpp::crypto;
using keypair = crypto::curves::ed25519::basic_keypair<crypto::backends::browser>;

/** Signs a digest with the key pair. */
bool signed_digest(keypair const& key_pair) {
    std::array<std::uint8_t, 64> const digest{};
    return key_pair
        .sign(crypto::signing_schemes::eddsa_prehashed, crypto::signing_schemes::prehashed{digest})
        .has_value();
}

}  // namespace

int main() {
    auto made = keypair::generate();
    return made && signed_digest(*made) ? 0 : 1;
}
