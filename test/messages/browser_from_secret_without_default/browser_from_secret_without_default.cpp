// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// An Ed25519 key pair imported on the browser's backend in a program that does not link
// /webcpp/crypto//ed25519-default (owner decision 8, design D6): the imported key pair's public key
// is computed by the family's native default backend, libsodium, so the build stops with the
// generated refusal that names that line, and with that error alone. generate needs no such line:
// browser_secret_ed25519 and browser_pkcs8_encode_ed25519 make their key pairs with it and link
// none.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/detail/browser/public_keys.hpp:* {{webcpp::crypto: Ed25519's default backend on this target is libsodium, which is not linked, and no other backend there replaces it. Add /webcpp/crypto//ed25519-default, the default's library on every target, to the program's Jamfile, as in: exe app : app.cpp /webcpp/crypto//crypto /webcpp/crypto//ed25519-default ; The backends that have it: sodium (native, wasip2, wasip3, emscripten), browser (emscripten, at run time). (without b2: define WEBCPP_CRYPTO_HAS_SODIUM=1 and link libsodium built with webcpp's src/canary_sodium.c)}}
// clang-format on
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>

#include <array>
#include <cstdint>

namespace {

namespace crypto = webcpp::crypto;
using keypair = crypto::curves::ed25519::basic_keypair<crypto::backends::browser>;

}  // namespace

int main() {
    std::array<std::uint8_t, 32> const seed{};
    return keypair::from_secret(seed).has_value() ? 0 : 1;
}
