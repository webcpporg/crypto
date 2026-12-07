// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// An HPKE suite with ChaCha20-Poly1305 whose cipher backend is backends::browser, named by
// hpke::backends<backends::sodium, backends::browser>, stops the build with the refusal that says
// WebCrypto has no ChaCha20-Poly1305 and names hpke::backends<browser, N>, and with that error
// alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/public_key_encryption/hpke.hpp:* {{webcpp::crypto: WebCrypto has no ChaCha20-Poly1305: use hpke::backends<backends::browser, N> with N a backend that has it for the cipher. The backends that have it: sodium (native, wasip2, wasip3, emscripten), bearssl (native, wasip2, wasip3, emscripten).}}
// clang-format on
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>

namespace {

namespace hpke = webcpp::crypto::public_key_encryption::hpke;
using suite = hpke::suite<
    hpke::key_encapsulation::x25519_hkdf_sha256, hpke::key_derivation::hkdf_sha256,
    hpke::cipher::chacha20_poly1305,
    hpke::backends<webcpp::crypto::backends::sodium, webcpp::crypto::backends::browser>>;

}  // namespace

int main() {
    return static_cast<int>(suite::tag_size);
}
