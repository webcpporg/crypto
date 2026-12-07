// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// An Ed25519 public key's to_x25519() on the browser's backend: the conversion needs no secret,
// and WebCrypto has no Ed25519-to-X25519 map, so the build stops with the refusal that names the
// backends that have it (T108; review 11 fix N1), and with that error alone. The public key is a
// parameter of its caller.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/curves/ed25519.hpp:* {{webcpp::crypto: WebCrypto has no map from Ed25519 to X25519: a public key's to_x25519<Backend>() runs on a backend that has it. The backends that have it: sodium (native, wasip2, wasip3, emscripten).}}
// clang-format on
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/x25519.hpp>

namespace {

namespace crypto = webcpp::crypto;

/** Converts the public key on the browser. */
bool public_key_converted(crypto::curves::ed25519::public_key const& public_key) {
    return public_key.to_x25519<crypto::backends::browser>().has_value();
}

}  // namespace

// The function is compiled, which is the test; it is never run.
int main() {
    static_cast<void>(&public_key_converted);
    return 0;
}
