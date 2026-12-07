// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The X25519-XChaCha20-Poly1305 box on the browser's backend, which WebCrypto lacks (design D12),
// made with from_keys: the build stops with the one refusal that names the native backends that
// have it (T106), and with that error alone. The key pair and the peer are parameters.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/detail/capabilities.hpp:* {{webcpp::crypto: WebCrypto has no X25519-XChaCha20-Poly1305 box: no form of it, synchronous or asynchronous, runs on the browser's backend, on which only AES-GCM seals and opens. The backends that have it: sodium (native, wasip2, wasip3, emscripten).}}
// clang-format on
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/public_key_encryption/box.hpp>

#include <array>
#include <cstdint>

namespace {

namespace crypto = webcpp::crypto;
/** The box on the browser's backend. */
using box = crypto::public_key_encryption::basic_box<crypto::families::box_xchacha20poly1305,
                                                     crypto::backends::browser>;

/** Makes a box from the key pair and the peer. */
bool made(box::keypair_type const& own_keypair, box::public_key_type const& peer_public_key) {
    return box::from_keys(own_keypair, peer_public_key).has_value();
}

}  // namespace

// The function is compiled, which is the test; it is never run.
int main() {
    static_cast<void>(&made);
    return 0;
}
