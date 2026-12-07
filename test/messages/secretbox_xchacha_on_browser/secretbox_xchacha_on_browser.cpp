// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The XChaCha20-Poly1305 secret box on the browser's backend, which WebCrypto lacks (design D12),
// in its synchronous form alone, from_key: the build stops with the one refusal that names the
// native backends that have it (T106), and with that error alone. The XChaCha20-Poly1305 secret
// box's asynchronous form has its own test.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/detail/capabilities.hpp:* {{webcpp::crypto: WebCrypto has no XChaCha20-Poly1305 secret box: no form of it, synchronous or asynchronous, runs on the browser's backend, on which only AES-GCM seals and opens. The backends that have it: sodium (native, wasip2, wasip3, emscripten).}}
// clang-format on
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/secret_key_encryption/secretbox.hpp>

#include <array>
#include <cstdint>

namespace {

namespace crypto = webcpp::crypto;
/** The construction on the browser's backend. */
using cipher =
    crypto::secret_key_encryption::secretbox_xchacha20poly1305<crypto::backends::browser>;

}  // namespace

int main() {
    std::array<std::uint8_t, 32> const key{};
    return cipher::from_key(key).has_value() ? 0 : 1;
}
