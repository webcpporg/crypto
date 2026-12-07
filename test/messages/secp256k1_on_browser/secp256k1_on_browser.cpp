// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A secp256k1 key pair on the browser's backend, which WebCrypto lacks (design D12): the family's
// generated refusal names libsecp256k1, the backend that has it, and is the build's one error.
// The asynchronous functions given such a key pair have their own tests
// (secp256k1_async_*_on_browser).

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/curves/secp256k1.hpp:* {{webcpp::crypto: browser has no secp256k1. The backends that have it: secp256k1 (native, wasip2, wasip3, emscripten).}}
// clang-format on
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/curves/secp256k1.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace crypto = webcpp::crypto;
    using keypair = crypto::curves::secp256k1::basic_keypair<crypto::backends::browser>;
    std::array<std::uint8_t, 32> const secret_key{1};
    return keypair::from_secret(secret_key) ? 0 : 1;
}
