// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A kx key pair on the browser's backend, which WebCrypto lacks (design D12): the family's
// generated refusal names the native backends that have it and is the build's one error.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/key_exchange/kx.hpp:* {{webcpp::crypto: browser has no crypto_kx. The backends that have it: sodium (native, wasip2, wasip3, emscripten).}}
// clang-format on
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/key_exchange/kx.hpp>

#include <array>
#include <cstdint>

namespace {

namespace crypto = webcpp::crypto;

}  // namespace

int main() {
    std::array<std::uint8_t, 32> const seed{};
    return crypto::key_exchange::kx_keypair<crypto::backends::browser>::derive_from_seed(seed) ? 0
                                                                                               : 1;
}
