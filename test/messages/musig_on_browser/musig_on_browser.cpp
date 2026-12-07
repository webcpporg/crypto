// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// MuSig2, a module of secp256k1, on the browser's backend, which WebCrypto lacks (design D12): the
// module's generated refusal names libsecp256k1, the backend that has it, and is the build's one
// error (T108).

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/curves/secp256k1/musig.hpp:* {{webcpp::crypto: browser has no MuSig2. The backends that have it: secp256k1 (native, wasip2, wasip3, emscripten).}}
// clang-format on
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/curves/secp256k1/musig.hpp>

#include <array>
#include <cstdint>

int main() {
    std::array<std::uint8_t, 66> const encoded{};
    auto const nonce = webcpp::crypto::curves::secp256k1::musig::parse_public_nonce<
        webcpp::crypto::backends::browser>(encoded);
    return nonce ? 0 : 1;
}
