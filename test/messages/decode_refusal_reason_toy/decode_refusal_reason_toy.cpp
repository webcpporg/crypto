// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// codecs::decode of the toy point from its raw(xonly), a form it encodes and does not decode
// into, stops at the pair's reason of decoding alone (decode_refusal_reason_v, F14's direction):
// the sentence secp256k1's x-only form will give, and with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/formats.hpp:* {{webcpp::crypto: an x-only key decodes into curves::secp256k1::xonly_public_key}}
// clang-format on

#include "../../support/formats_toy.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/formats.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace codecs = webcpp::codecs;
    namespace crypto = webcpp::crypto;
    std::array<std::uint8_t, 4> const bytes{};
    auto const decoded = codecs::decode<crypto::test::toy_point>(
        crypto::formats::raw(crypto::formats::xonly), bytes);
    return decoded ? 0 : 1;
}
