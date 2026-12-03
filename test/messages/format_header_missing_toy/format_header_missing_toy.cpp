// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A program that includes the toy types without the part that declares their formats, as a program
// that includes a curve's header and not its formats header, encodes a toy key: crypto's
// declaration to codecs names the formats header of the toy's curve, Ed25519's, which it borrows
// (design D3), and with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/formats.hpp:* {{webcpp::crypto: include <webcpp/crypto/curves/ed25519/formats.hpp> to encode or decode this type}}
// clang-format on

#define WEBCPP_TEST_CRYPTO_TOY_FORMATS_UNDECLARED
#include "../../support/formats_toy.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/formats.hpp>

int main() {
    namespace codecs = webcpp::codecs;
    namespace crypto = webcpp::crypto;
    auto const encoded = codecs::encode(crypto::formats::raw, crypto::test::toy_key{});
    return encoded ? 0 : 1;
}
