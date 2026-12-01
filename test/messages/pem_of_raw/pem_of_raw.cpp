// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// formats::pem of raw, a key's own bytes and no DER, stops the build with the text that says what
// PEM carries (design D1), and with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/formats.hpp:* {{webcpp::crypto: PEM carries a DER key: pem(formats::spki) or pem(formats::pkcs8)}}
// clang-format on

#include <webcpp/crypto/formats.hpp>

int main() {
    namespace formats = webcpp::crypto::formats;
    auto const format = formats::pem(formats::raw);
    return format.outer.label().empty() ? 0 : 1;
}
