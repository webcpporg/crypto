// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// codecs::encode of a P-256 public key through codecs' armor labelled CERTIFICATE over its SPKI, a
// hand-built armor over a DER format of a key that is not formats::pem(formats::spki), stops at
// crypto's reason (one-verb's D2, R5): a key's PEM is formats::pem(F), whose label is the inner
// format's (owner decision 1, through codecs' verbs), and with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/formats.hpp:* {{webcpp::crypto: a key's PEM is formats::pem(formats::spki) or formats::pem(formats::pkcs8), whose label is the inner format's}}
// clang-format on
#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/p256/formats.hpp>
#include <webcpp/crypto/formats.hpp>

namespace p256 = webcpp::crypto::curves::p256;

bool written(p256::public_key const& key) {
    namespace codecs = webcpp::codecs;
    namespace crypto = webcpp::crypto;
    return codecs::encode(
               codecs::over{codecs::formats::armor("CERTIFICATE"), crypto::formats::spki}, key)
        .has_value();
}

int main() {
    return 0;
}
