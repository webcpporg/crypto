// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The member encode of an Ed25519 signature in formats::der, which calls codecs::encode, stops at
// the pair's own reason (one-verb's D1, D2), with the sentence that says its 64 bytes are the
// signature, as codecs::encode does (der_on_ed25519), and with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/formats.hpp:* {{webcpp::crypto: Ed25519 and BIP340 signatures have no DER form; their 64 bytes are the signature}}
// clang-format on
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/ed25519/formats.hpp>
#include <webcpp/crypto/formats.hpp>

int main() {
    namespace crypto = webcpp::crypto;
    crypto::curves::ed25519::signature const signature{};
    auto const encoded = signature.encode(crypto::formats::der);
    return encoded ? 0 : 1;
}
