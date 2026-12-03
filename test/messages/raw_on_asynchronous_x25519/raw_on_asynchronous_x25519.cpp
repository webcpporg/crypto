// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// An X25519 key pair of a backend whose key pairs live in WebCrypto, the stand-in asynchronous
// backend (test/support/asynchronous_stand_in.hpp), encoded in formats::raw, its secret: crypto's
// declaration to codecs stops at the pair's own reason (design D7), the sentence that names
// WebCrypto's exportKey, and with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/formats.hpp:* {{webcpp::crypto: this key pair's secret lives in WebCrypto: export it with WebCrypto's exportKey, which this backend does not offer synchronously}}
// clang-format on
#include <webcpp/codecs.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/curves/x25519/formats.hpp>
#include <webcpp/crypto/formats.hpp>

#include "../../support/asynchronous_stand_in.hpp"

namespace x25519 = webcpp::crypto::curves::x25519;

bool exported(x25519::basic_keypair<stand_in_async_backend> const& key_pair) {
    namespace codecs = webcpp::codecs;
    namespace crypto = webcpp::crypto;
    return codecs::encode(crypto::formats::raw, key_pair).has_value();
}

int main() {
    return 0;
}
