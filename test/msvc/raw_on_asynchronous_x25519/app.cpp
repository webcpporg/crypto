// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// An X25519 key pair of the stand-in asynchronous backend encoded in formats::raw does not compile
// on MSVC. The text is checked on clang, in test/messages/raw_on_asynchronous_x25519.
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
