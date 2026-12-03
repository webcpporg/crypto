// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A P-256 public key encoded through codecs' armor labelled CERTIFICATE over its SPKI does not
// compile on MSVC. The text is checked on clang, in test/messages/pem_other_armor.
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
