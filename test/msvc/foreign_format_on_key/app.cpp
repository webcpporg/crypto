// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// An Ed25519 public key encoded in codecs' hex does not compile on MSVC. The text is checked on
// clang, in test/messages/foreign_format_on_key.
#include <webcpp/codecs.hpp>
#include <webcpp/codecs/hex.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/ed25519/formats.hpp>
#include <webcpp/crypto/formats.hpp>

namespace ed25519 = webcpp::crypto::curves::ed25519;

bool written(ed25519::public_key const& key) {
    namespace codecs = webcpp::codecs;
    return codecs::encode(codecs::formats::hex, key).has_value();
}

int main() {
    return 0;
}
