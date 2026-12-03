// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// An Ed25519 signature encoded in formats::der does not compile on MSVC. The text is checked on
// clang, in test/messages/der_on_ed25519.
#include <webcpp/codecs.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/ed25519/formats.hpp>
#include <webcpp/crypto/formats.hpp>

int main() {
    namespace codecs = webcpp::codecs;
    namespace crypto = webcpp::crypto;
    auto const encoded = codecs::encode(crypto::formats::der, crypto::curves::ed25519::signature{});
    return encoded ? 0 : 1;
}
