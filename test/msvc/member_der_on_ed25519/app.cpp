// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The member encode of an Ed25519 signature in formats::der does not compile on MSVC. The text is
// checked on clang, in test/messages/member_der_on_ed25519.
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/ed25519/formats.hpp>
#include <webcpp/crypto/formats.hpp>

int main() {
    namespace crypto = webcpp::crypto;
    crypto::curves::ed25519::signature const signature{};
    auto const encoded = signature.encode(crypto::formats::der);
    return encoded ? 0 : 1;
}
