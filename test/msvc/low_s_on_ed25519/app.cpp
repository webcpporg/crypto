// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// An Ed25519 signature given low_s(): only an ECDSA signature has low S, so the call does not
// compile on MSVC. The text is checked on clang, in test/messages/low_s_on_ed25519.
#include <webcpp/crypto/curves/ed25519.hpp>

int main() {
    webcpp::crypto::curves::ed25519::signature const signature{};
    return signature.low_s().has_value() ? 0 : 1;
}
