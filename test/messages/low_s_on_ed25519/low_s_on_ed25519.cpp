// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// An Ed25519 signature given low_s(): only an ECDSA signature has low S, so the member's
// constraint (Tag::ecdsa) is not satisfied and the call does not compile (design D10).

#include <webcpp/crypto/curves/ed25519.hpp>

int main() {
    webcpp::crypto::curves::ed25519::signature const signature{};
    // expected-error@+1 {{invalid reference to function 'low_s': constraints not satisfied}}
    return signature.low_s().has_value() ? 0 : 1;
}
