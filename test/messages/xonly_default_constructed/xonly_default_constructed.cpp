// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// An x-only public key is never unset (design D12, R30): libsecp256k1 aborts on an unset key, so
// curves::secp256k1::xonly_public_key has no default constructor, and a program that declares one
// without a value stops there, with that error alone. A key comes from from_bytes, a public key's
// xonly(), a key pair's xonly_public_key() or MuSig2's aggregate key.

#include <webcpp/crypto/curves/secp256k1.hpp>

int main() {
    // clang-format off
    // expected-error@+1 {{no matching constructor for initialization of 'webcpp::crypto::curves::secp256k1::xonly_public_key'}}
    webcpp::crypto::curves::secp256k1::xonly_public_key unset_key;
    // clang-format on
    return unset_key.bytes()[0];
}
