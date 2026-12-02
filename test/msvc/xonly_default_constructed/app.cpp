// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// An x-only public key declared without a value does not compile on MSVC: it has no default
// constructor. The text is checked on clang, in test/messages/xonly_default_constructed.
#include <webcpp/crypto/curves/secp256k1.hpp>

int main() {
    webcpp::crypto::curves::secp256k1::xonly_public_key unset_key;
    return unset_key.bytes()[0];
}
