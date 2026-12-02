// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The MSVC twin of test/messages/secp256k1_tweak_names_removed/secp256k1_tweak_names_removed.cpp:
// the same program does not compile on MSVC, whose text is not checked; clang checks it there.
//
// crypto spells out the names libsecp256k1 abbreviates (design D12, owner decision 14):
// secp256k1's tweaks are public_key_tweak_add, public_key_tweak_mul, public_key_negate,
// public_key_combine, secret_key_tweak_add, secret_key_tweak_mul and secret_key_negate, with no
// alias left at libsecp256k1's names. A program that still names one stops there, with those seven
// errors alone, although tweak.hpp is included. Each text is a substring: clang may add "did you
// mean" with the new name.

#include <webcpp/crypto/curves/secp256k1/tweak.hpp>

// clang-format off
using webcpp::crypto::curves::secp256k1::pubkey_tweak_add;
using webcpp::crypto::curves::secp256k1::pubkey_tweak_mul;
using webcpp::crypto::curves::secp256k1::pubkey_negate;
using webcpp::crypto::curves::secp256k1::pubkey_combine;
using webcpp::crypto::curves::secp256k1::seckey_tweak_add;
using webcpp::crypto::curves::secp256k1::seckey_tweak_mul;
using webcpp::crypto::curves::secp256k1::seckey_negate;
// clang-format on

int main() {
    return 0;
}
