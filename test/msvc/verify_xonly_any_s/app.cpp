// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// crypto::signing_schemes::schnorr against an x-only key under a policy BIP340 does not take,
// member and free, does not compile on MSVC. The text is checked on clang, in
// test/messages/verify_xonly_any_s.
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/signing.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace crypto = webcpp::crypto;
    namespace secp256k1 = webcpp::crypto::curves::secp256k1;
    std::array<std::uint8_t, 32> const seed{1};
    std::array<std::uint8_t, 5> const message{'h', 'e', 'l', 'l', 'o'};
    auto const made = secp256k1::keypair::from_secret(seed);
    if (!made) {
        return 1;
    }
    auto const xonly_key = made->xonly_public_key();
    auto const signature = made->sign(crypto::signing_schemes::schnorr, message);
    if (!xonly_key || !signature) {
        return 1;
    }
    auto const member =
        xonly_key->verify(crypto::signing_schemes::schnorr, crypto::verification_policies::any_s,
                          *signature, message);
    auto const free_form =
        crypto::verify(crypto::signing_schemes::schnorr, crypto::verification_policies::low_s_only,
                       *signature, message, *xonly_key);
    return member && free_form ? 0 : 1;
}
