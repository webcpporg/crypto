// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// curves::secp256k1::recover of crypto::signing_schemes::ecdsa_sha256, a scheme that is not
// recoverable, in the arity before the verification policies, stops with the message that names
// the two schemes recover takes and its policy, and with that error alone. On MSVC the compile
// fails; the text is checked on clang, in test/messages/recover_ecdsa_without_policy.
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/signing.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace crypto = webcpp::crypto;
    std::array<std::uint8_t, 32> const seed{1};
    std::array<std::uint8_t, 5> const message{'h', 'e', 'l', 'l', 'o'};
    auto const made = crypto::curves::secp256k1::keypair::from_secret(seed);
    if (!made) {
        return 1;
    }
    auto const signature = made->sign(crypto::signing_schemes::ecdsa_sha256, message);
    if (!signature) {
        return 1;
    }
    return crypto::curves::secp256k1::recover(crypto::signing_schemes::ecdsa_sha256, *signature,
                                              message)
               ? 0
               : 1;
}
