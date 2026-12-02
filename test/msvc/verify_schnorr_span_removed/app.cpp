// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// crypto::verify of crypto::signing_schemes::schnorr over a 32-byte span does not compile on
// MSVC: the overload is removed. The text is checked on clang, in
// test/messages/verify_schnorr_span_removed.
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/signing.hpp>

#include <array>
#include <cstdint>
#include <span>

int main() {
    namespace crypto = webcpp::crypto;
    crypto::curves::secp256k1::schnorr_signature const signature{};
    std::array<std::uint8_t, 5> const message{'h', 'e', 'l', 'l', 'o'};
    std::array<std::uint8_t, 32> const xonly_bytes{};
    return crypto::verify(crypto::signing_schemes::schnorr,
                          crypto::verification_policies::canonical, signature, message,
                          std::span<std::uint8_t const, 32>(xonly_bytes))
               ? 0
               : 1;
}
