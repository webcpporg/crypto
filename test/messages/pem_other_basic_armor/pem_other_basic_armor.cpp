// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// codecs::decode of a P-256 public key through codecs' basic_armor with the label of a PKCS#8,
// PRIVATE KEY, in its type, over the key's SPKI, an armor over a DER format of a key whose label is
// not the inner format's, stops at crypto's reason (one-verb's D2, R5): a key's PEM is
// formats::pem(F), whose label is the inner format's, and with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/formats.hpp:* {{webcpp::crypto: a key's PEM is formats::pem(formats::spki) or formats::pem(formats::pkcs8), whose label is the inner format's}}
// clang-format on
#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/p256/formats.hpp>
#include <webcpp/crypto/formats.hpp>

#include <string_view>

int main() {
    namespace codecs = webcpp::codecs;
    namespace crypto = webcpp::crypto;
    using private_label_over_spki = codecs::over<
        codecs::formats::basic_armor<crypto::detail::pem_label<crypto::formats::pkcs8_t>>,
        crypto::formats::spki_t<>>;
    std::string_view const text = "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n";
    auto const decoded = codecs::decode<crypto::curves::p256::public_key>(
        private_label_over_spki{{}, crypto::formats::spki}, text);
    return decoded ? 0 : 1;
}
