// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A P-256 public key decoded through codecs' basic_armor with the PKCS#8's label over its SPKI
// does not compile on MSVC. The text is checked on clang, in test/messages/pem_other_basic_armor.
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
