// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// formats::pem of der, a format that is no DER key, stops the build with the text that says what
// PEM carries (design D1), and with that error alone: given to codecs' verbs and to a key's member
// on a public key, of which der is no format, too.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/formats.hpp:* {{webcpp::crypto: PEM carries a DER key: pem(formats::spki) or pem(formats::pkcs8)}}
// clang-format on

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1/formats.hpp>
#include <webcpp/crypto/formats.hpp>

#include <string_view>

namespace {

namespace codecs = webcpp::codecs;
namespace formats = webcpp::crypto::formats;
namespace secp256k1 = webcpp::crypto::curves::secp256k1;

/** The format through every verb and the member, on a public key; compiled, never called. */
[[maybe_unused]] bool converted(secp256k1::public_key const& key) {
    auto const format = formats::pem(formats::der);
    auto const encoded = codecs::encode(format, key);
    auto const member_encoded = key.encode(format);
    auto const decoded = codecs::decode<secp256k1::public_key>(format, std::string_view{});
    auto const member_decoded = secp256k1::public_key::decode(format, std::string_view{});
    return encoded.has_value() || member_encoded.has_value() || decoded.has_value() ||
           member_decoded.has_value();
}

}  // namespace

int main() {
    auto const format = formats::pem(formats::der);
    return format.outer.label().empty() ? 0 : 1;
}
