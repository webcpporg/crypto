// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// codecs::encode of an Ed25519 public key in codecs' hex, a format that is not crypto's, stops at
// codecs' refusal of a format the type does not have (one-verb's D2, R4: crypto declares the key to
// codecs): codecs' fixed text, and the failed requirement, which names the key's
// codecs::format_list, and with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/contract.hpp:* {{webcpp::codecs::detail::format_listed<webcpp::codecs::formats::hex_t, webcpp::crypto::curves::ed25519::public_key, webcpp::codecs::format_list<webcpp::crypto::formats::raw_t<webcpp::crypto::formats::default_form_t>, webcpp::crypto::formats::spki_t<webcpp::crypto::formats::default_form_t>, webcpp::codecs::over<webcpp::codecs::formats::basic_armor<webcpp::crypto::detail::pem_label<webcpp::crypto::formats::spki_t<webcpp::crypto::formats::default_form_t>>>, webcpp::crypto::formats::spki_t<webcpp::crypto::formats::default_form_t>, std::allocator<unsigned char>>>>': webcpp::codecs: this type has no such format; the formats it has are the format_list named in this assertion}}
// clang-format on
#include <webcpp/codecs.hpp>
#include <webcpp/codecs/hex.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/ed25519/formats.hpp>
#include <webcpp/crypto/formats.hpp>

namespace ed25519 = webcpp::crypto::curves::ed25519;

bool written(ed25519::public_key const& key) {
    namespace codecs = webcpp::codecs;
    return codecs::encode(codecs::formats::hex, key).has_value();
}

int main() {
    return 0;
}
