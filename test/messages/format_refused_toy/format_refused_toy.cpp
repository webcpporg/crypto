// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// crypto::encode of the toy key in der, a format of crypto's list that the toy key does not have,
// stops at crypto's check: the fixed text, and the failed requirement, which names the type's
// format_list, so that the diagnostic says which formats the type has (design D3), and with that
// error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/formats.hpp:* {{webcpp::crypto::detail::format_list<webcpp::crypto::formats::raw_t<webcpp::crypto::formats::default_form_t>, webcpp::crypto::formats::spki_t<webcpp::crypto::formats::default_form_t>, webcpp::codecs::over<webcpp::codecs::formats::armor_t, webcpp::crypto::formats::spki_t<webcpp::crypto::formats::default_form_t>, std::allocator<unsigned char>>>>': webcpp::crypto: this type has no such format; the formats it has are the format_list named in this assertion}}
// clang-format on

#include "../../support/formats_toy.hpp"

#include <webcpp/crypto/formats.hpp>

int main() {
    namespace crypto = webcpp::crypto;
    auto const encoded = crypto::encode(crypto::formats::der, crypto::test::toy_key{});
    return encoded ? 0 : 1;
}
