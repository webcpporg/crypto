// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// crypto::decode of a PEM pair of crypto's from bytes, not a text, stops in codecs' typed decode,
// where the PEM's value codec, codecs' over, decodes from text (codecs' ruling R25), and with that
// error alone; its requirement names the input's type and the PEM's.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/codecs/detail/core/contract.hpp:* {{static assertion failed due to requirement 'webcpp::codecs::detail::converts<std::span<const unsigned char, 18446744073709551615>, webcpp::codecs::over<webcpp::codecs::formats::armor_t, webcpp::crypto::formats::spki_t<webcpp::crypto::formats::default_form_t>, std::allocator<unsigned char>>>': webcpp::codecs: this value codec decodes from text: a std::string_view, or a contiguous sized range of char}}
// clang-format on

#include "../../support/formats_toy.hpp"

#include <webcpp/crypto/formats.hpp>

#include <array>
#include <cstdint>
#include <span>

int main() {
    namespace crypto = webcpp::crypto;
    std::array<std::uint8_t, 4> const bytes{};
    auto const decoded = crypto::decode<crypto::test::toy_key>(
        crypto::formats::pem(crypto::formats::spki), std::span<std::uint8_t const>(bytes));
    return decoded ? 0 : 1;
}
