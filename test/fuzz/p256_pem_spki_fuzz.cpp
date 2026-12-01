// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fuzz target of P-256's PEM of an SPKI (curves/p256/formats.hpp): every input is a text
// decoded in place through crypto::decode, around the compressed and the uncompressed point, with
// no heap; what decodes encodes back to the text's lines as the armor writes them (target.hpp's
// fuzz_decode); the default form decodes as the named form does.

#include "target.hpp"

#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/p256/formats.hpp>
#include <webcpp/crypto/formats.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

#include <string_view>

// NOLINTNEXTLINE(readability-identifier-naming): libFuzzer's name for the target
extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
    namespace formats = webcpp::crypto::formats;
    namespace p256 = webcpp::crypto::curves::p256;
    std::span<std::uint8_t const> const input{data, size};
    webcpp::crypto::test::fuzz_decode<p256::public_key>(
        formats::pem(formats::spki(formats::compressed)), input);
    webcpp::crypto::test::fuzz_decode<p256::public_key>(
        formats::pem(formats::spki(formats::uncompressed)), input);
    std::string_view const text{reinterpret_cast<char const*>(input.data()), input.size()};
    auto const by_default =
        webcpp::crypto::decode<p256::public_key>(formats::pem(formats::spki), text);
    auto const compressed = webcpp::crypto::decode<p256::public_key>(
        formats::pem(formats::spki(formats::compressed)), text);
    auto const uncompressed = webcpp::crypto::decode<p256::public_key>(
        formats::pem(formats::spki(formats::uncompressed)), text);
    // Refused by both, either named form's error is the default's: the armor's own, or the SPKI's
    // invalid_encoding, whatever the payload.
    auto const& by_name = compressed ? compressed : uncompressed;
    webcpp::crypto::test::fuzz_detail::expect(
        by_default.has_value() == by_name.has_value() &&
            (by_default ? *by_default == *by_name : by_default.error() == by_name.error()),
        "the default form decodes otherwise than the named one");
    return 0;
}
