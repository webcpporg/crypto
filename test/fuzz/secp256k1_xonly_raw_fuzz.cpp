// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fuzz target of the x-only key's raw decoder (curves/secp256k1/formats.hpp): every input is
// decoded as a BIP340 x-only key, by default and as raw(xonly), through codecs::decode, with no
// heap; what decodes encodes back to the same bytes (target.hpp's fuzz_decode), and both forms
// decode alike.

#include "target.hpp"

#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1/formats.hpp>
#include <webcpp/crypto/formats.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

// NOLINTNEXTLINE(readability-identifier-naming): libFuzzer's name for the target
extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
    namespace formats = webcpp::crypto::formats;
    namespace secp = webcpp::crypto::curves::secp256k1;
    std::span<std::uint8_t const> const input{data, size};
    webcpp::crypto::test::fuzz_decode<secp::xonly_public_key>(formats::raw, input);
    webcpp::crypto::test::fuzz_decode<secp::xonly_public_key>(formats::raw(formats::xonly), input);
    auto const by_default = webcpp::codecs::decode<secp::xonly_public_key>(formats::raw, input);
    auto const by_name =
        webcpp::codecs::decode<secp::xonly_public_key>(formats::raw(formats::xonly), input);
    webcpp::crypto::test::fuzz_detail::expect(
        by_default.has_value() == by_name.has_value() &&
            (by_default ? *by_default == *by_name : by_default.error() == by_name.error()),
        "raw and raw(xonly) decode otherwise");
    return 0;
}
