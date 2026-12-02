// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fuzz target of secp256k1's PEM of an SPKI (curves/secp256k1/formats.hpp): every input is a
// text decoded in place through crypto::decode, around the compressed and the uncompressed point,
// with no heap; what decodes encodes back to the text's lines as the armor writes them
// (target.hpp's fuzz_decode); the default form decodes as the named form does.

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
    webcpp::crypto::test::fuzz_decode<secp::public_key>(
        formats::pem(formats::spki(formats::compressed)), input);
    webcpp::crypto::test::fuzz_decode<secp::public_key>(
        formats::pem(formats::spki(formats::uncompressed)), input);
    webcpp::crypto::test::same_as_named_text<secp::public_key>(
        formats::pem(formats::spki), formats::pem(formats::spki(formats::compressed)),
        formats::pem(formats::spki(formats::uncompressed)), input);
    return 0;
}
