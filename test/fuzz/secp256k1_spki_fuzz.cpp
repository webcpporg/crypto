// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fuzz target of secp256k1's SPKI decoders (curves/secp256k1/formats.hpp): every input is
// decoded as RFC 5480's SPKI around the compressed point (56 bytes) and around the uncompressed one
// (88), through crypto::decode, with no heap; what decodes encodes back to the same bytes
// (target.hpp's fuzz_decode); the default form decodes as the named form of the input's size.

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
    webcpp::crypto::test::fuzz_decode<secp::public_key>(formats::spki(formats::compressed), input);
    webcpp::crypto::test::fuzz_decode<secp::public_key>(formats::spki(formats::uncompressed),
                                                        input);
    webcpp::crypto::test::same_as_named<secp::public_key>(
        formats::spki, formats::spki(formats::compressed), formats::spki(formats::uncompressed),
        input, formats::max_encoded_size<formats::spki_t<formats::compressed_t>, secp::public_key>);
    return 0;
}
