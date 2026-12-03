// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fuzz target of secp256k1's DER decoder (curves/secp256k1/formats.hpp): every input is decoded
// as an ECDSA signature's strict DER (BIP66, libsecp256k1's parser) through codecs::decode, with no
// heap; what decodes encodes back to the same bytes, the one strict DER of its r and s
// (target.hpp's fuzz_decode); and as the raw forms of the three signatures, 64 and 65 bytes.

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
    webcpp::crypto::test::fuzz_decode<secp::ecdsa_signature>(formats::der, input);
    webcpp::crypto::test::fuzz_decode<secp::ecdsa_signature>(formats::raw, input);
    webcpp::crypto::test::fuzz_decode<secp::recoverable_signature>(formats::raw, input);
    webcpp::crypto::test::fuzz_decode<secp::schnorr_signature>(formats::raw, input);
    return 0;
}
