// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fuzz target of P-256's raw decoders (curves/p256/formats.hpp): every input is decoded as a
// public key's point, compressed (33 bytes, BearSSL's square root) and uncompressed (65
// bytes), and as a key pair's scalar, a secret format, through crypto::decode, with no heap; what
// decodes encodes back to the same bytes, and the key pair's buffers are wiped (target.hpp's
// fuzz_decode); the default form decodes as the named form of the input's size (its
// same_as_named).

#include "target.hpp"

#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/p256/formats.hpp>
#include <webcpp/crypto/formats.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

// NOLINTNEXTLINE(readability-identifier-naming): libFuzzer's name for the target
extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
    namespace formats = webcpp::crypto::formats;
    namespace p256 = webcpp::crypto::curves::p256;
    std::span<std::uint8_t const> const input{data, size};
    webcpp::crypto::test::fuzz_decode<p256::public_key>(formats::raw(formats::compressed), input);
    webcpp::crypto::test::fuzz_decode<p256::public_key>(formats::raw(formats::uncompressed), input);
    webcpp::crypto::test::same_as_named<p256::public_key>(
        formats::raw, formats::raw(formats::compressed), formats::raw(formats::uncompressed), input,
        formats::max_encoded_size<formats::raw_t<formats::compressed_t>, p256::public_key>);
    webcpp::crypto::test::fuzz_decode<p256::keypair>(formats::raw, input);
    return 0;
}
