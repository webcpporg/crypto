// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fuzz target of P-256's PEM of a PKCS#8 (curves/p256/formats.hpp): every input is a text
// decoded in place through codecs::decode, codecs' over, a secret format, with no heap; what
// decodes encodes back to the text's lines as the armor writes them, and codecs' intermediate, the
// payload's bytes, is wiped on every path within the PKCS#8's decode bound, none made past it,
// input_too_long (target.hpp's fuzz_decode).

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
    webcpp::crypto::test::fuzz_decode<p256::keypair>(formats::pem(formats::pkcs8), input);
    return 0;
}
