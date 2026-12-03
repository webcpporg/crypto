// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fuzz target of Ed25519's PEM of an SPKI (curves/ed25519/formats.hpp): every input is a text
// decoded in place through codecs::decode, with no heap; what decodes encodes back to the text's
// lines as the armor writes them (target.hpp's fuzz_decode).

#include "target.hpp"

#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/ed25519/formats.hpp>
#include <webcpp/crypto/formats.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

// NOLINTNEXTLINE(readability-identifier-naming): libFuzzer's name for the target
extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
    namespace formats = webcpp::crypto::formats;
    namespace ed25519 = webcpp::crypto::curves::ed25519;
    std::span<std::uint8_t const> const input{data, size};
    webcpp::crypto::test::fuzz_decode<ed25519::public_key>(formats::pem(formats::spki), input);
    return 0;
}
