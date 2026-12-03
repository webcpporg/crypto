// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fuzz target of Ed25519's raw decoders (curves/ed25519/formats.hpp): every input is decoded
// as a public key's 32 bytes, a key pair's seed, a secret format, and a signature's 64 bytes,
// through codecs::decode, with no heap; what decodes encodes back to the same bytes, and the key
// pair's buffers are wiped (target.hpp's fuzz_decode).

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
    webcpp::crypto::test::fuzz_decode<ed25519::public_key>(formats::raw, input);
    webcpp::crypto::test::fuzz_decode<ed25519::keypair>(formats::raw, input);
    webcpp::crypto::test::fuzz_decode<ed25519::signature>(formats::raw, input);
    return 0;
}
