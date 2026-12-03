// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fuzz target of secp256k1's PKCS#8 decoder (curves/secp256k1/formats.hpp): every input is
// decoded as a key pair's PKCS#8, a secret format, through codecs::decode, with no heap (the key
// pair's context from secp256k1_resource.hpp's blocks); what decodes encodes back to the same
// bytes, and the key pair's buffers are wiped (target.hpp's fuzz_decode).

#include "secp256k1_resource.hpp"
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
    webcpp::crypto::test::lend_context_resource();
    webcpp::crypto::test::fuzz_decode<secp::keypair>(formats::pkcs8, input);
    return 0;
}
