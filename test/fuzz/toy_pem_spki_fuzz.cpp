// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fuzz target of the tests' toy public key in pem(spki) (support/formats_toy.hpp): every input
// is a text decoded in place through crypto::decode, with no heap; what decodes encodes back to the
// text's lines as the armor writes them (target.hpp's fuzz_decode). The toy proves the lane's PEM
// path before any curve registers into it; each curve's pem(spki) and pem(pkcs8) targets call the
// same check.

#include "target.hpp"

#include "../support/formats_toy.hpp"

#include <webcpp/crypto/formats.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

// NOLINTNEXTLINE(readability-identifier-naming): libFuzzer's name for the target
extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
    namespace formats = webcpp::crypto::formats;
    webcpp::crypto::test::fuzz_decode<webcpp::crypto::test::toy_key>(formats::pem(formats::spki),
                                                                     std::span{data, size});
    return 0;
}
