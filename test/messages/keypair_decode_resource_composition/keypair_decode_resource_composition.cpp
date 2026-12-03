// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A secp256k1 key pair's decode with a memory resource of a composition codecs converts, the
// base64 of a PKCS#8 (codecs' R20), which codecs::check_conversion lets through, stops at crypto's
// sentence naming the three formats the decode with a resource takes, and with that error alone
// (curves/secp256k1/formats.hpp); codecs::decode, without a resource, decodes it.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/curves/secp256k1/formats.hpp:* {{webcpp::crypto: a key pair decodes with a memory resource from formats::raw, formats::pkcs8 or formats::pem(formats::pkcs8)}}
// clang-format on
#include <webcpp/codecs.hpp>
#include <webcpp/codecs/base64.hpp>
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1/formats.hpp>
#include <webcpp/crypto/formats.hpp>

#include <array>
#include <cstddef>
#include <memory_resource>
#include <string_view>

int main() {
    namespace codecs = webcpp::codecs;
    namespace crypto = webcpp::crypto;
    std::string_view const text = "AAAA";
    std::array<std::byte, 1024> storage{};
    std::pmr::monotonic_buffer_resource arena(storage.data(), storage.size(),
                                              std::pmr::null_memory_resource());
    auto const decoded = crypto::curves::secp256k1::keypair::decode(
        codecs::over{codecs::formats::base64, crypto::formats::pkcs8}, text, &arena);
    return decoded ? 0 : 1;
}
