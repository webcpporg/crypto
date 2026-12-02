// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A secp256k1 key pair's decode with a memory resource of formats::pkcs8 from a text, not bytes,
// stops with the sentence that names the bytes it takes, and with that error alone
// (curves/secp256k1/formats.hpp).

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/curves/secp256k1/formats.hpp:* {{webcpp::crypto: a key pair decodes from bytes: a std::span<std::uint8_t const>, or what converts to one}}
// clang-format on
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1/formats.hpp>
#include <webcpp/crypto/formats.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory_resource>
#include <string_view>

int main() {
    namespace crypto = webcpp::crypto;
    std::string_view const text = "-----BEGIN PRIVATE KEY-----";
    std::array<std::byte, 1024> storage{};
    std::pmr::monotonic_buffer_resource arena(storage.data(), storage.size(),
                                              std::pmr::null_memory_resource());
    auto const decoded =
        crypto::curves::secp256k1::keypair::decode(crypto::formats::pkcs8, text, &arena);
    return decoded ? 0 : 1;
}
