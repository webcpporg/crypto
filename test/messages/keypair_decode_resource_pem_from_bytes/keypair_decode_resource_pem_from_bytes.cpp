// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A secp256k1 key pair's decode with a memory resource of formats::pem(formats::pkcs8) from bytes,
// not a text, stops with the sentence that names the text it takes, and with that error alone
// (curves/secp256k1/formats.hpp).

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/curves/secp256k1/formats.hpp:* {{webcpp::crypto: a PEM decodes from a text: a std::string_view, or a contiguous sized range of char}}
// clang-format on
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1/formats.hpp>
#include <webcpp/crypto/formats.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory_resource>
#include <span>

int main() {
    namespace crypto = webcpp::crypto;
    std::array<std::uint8_t, 4> const bytes{0x2d, 0x2d, 0x2d, 0x2d};
    std::array<std::byte, 1024> storage{};
    std::pmr::monotonic_buffer_resource arena(storage.data(), storage.size(),
                                              std::pmr::null_memory_resource());
    auto const decoded = crypto::curves::secp256k1::keypair::decode(
        crypto::formats::pem(crypto::formats::pkcs8), std::span<std::uint8_t const>{bytes}, &arena);
    return decoded ? 0 : 1;
}
