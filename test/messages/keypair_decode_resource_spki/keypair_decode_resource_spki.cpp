// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A secp256k1 key pair's decode with a memory resource of a format the key pair does not have,
// formats::spki, stops at crypto's check of the pair, as the decode without a resource does (the
// type's list named in the failed requirement), and with that error alone
// (curves/secp256k1/formats.hpp).

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/formats.hpp:* {{webcpp::crypto: this type has no such format; the formats it has are the format_list named in this assertion}}
// clang-format on
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1/formats.hpp>
#include <webcpp/crypto/formats.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory_resource>

int main() {
    namespace crypto = webcpp::crypto;
    std::array<std::uint8_t, 88> const spki{};
    std::array<std::byte, 1024> storage{};
    std::pmr::monotonic_buffer_resource arena(storage.data(), storage.size(),
                                              std::pmr::null_memory_resource());
    auto const decoded =
        crypto::curves::secp256k1::keypair::decode(crypto::formats::spki, spki, &arena);
    return decoded ? 0 : 1;
}
