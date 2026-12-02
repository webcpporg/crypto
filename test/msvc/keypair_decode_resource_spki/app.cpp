// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A secp256k1 key pair's decode with a memory resource of formats::spki does not compile on
// MSVC. The text is checked on clang, in test/messages/keypair_decode_resource_spki.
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
