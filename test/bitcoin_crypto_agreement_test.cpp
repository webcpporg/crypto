// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include <sodium/core.h>
#include <sodium/crypto_aead_chacha20poly1305.h>
#include <webcpp/crypto/backends/bitcoin_crypto.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <span>

namespace {
using aead =
    webcpp::crypto::ciphers::combined_chacha20_poly1305<webcpp::crypto::backends::bitcoin_crypto>;
using byte = std::uint8_t;

// Deterministic test fixtures. Use a distinct nonce per message length.
bool compare(std::size_t size) {
    std::array<byte, 32> key{};
    std::array<byte, 12> nonce{};
    std::array<byte, 65> associated{};
    std::array<byte, 2048> plain{};
    std::array<byte, 2048 + aead::tag_size> oracle{};
    std::array<byte, 2048 + aead::tag_size + 2> storage{};
    for (std::size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<byte>(i + 11);
    }
    for (std::size_t i = 0; i < nonce.size(); ++i) {
        nonce[i] = static_cast<byte>((size >> (8 * (i % 2))) + (13 * i));
    }
    for (std::size_t i = 0; i < associated.size(); ++i) {
        associated[i] = static_cast<byte>((5 * i) + size);
    }
    for (std::size_t i = 0; i < size; ++i) {
        plain[i] = static_cast<byte>((17 * i) + size);
    }
    auto const aad = std::span(associated).first(size % associated.size());
    unsigned long long written{};
    if (crypto_aead_chacha20poly1305_ietf_encrypt(oracle.data(), &written, plain.data(), size,
                                                  aad.data(), aad.size(), nullptr, nonce.data(),
                                                  key.data()) != 0 ||
        written != size + aead::tag_size) {
        return false;
    }
    storage.fill(0xa5);
    auto const frame = std::span(storage).subspan(1, written);
    std::copy_n(plain.begin(), size, frame.begin());
    if (!aead::seal(key, nonce, aad, frame) ||
        !std::ranges::equal(frame, std::span(oracle).first(written))) {
        return false;
    }
    auto result = aead::open(key, nonce, aad, frame);
    if (!result || !std::ranges::equal(*result, std::span(plain).first(size))) {
        return false;
    }
    std::copy_n(oracle.begin(), written, frame.begin());
    frame[size + (size % aead::tag_size)] ^= 1U;
    auto const rejected = aead::open(key, nonce, aad, frame);
    return !rejected && rejected.error() == webcpp::crypto::error::authentication_failed &&
           std::ranges::all_of(frame.first(size), [](byte b) { return b == 0; }) &&
           storage.front() == 0xa5 && storage[written + 1] == 0xa5;
}
}  // namespace

int main() {
    if (sodium_init() < 0) {
        return 1;
    }
    for (std::size_t size = 0; size <= 2048; ++size) {
        if (!compare(size)) {
            static_cast<void>(std::fprintf(stderr, "FAIL AEAD length %zu\n", size));
            return 1;
        }
    }
    return 0;
}
