// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include <webcpp/crypto/backends/bitcoin_crypto.hpp>

#include <crypto/chacha20.h>
#include <crypto/chacha20poly1305.h>
#include <crypto/common.h>
#include <crypto/poly1305.h>

extern "C" void WEBCPP_CRYPTO_DETAIL_BITCOIN_CANARY() noexcept {}

namespace webcpp::crypto::detail::bitcoin {
namespace {
static_assert(ChaCha20::KEYLEN == key_view::extent && Poly1305::KEYLEN == key_view::extent);
static_assert(AEADChaCha20Poly1305::EXPANSION == families::chacha20_poly1305::tag_size);
static_assert(Poly1305::TAGLEN == 16 && nonce_view::extent == 12);

ChaCha20::Nonce96 decode(nonce_view nonce) noexcept {
    return {ReadLE32(nonce.data()), ReadLE64(nonce.data() + 4)};
}
}  // namespace

void apply(key_view key, nonce_view nonce, std::uint32_t counter, bytes data) noexcept {
    read_canary(WEBCPP_CRYPTO_DETAIL_CTAES_CANARY);
    ChaCha20 cipher(std::as_bytes(key));
    cipher.Seek(decode(nonce), counter);
    cipher.Crypt(std::as_bytes(data), std::as_writable_bytes(data));
}

void authenticate(key_view key, input message, std::span<byte, 16> tag) noexcept {
    read_canary(WEBCPP_CRYPTO_DETAIL_CTAES_CANARY);
    Poly1305 mac(std::as_bytes(key));
    if (!message.empty()) {
        mac.Update(std::as_bytes(message));
    }
    mac.Finalize(std::as_writable_bytes(tag));
    secure::erase_secret(std::span{&mac, 1});
}

void seal(key_view key, nonce_view nonce, input aad, bytes frame) noexcept {
    read_canary(WEBCPP_CRYPTO_DETAIL_CTAES_CANARY);
    AEADChaCha20Poly1305 cipher(std::as_bytes(key));
    auto const buffer = std::as_writable_bytes(frame);
    cipher.Encrypt(buffer.first(buffer.size() - AEADChaCha20Poly1305::EXPANSION),
                   std::as_bytes(aad), decode(nonce), buffer);
}

bool open(key_view key, nonce_view nonce, input aad, bytes frame) noexcept {
    read_canary(WEBCPP_CRYPTO_DETAIL_CTAES_CANARY);
    AEADChaCha20Poly1305 cipher(std::as_bytes(key));
    auto const buffer = std::as_writable_bytes(frame);
    return cipher.Decrypt(buffer, std::as_bytes(aad), decode(nonce),
                          buffer.first(buffer.size() - AEADChaCha20Poly1305::EXPANSION));
}
}  // namespace webcpp::crypto::detail::bitcoin
