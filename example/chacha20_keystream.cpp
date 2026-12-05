// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// ChaCha20 alone, the raw stream cipher, which authenticates nothing: RFC 8439 section 2.4.2's
// key, nonce and initial counter 1 encrypt the section's 114-byte plaintext in place, the
// ciphertext printed in hex and compared with the RFC's; the same call at the same counter gives
// the plaintext back. Data that needs more blocks than the 32-bit counter has left is refused
// with counter_overflow and left untouched. A program's own messages take chacha20_poly1305: the
// raw cipher is for a protocol that fixes its own construction and authentication, as NIP-44 does.
//
// tag::program[]
#include <webcpp/crypto/ciphers/chacha20.hpp>
#include <webcpp/crypto/error.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <span>
#include <string>
#include <string_view>

namespace crypto = webcpp::crypto;
using chacha20 = crypto::ciphers::chacha20<>;

namespace {

// The bytes of a hex text, as RFC 8439 prints its vectors.
template <std::size_t N>
std::array<std::uint8_t, N> from_hex(std::string_view text) {
    auto const nibble = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
    std::array<std::uint8_t, N> bytes{};
    for (std::size_t i = 0; i < N && (2 * i) + 1 < text.size(); ++i) {
        bytes[i] =
            static_cast<std::uint8_t>((nibble(text[2 * i]) * 16) + nibble(text[(2 * i) + 1]));
    }
    return bytes;
}

// Prints bytes in hex, 32 to a line.
void print_hex(char const* label, std::span<std::uint8_t const> bytes) {
    std::printf("%s:", label);
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        std::printf("%s%02x", i % 32 == 0 ? "\n  " : "", static_cast<unsigned>(bytes[i]));
    }
    std::printf("\n");
}

}  // namespace

int main() {
    // RFC 8439 section 2.4.2's key (the bytes 0 to 31), nonce and plaintext: public test data,
    // never a real key. A real key is drawn for the protocol's use, and a nonce is never repeated
    // under it.
    std::array<std::uint8_t, chacha20::key_size> key{};
    for (std::size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<std::uint8_t>(i);
    }
    auto const nonce = from_hex<chacha20::nonce_size>("000000000000004a00000000");
    auto const plaintext = from_hex<114>(
        "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a20"
        "4966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f722074686520"
        "6675747572652c2073756e73637265656e20776f756c642062652069742e");
    auto const expected = from_hex<114>(
        "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593d"
        "abcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16cc"
        "f806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d");

    auto cipher = chacha20::from_key(key);
    if (!cipher) {
        return 1;
    }
    // Encryption: the keystream from block counter 1 XORed into the data, in place.
    auto data = plaintext;
    if (!cipher->apply_keystream(nonce, data, 1)) {
        return 1;
    }
    print_hex("ciphertext", data);
    std::printf("RFC 8439 section 2.4.2's ciphertext: %s\n", data == expected ? "yes" : "no");
    // Decryption is the same call, at the same counter.
    if (!cipher->apply_keystream(nonce, data, 1)) {
        return 1;
    }
    print_hex("plaintext back", data);
    std::printf("the plaintext given: %s\n", data == plaintext ? "yes" : "no");

    // The counter's last block holds 64 bytes: a 65th needs a block past it.
    std::array<std::uint8_t, 65> tail{};
    tail.fill(0x2a);
    auto const kept = tail;
    auto const last = std::numeric_limits<chacha20::counter_type>::max();
    auto const refused = cipher->apply_keystream(nonce, tail, last);
    if (refused) {
        return 1;
    }
    std::string const reason = refused.error().message();
    std::printf("65 bytes from counter %lu: %s\n", static_cast<unsigned long>(last),
                reason.c_str());
    std::printf("the data untouched: %s\n", tail == kept ? "yes" : "no");
    return refused.error() == crypto::error::counter_overflow ? 0 : 1;
}

// end::program[]
