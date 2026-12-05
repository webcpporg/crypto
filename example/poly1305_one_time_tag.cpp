// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Poly1305 alone, the one-time authenticator: RFC 8439 section 2.5.2's key and message give the
// section's 16-byte tag, printed in hex and compared with the RFC's; verify accepts the tag
// received and refuses it with one bit flipped. Its key authenticates this one message and never
// a second: a protocol derives a fresh key per message (RFC 8439's AEAD takes it from ChaCha20's
// keystream), and a key used for many messages takes webcpp::hash's HMAC.
//
// tag::program[]
#include <webcpp/crypto/authenticators/poly1305.hpp>
#include <webcpp/crypto/error.hpp>

#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <span>
#include <string>
#include <string_view>

namespace crypto = webcpp::crypto;
using poly1305 = crypto::authenticators::poly1305<>;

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

// What verify said: accepted, or the error's message.
void print_verdict(char const* label, boost::system::result<void> const& verdict) {
    std::string const said = verdict ? "accepted" : verdict.error().message();
    std::printf("verify, %s: %s\n", label, said.c_str());
}

}  // namespace

int main() {
    // RFC 8439 section 2.5.2's one-time key, r then s, and message: public test data. A real
    // key is derived for one message and wiped after it.
    auto const key = from_hex<poly1305::key_size>(
        "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
    std::string_view const text = "Cryptographic Forum Research Group";
    std::span const message(reinterpret_cast<std::uint8_t const*>(text.data()), text.size());
    auto const expected = from_hex<poly1305::tag_size>("a8061dc1305136c6c22b8baf0c0127a9");

    // The tag: static, the key given to the call, no object kept.
    auto const tag = poly1305::authenticate(key, message);
    if (!tag) {
        return 1;
    }
    std::printf("message: %.*s\ntag: ", static_cast<int>(text.size()), text.data());
    for (std::uint8_t const byte : *tag) {
        std::printf("%02x", static_cast<unsigned>(byte));
    }
    std::printf("\nRFC 8439 section 2.5.2's tag: %s\n",
                std::ranges::equal(*tag, expected) ? "yes" : "no");

    // The receiver recomputes the tag and compares it in constant time.
    print_verdict("the tag received", poly1305::verify(key, message, *tag));
    auto forged = *tag;
    forged.data()[0] ^= 0x01U;
    print_verdict("one bit of the tag flipped", poly1305::verify(key, message, forged));
    return 0;
}

// end::program[]
