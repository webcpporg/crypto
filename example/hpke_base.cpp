// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// HPKE (RFC 9180) in base mode with MLS's suite 0x0001: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256
// and AES-128-GCM, on the default backends. The recipient's key pair is derived from a seed, as
// MLS derives its tree keys; the sender seals two messages to its public key on one context, and
// sends the encapsulated key with them; the recipient opens them in order. Both contexts export
// the same secret, as MLS's external join does; a message opened out of its order is refused.
// Prints what the recipient reads and whether the exports agree.
// tag::program[]
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>
#include <webcpp/secure/constant_time_equal.hpp>

#include <array>
#include <cstdint>
#include <cstdio>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace hpke = webcpp::crypto::public_key_encryption::hpke;

// tag::suite[]
// MLS's suite 0x0001.
using mls_suite = hpke::suite<hpke::key_encapsulation::x25519_hkdf_sha256,
                              hpke::key_derivation::hkdf_sha256, hpke::cipher::aes128_gcm>;
// end::suite[]

namespace {

std::vector<std::uint8_t> bytes_of(std::string_view text) {
    return {text.begin(), text.end()};
}

void read(mls_suite::recipient_context_type& recipient, std::vector<std::uint8_t> const& ciphertext,
          std::span<std::uint8_t const> associated_data) {
    std::vector<std::uint8_t> plaintext(ciphertext.size() - mls_suite::tag_size);
    auto const opened = recipient.open(associated_data, ciphertext, plaintext);
    if (!opened) {
        std::string const reason = opened.error().message();
        std::printf("refused: %s\n", reason.c_str());
        return;
    }
    std::printf("read: %.*s\n", static_cast<int>(plaintext.size()),
                reinterpret_cast<char const*>(plaintext.data()));
}

}  // namespace

int main() {
    // The recipient's key pair, derived from 32 bytes of entropy (an MLS path secret, say).
    std::array<std::uint8_t, 32> seed{};
    seed.fill(0x2a);
    auto const recipient_keypair = mls_suite::derive_from_seed(seed);
    if (!recipient_keypair) {
        return 1;
    }
    auto const recipient_public_key = recipient_keypair->public_key();
    if (!recipient_public_key) {
        return 1;
    }
    auto const application_info = bytes_of("example group context");
    auto const associated_data = bytes_of("epoch 7");

    // tag::send[]
    // The sender: base mode, to the recipient's public key, bound to the application info.
    auto sender = mls_suite::begin_sending(*recipient_public_key, application_info);
    if (!sender) {
        return 1;
    }
    std::vector<std::vector<std::uint8_t>> sent;
    for (std::string_view const text : {"first message", "second message"}) {
        std::vector<std::uint8_t> ciphertext(text.size() + mls_suite::tag_size);
        if (!sender->seal(associated_data, bytes_of(text), ciphertext)) {
            return 1;
        }
        sent.push_back(std::move(ciphertext));
    }
    // What travels: sender->encapsulated_key().bytes() and the ciphertexts, in order.
    // end::send[]

    // tag::receive[]
    auto const encapsulated_key =
        mls_suite::encapsulated_key_type::from_bytes(sender->encapsulated_key().bytes());
    if (!encapsulated_key) {
        return 1;
    }
    auto recipient =
        mls_suite::begin_receiving(*encapsulated_key, *recipient_keypair, application_info);
    if (!recipient) {
        return 1;
    }
    // Out of order: the second message does not open first, and the context still expects the
    // first.
    read(*recipient, sent[1], associated_data);
    read(*recipient, sent[0], associated_data);
    read(*recipient, sent[1], associated_data);
    // end::receive[]

    // tag::export[]
    // Both sides export the same secret for a purpose, without another message.
    auto const purpose = bytes_of("response key");
    auto const sender_secret = sender->export_secret<16>(purpose);
    auto const recipient_secret = recipient->export_secret<16>(purpose);
    if (!sender_secret || !recipient_secret) {
        return 1;
    }
    bool const agree =
        webcpp::secure::constant_time_equal(sender_secret->bytes(), recipient_secret->bytes());
    std::printf("exports agree: %s\n", agree ? "yes" : "no");
    // end::export[]
    return 0;
}

// end::program[]
