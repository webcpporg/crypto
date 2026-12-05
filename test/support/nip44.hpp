// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// NIP-44 version 2, composed in the tests alone from webcpp's pieces as the NIP writes it (design
// D9, R13): the conversation key, HKDF-Extract with the salt "nip44-v2" over secp256k1's shared x
// (crypto's agree); the message keys, HKDF-Expand of 76 bytes under the message's nonce
// (webcpp::hash); the padding; ChaCha20 from counter 0 (the cipher under test); HMAC-SHA256 over
// the nonce and the ciphertext; base64 (webcpp::codecs). run_vectors reads NIP-44's own
// nip44.vectors.json and checks its four valid sections and the long messages, each section's
// count printed and checked nonzero, so that a renamed key in the file fails the test instead of
// passing it empty. The invalid sections are not run (R13): they test a decoder's refusals, which
// are NIP-44's, not the cipher's. The vectors' keys are public test data; the helpers still wipe
// the keys they derive and hold in arrays (the conversation key, the message keys), as a program
// would, but not the HMAC's state, which Boost.Hash2's hmac gives no way to wipe.

#ifndef WEBCPP_TEST_CRYPTO_SUPPORT_NIP44_HPP
#define WEBCPP_TEST_CRYPTO_SUPPORT_NIP44_HPP

#include "hex.hpp"
#include "test_data.hpp"

#include <webcpp/codecs/base64.hpp>
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/hash/hkdf.hpp>
#include <webcpp/hash/hmac.hpp>
#include <webcpp/secure/constant_time_equal.hpp>
#include <webcpp/secure/erase_secret.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/hash2/sha2.hpp>
#include <boost/json/parse.hpp>
#include <boost/json/value.hpp>
#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace webcpp::test::nip44 {

/** The conversation key's salt, NIP-44's "nip44-v2". */
inline constexpr std::array<std::uint8_t, 8> salt{'n', 'i', 'p', '4', '4', '-', 'v', '2'};

/** The payload's version byte. */
inline constexpr std::uint8_t version = 2;

/**
 * The conversation key of a secret key and a peer's x-only public key: secp256k1's shared x
 * (`agree` on the peer's even point, `02 || x`), extracted with HKDF-SHA256 under the salt
 * "nip44-v2".
 *
 * @param secret_key The secret key.
 * @param peer_xonly The peer's x-only public key.
 * @return The conversation key, which the caller wipes; the curve's error for a key it refuses.
 */
inline boost::system::result<std::array<std::uint8_t, 32>> conversation_key(
    std::span<std::uint8_t const, 32> secret_key, std::span<std::uint8_t const, 32> peer_xonly) {
    namespace secp256k1 = webcpp::crypto::curves::secp256k1;
    auto const pair = secp256k1::keypair::from_secret(secret_key);
    if (!pair) {
        return pair.error();
    }
    std::array<std::uint8_t, 33> even_point{};
    even_point[0] = 2;
    std::ranges::copy(peer_xonly, even_point.begin() + 1);
    auto const peer = secp256k1::public_key::from_bytes(even_point);
    if (!peer) {
        return peer.error();
    }
    auto const shared_x = pair->agree(*peer);
    if (!shared_x) {
        return shared_x.error();
    }
    auto extracted =
        webcpp::hash::hkdf_extract<webcpp::hash::hmac_sha2_256>(salt, shared_x->bytes());
    if (!extracted) {
        return extracted.error();
    }
    std::array<std::uint8_t, 32> key{};
    std::ranges::copy(*extracted, key.begin());
    webcpp::secure::erase_secret(std::span<std::uint8_t>(extracted->data(), extracted->size()));
    return key;
}

/** A message's keys, which the caller wipes. */
struct message_keys {
    /** ChaCha20's key. */
    std::array<std::uint8_t, 32> chacha_key{};
    /** ChaCha20's nonce. */
    std::array<std::uint8_t, 12> chacha_nonce{};
    /** HMAC-SHA256's key. */
    std::array<std::uint8_t, 32> hmac_key{};

    /** Wipes the three keys. */
    void wipe() noexcept {
        webcpp::secure::erase_secret(std::span<std::uint8_t>(chacha_key));
        webcpp::secure::erase_secret(std::span<std::uint8_t>(chacha_nonce));
        webcpp::secure::erase_secret(std::span<std::uint8_t>(hmac_key));
    }
};

/**
 * A message's keys: HKDF-Expand with HMAC-SHA256 of 76 bytes, the conversation key the
 * pseudorandom key and the message's nonce the information, cut 32, 12, 32.
 *
 * @param conversation The conversation key.
 * @param nonce The message's nonce.
 * @return The keys.
 */
inline message_keys derive_message_keys(std::span<std::uint8_t const, 32> conversation,
                                        std::span<std::uint8_t const, 32> nonce) {
    std::array<std::uint8_t, 76> expanded{};
    BOOST_TEST(webcpp::hash::hkdf_expand<webcpp::hash::hmac_sha2_256>(expanded, conversation, nonce)
                   .has_value());
    message_keys keys;
    std::ranges::copy(std::span(expanded).first(32), keys.chacha_key.begin());
    std::ranges::copy(std::span(expanded).subspan(32, 12), keys.chacha_nonce.begin());
    std::ranges::copy(std::span(expanded).subspan(44, 32), keys.hmac_key.begin());
    webcpp::secure::erase_secret(std::span<std::uint8_t>(expanded));
    return keys;
}

/**
 * NIP-44's calc_padded_len: 32 bytes up to 32, then the next multiple of a chunk, the chunk 32
 * bytes up to 256 and an eighth of the next power of two above that.
 *
 * @param plaintext_length The plaintext's length, 1 to 65535.
 * @return The padded length.
 */
inline std::size_t padded_length(std::size_t plaintext_length) {
    if (plaintext_length <= 32) {
        return 32;
    }
    std::size_t next_power = 1;
    while (next_power < plaintext_length) {
        next_power <<= 1U;
    }
    std::size_t const chunk = next_power <= 256 ? 32 : next_power / 8;
    return chunk * (((plaintext_length - 1) / chunk) + 1);
}

/**
 * HMAC-SHA256 under `key` over `nonce || ciphertext`. The hmac's state, which holds the key's
 * pads, is not wiped: Boost.Hash2's hmac has no wipe, and the vectors' keys are public.
 *
 * @param key The HMAC key.
 * @param nonce The message's nonce.
 * @param ciphertext The ciphertext.
 * @return The tag.
 */
inline webcpp::hash::hmac_sha2_256::result_type message_mac(
    std::span<std::uint8_t const, 32> key, std::span<std::uint8_t const> nonce,
    std::span<std::uint8_t const> ciphertext) {
    webcpp::hash::hmac_sha2_256 mac(key.data(), key.size());
    mac.update(nonce.data(), nonce.size());
    mac.update(ciphertext.data(), ciphertext.size());
    return mac.result();
}

// tag::encrypt[]
/**
 * Encrypts a message: its length as two big-endian bytes, the plaintext and zeroes to the padded
 * length, ChaCha20 from counter 0, then `2 || nonce || ciphertext || mac` in base64.
 *
 * @tparam Cipher `ciphers::chacha20<Backend>`.
 * @param conversation The conversation key.
 * @param nonce The message's nonce.
 * @param plaintext The message, 1 to 65535 bytes.
 * @return The payload; empty, a failure recorded, for a plaintext of another length.
 */
template <class Cipher>
std::string encrypt(std::span<std::uint8_t const, 32> conversation,
                    std::span<std::uint8_t const, 32> nonce, std::string_view plaintext) {
    if (!BOOST_TEST(!plaintext.empty() && plaintext.size() <= 65535)) {
        return {};
    }
    auto keys = derive_message_keys(conversation, nonce);
    std::vector<std::uint8_t> padded(2 + padded_length(plaintext.size()), 0);
    padded[0] = static_cast<std::uint8_t>(plaintext.size() >> 8U);
    padded[1] = static_cast<std::uint8_t>(plaintext.size() & 0xffU);
    std::ranges::copy(plaintext, padded.begin() + 2);
    auto cipher = Cipher::from_key(keys.chacha_key);
    BOOST_TEST(cipher.has_value() &&
               cipher->apply_keystream(keys.chacha_nonce, padded, 0).has_value());
    auto const mac = message_mac(keys.hmac_key, nonce, padded);
    keys.wipe();
    std::vector<std::uint8_t> payload;
    payload.reserve(1 + nonce.size() + padded.size() + mac.size());
    payload.push_back(version);
    payload.insert(payload.end(), nonce.begin(), nonce.end());
    payload.insert(payload.end(), padded.begin(), padded.end());
    payload.insert(payload.end(), mac.begin(), mac.end());
    return std::string(webcpp::codecs::encode(webcpp::codecs::formats::base64, payload,
                                              webcpp::codecs::tokens::return_string)
                           .value());
}

// end::encrypt[]

/**
 * Decrypts a payload: the MAC checked first, in constant time, then ChaCha20 from counter 0 and
 * the length read from the first two bytes.
 *
 * @tparam Cipher `ciphers::chacha20<Backend>`.
 * @param conversation The conversation key.
 * @param payload The payload in base64.
 * @return The plaintext; `authentication_failed` for a wrong MAC; `invalid_encoding` for a payload
 * that is no version 2 payload.
 */
template <class Cipher>
boost::system::result<std::string> decrypt(std::span<std::uint8_t const, 32> conversation,
                                           std::string_view payload) {
    std::vector<std::uint8_t> bytes(((payload.size() / 4) + 1) * 3);
    auto const decoded = webcpp::codecs::decode(webcpp::codecs::formats::base64, payload, bytes);
    if (!decoded || *decoded < 1 + 32 + 34 + 32 || bytes[0] != version) {
        return webcpp::crypto::error::invalid_encoding;
    }
    bytes.resize(*decoded);
    auto const nonce = std::span<std::uint8_t const, 32>(bytes.data() + 1, 32);
    auto const ciphertext = std::span(bytes).subspan(33, bytes.size() - 33 - 32);
    auto const received_mac = std::span(bytes).last(32);
    auto keys = derive_message_keys(conversation, nonce);
    auto const mac = message_mac(keys.hmac_key, nonce, ciphertext);
    if (!webcpp::secure::constant_time_equal(std::span<std::uint8_t const>(mac.data(), mac.size()),
                                             received_mac)) {
        keys.wipe();
        return webcpp::crypto::error::authentication_failed;
    }
    auto cipher = Cipher::from_key(keys.chacha_key);
    if (!cipher) {
        keys.wipe();
        return cipher.error();
    }
    auto const applied = cipher->apply_keystream(keys.chacha_nonce, ciphertext, 0);
    keys.wipe();
    if (!applied) {
        return applied.error();
    }
    std::size_t const length = (std::size_t{ciphertext[0]} << 8U) | ciphertext[1];
    if (length == 0 || length + 2 > ciphertext.size() ||
        ciphertext.size() != 2 + padded_length(length)) {
        return webcpp::crypto::error::invalid_encoding;
    }
    auto const message = ciphertext.subspan(2, length);
    return std::string(message.begin(), message.end());
}

/** The bytes of a 32-byte hex field of the vectors. */
inline std::array<std::uint8_t, 32> field32(boost::json::value const& entry, char const* key) {
    std::array<std::uint8_t, 32> bytes{};
    auto const decoded = from_hex(std::string_view(entry.at(key).as_string()));
    BOOST_TEST_EQ(decoded.size(), 32U);
    std::ranges::copy(std::span(decoded).first(std::min<std::size_t>(32, decoded.size())),
                      bytes.begin());
    return bytes;
}

/** The SHA-256 of the bytes, in hex. */
inline std::string sha256_hex(std::string_view text) {
    boost::hash2::sha2_256 hasher;
    hasher.update(text.data(), text.size());
    auto const digest = hasher.result();
    return to_hex(std::span<std::uint8_t const>(digest.data(), digest.size()));
}

/** The x-only public key of a secret key. */
inline std::array<std::uint8_t, 32> xonly_of(std::span<std::uint8_t const, 32> secret_key) {
    namespace secp256k1 = webcpp::crypto::curves::secp256k1;
    std::array<std::uint8_t, 32> xonly{};
    auto const pair = secp256k1::keypair::from_secret(secret_key);
    if (!BOOST_TEST(pair.has_value())) {
        return xonly;
    }
    auto const point = pair->public_key();
    if (!BOOST_TEST(point.has_value())) {
        return xonly;
    }
    auto const compressed = point->compressed();
    std::ranges::copy(std::span(compressed).subspan(1, 32), xonly.begin());
    return xonly;
}

/** The section get_conversation_key: each secret key and peer give the conversation key. */
inline std::size_t check_conversation_keys(boost::json::value const& valid) {
    std::size_t entries = 0;
    for (auto const& entry : valid.at("get_conversation_key").as_array()) {
        auto key = conversation_key(field32(entry, "sec1"), field32(entry, "pub2"));
        if (BOOST_TEST(key.has_value())) {
            BOOST_TEST_EQ(to_hex(*key), std::string_view(entry.at("conversation_key").as_string()));
            webcpp::secure::erase_secret(std::span<std::uint8_t>(*key));
        }
        ++entries;
    }
    return entries;
}

/** The section get_message_keys: each nonce gives the three keys under the conversation key. */
inline std::size_t check_message_keys(boost::json::value const& valid) {
    std::size_t entries = 0;
    auto const& section = valid.at("get_message_keys");
    auto conversation = field32(section, "conversation_key");
    for (auto const& entry : section.at("keys").as_array()) {
        auto keys = derive_message_keys(conversation, field32(entry, "nonce"));
        BOOST_TEST_EQ(to_hex(keys.chacha_key),
                      std::string_view(entry.at("chacha_key").as_string()));
        BOOST_TEST_EQ(to_hex(keys.chacha_nonce),
                      std::string_view(entry.at("chacha_nonce").as_string()));
        BOOST_TEST_EQ(to_hex(keys.hmac_key), std::string_view(entry.at("hmac_key").as_string()));
        keys.wipe();
        ++entries;
    }
    webcpp::secure::erase_secret(std::span<std::uint8_t>(conversation));
    return entries;
}

/** The section calc_padded_len: each length's padded length. */
inline std::size_t check_paddings(boost::json::value const& valid) {
    std::size_t entries = 0;
    for (auto const& pair : valid.at("calc_padded_len").as_array()) {
        auto const& lengths = pair.as_array();
        BOOST_TEST_EQ(
            padded_length(static_cast<std::size_t>(lengths.at(0).to_number<std::uint64_t>())),
            static_cast<std::size_t>(lengths.at(1).to_number<std::uint64_t>()));
        ++entries;
    }
    return entries;
}

/**
 * The section encrypt_decrypt: each message encrypts to its payload and decrypts back, and both
 * sides' secret keys give its conversation key.
 */
template <class Cipher>
std::size_t check_messages(boost::json::value const& valid) {
    std::size_t entries = 0;
    for (auto const& entry : valid.at("encrypt_decrypt").as_array()) {
        auto key = field32(entry, "conversation_key");
        std::string_view const plaintext(entry.at("plaintext").as_string());
        std::string_view const payload(entry.at("payload").as_string());
        BOOST_TEST_EQ(encrypt<Cipher>(key, field32(entry, "nonce"), plaintext), payload);
        auto const opened = decrypt<Cipher>(key, payload);
        BOOST_TEST(opened.has_value() && *opened == plaintext);
        auto from_first =
            conversation_key(field32(entry, "sec1"), xonly_of(field32(entry, "sec2")));
        auto from_second =
            conversation_key(field32(entry, "sec2"), xonly_of(field32(entry, "sec1")));
        BOOST_TEST(from_first.has_value() && *from_first == key);
        BOOST_TEST(from_second.has_value() && *from_second == key);
        for (auto* derived : {&from_first, &from_second}) {
            if (derived->has_value()) {
                webcpp::secure::erase_secret(std::span<std::uint8_t>(**derived));
            }
        }
        webcpp::secure::erase_secret(std::span<std::uint8_t>(key));
        ++entries;
    }
    return entries;
}

/**
 * The section encrypt_decrypt_long_msg: each pattern repeated gives the plaintext's SHA-256 and
 * the payload's, and decrypts back.
 */
template <class Cipher>
std::size_t check_long_messages(boost::json::value const& valid) {
    std::size_t entries = 0;
    for (auto const& entry : valid.at("encrypt_decrypt_long_msg").as_array()) {
        auto key = field32(entry, "conversation_key");
        std::string const pattern(entry.at("pattern").as_string());
        auto const repeat = static_cast<std::size_t>(entry.at("repeat").to_number<std::uint64_t>());
        std::string plaintext;
        plaintext.reserve(pattern.size() * repeat);
        for (std::size_t i = 0; i < repeat; ++i) {
            plaintext += pattern;
        }
        BOOST_TEST_EQ(sha256_hex(plaintext),
                      std::string_view(entry.at("plaintext_sha256").as_string()));
        auto const payload = encrypt<Cipher>(key, field32(entry, "nonce"), plaintext);
        BOOST_TEST_EQ(sha256_hex(payload),
                      std::string_view(entry.at("payload_sha256").as_string()));
        auto const opened = decrypt<Cipher>(key, payload);
        BOOST_TEST(opened.has_value() && *opened == plaintext);
        webcpp::secure::erase_secret(std::span<std::uint8_t>(key));
        ++entries;
    }
    return entries;
}

/**
 * NIP-44's valid vectors through `Cipher`: every section's entries, each section's count printed
 * and checked nonzero.
 *
 * @tparam Cipher `ciphers::chacha20<Backend>`.
 */
template <class Cipher>
void run_vectors() {
    auto const document =
        boost::json::parse(read_file(std::string(WEBCPP_TEST_NIP44) + "/nip44.vectors.json"));
    auto const& valid = document.at("v2").at("valid");
    std::size_t const conversation_keys = check_conversation_keys(valid);
    std::size_t const message_key_sets = check_message_keys(valid);
    std::size_t const paddings = check_paddings(valid);
    std::size_t const messages = check_messages<Cipher>(valid);
    std::size_t const long_messages = check_long_messages<Cipher>(valid);
    static_cast<void>(std::printf(
        "nip44: %zu conversation keys, %zu message key sets, %zu paddings, %zu messages, %zu long "
        "messages\n",
        conversation_keys, message_key_sets, paddings, messages, long_messages));
    BOOST_TEST(conversation_keys > 0);
    BOOST_TEST(message_key_sets > 0);
    BOOST_TEST(paddings > 0);
    BOOST_TEST(messages > 0);
    BOOST_TEST(long_messages > 0);
}

}  // namespace webcpp::test::nip44

#endif  // WEBCPP_TEST_CRYPTO_SUPPORT_NIP44_HPP
