// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// QUIC version 1's packet protection (RFC 9001 sections 5.1 to 5.4 and 5.8) written with crypto's
// public API, and the checks of Appendix A.1 to A.4 over it (support/quic_rfc9001_vectors.hpp):
// the change rfc9001-tests. Each check is a template over the AEAD, a `gcm<aes128<B>>`, and the
// header protection's block cipher, an `aes128<B>`, so that each backend's program
// (quic_rfc9001_<backend>_test.cpp) runs them all. Nothing here is crypto's API: TLS 1.3's
// HKDF-Expand-Label and QUIC's header parsing belong to the test (ruling R1).

#ifndef WEBCPP_TEST_CRYPTO_SUPPORT_QUIC_RFC9001_HPP
#define WEBCPP_TEST_CRYPTO_SUPPORT_QUIC_RFC9001_HPP

#include <webcpp/crypto/error.hpp>
#include <webcpp/hash/hkdf.hpp>
#include <webcpp/hash/hmac.hpp>

#include "../require.hpp"
#include "hex.hpp"
#include "quic_rfc9001_vectors.hpp"

#include <boost/core/lightweight_test.hpp>
#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace webcpp::test::quic_rfc9001 {

/** A text's bytes, viewed. */
inline std::span<std::uint8_t const> bytes_of(std::string_view text) {
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): a text's bytes, viewed
    return {reinterpret_cast<std::uint8_t const*>(text.data()), text.size()};
}

/** RFC 8446 section 7.1: the prefix of every HkdfLabel's label. */
inline constexpr std::string_view tls13_prefix = "tls13 ";
/** Section 5.2: the client's Initial secret's label. */
inline constexpr std::string_view client_in = "client in";
/** Section 5.2: the server's Initial secret's label. */
inline constexpr std::string_view server_in = "server in";
/** Section 5.1: the AEAD key's label. */
inline constexpr std::string_view quic_key = "quic key";
/** Section 5.1: the IV's label. */
inline constexpr std::string_view quic_iv = "quic iv";
/** Section 5.1: the header protection key's label. */
inline constexpr std::string_view quic_hp = "quic hp";

/**
 * RFC 8446 section 7.1's HkdfLabel with an empty context, as five pieces that HKDF-Expand reads
 * one after another: the output's length (2 bytes), the label's length (1 byte), "tls13 ", the
 * label, the context's length (0).
 */
class hkdf_label {
public:
    /**
     * @param output_length The output's length, at most 255 bytes here.
     * @param label The label, without "tls13 ".
     */
    hkdf_label(std::size_t output_length, std::string_view label)
        : output_length_{
              static_cast<std::uint8_t>(output_length >> 8U),
              static_cast<std::uint8_t>(output_length & 0xffU),
          },
          label_length_{static_cast<std::uint8_t>(tls13_prefix.size() + label.size())},
          label_(bytes_of(label)) {}

    /** The pieces, pointing into this object and the label. */
    [[nodiscard]] std::array<std::span<std::uint8_t const>, 5> pieces() const {
        return {output_length_, label_length_, bytes_of(tls13_prefix), label_, context_length_};
    }

    /** The pieces joined: the HkdfLabel's bytes. */
    [[nodiscard]] std::vector<std::uint8_t> bytes() const {
        std::vector<std::uint8_t> joined;
        for (std::span<std::uint8_t const> const piece : pieces()) {
            joined.insert(joined.end(), piece.begin(), piece.end());
        }
        return joined;
    }

private:
    std::array<std::uint8_t, 2> output_length_;
    std::array<std::uint8_t, 1> label_length_;
    std::span<std::uint8_t const> label_;
    std::array<std::uint8_t, 1> context_length_{};
};

/**
 * HKDF-Expand-Label(secret, label, "", N) over SHA-256 (RFC 8446 section 7.1), through
 * webcpp::hash's HKDF-Expand over pieces, on hash's default backend (ruling R4).
 */
template <std::size_t N>
std::array<std::uint8_t, N> expand_label(std::span<std::uint8_t const> secret,
                                         std::string_view label) {
    hkdf_label const info(N, label);
    auto const info_pieces = info.pieces();
    std::array<std::uint8_t, N> output{};
    auto const expanded =
        webcpp::hash::hkdf_expand<webcpp::hash::hmac_sha2_256>(output, secret, info_pieces);
    require(BOOST_TEST(expanded.has_value()));
    return output;
}

/** The keys of one direction of a connection, as section 5.1 derives them from its secret. */
struct packet_keys {
    /** AES-128-GCM's key. */
    std::array<std::uint8_t, 16> key;
    /** The nonce's base. */
    std::array<std::uint8_t, 12> iv;
    /** The header protection's AES-128 key. */
    std::array<std::uint8_t, 16> hp;
};

/** Section 5.1: "quic key", "quic iv" and "quic hp" of `secret`. */
inline packet_keys derive_packet_keys(std::span<std::uint8_t const> secret) {
    return {
        .key = expand_label<16>(secret, quic_key),
        .iv = expand_label<12>(secret, quic_iv),
        .hp = expand_label<16>(secret, quic_hp),
    };
}

/** Section 5.3: the nonce, the IV with the packet number XORed into its last 8 bytes. */
inline std::array<std::uint8_t, 12> packet_nonce(std::array<std::uint8_t, 12> const& iv,
                                                 std::uint64_t packet_number) {
    std::array<std::uint8_t, 12> nonce = iv;
    for (std::size_t i = 0; i < 8; ++i) {
        nonce[11 - i] ^= static_cast<std::uint8_t>(packet_number >> (8U * i));
    }
    return nonce;
}

/** Section 5.4.3: the first 5 bytes of AES-ECB(hp, sample), on the block cipher `Block`. */
template <class Block>
std::array<std::uint8_t, 5> header_protection_mask(std::span<std::uint8_t const> hp,
                                                   std::span<std::uint8_t const> sample) {
    auto cipher = Block::from_key(hp);
    require(BOOST_TEST(cipher.has_value()));
    std::array<std::uint8_t, 16> block{};
    std::copy_n(sample.begin(), block.size(), block.begin());
    require(BOOST_TEST(cipher->encrypt(block).has_value()));
    std::array<std::uint8_t, 5> mask{};
    std::copy_n(block.begin(), mask.size(), mask.begin());
    return mask;
}

/** RFC 9000 section 16: the length of the variable-length integer at `bytes`, and its value. */
inline std::size_t read_varint(std::span<std::uint8_t const> bytes, std::uint64_t& value) {
    std::size_t const length = std::size_t{1} << (static_cast<unsigned>(bytes[0]) >> 6U);
    value = bytes[0] & 0x3fU;
    for (std::size_t i = 1; i < length; ++i) {
        value = (value << 8U) | bytes[i];
    }
    return length;
}

/**
 * RFC 9000 section 17.2.2: the offset of an Initial packet's Packet Number field, past the first
 * byte, the version, both connection IDs, the token and the length.
 */
inline std::size_t initial_packet_number_offset(std::span<std::uint8_t const> packet) {
    std::size_t offset = 1 + 4;
    offset += 1 + packet[offset];  // the Destination Connection ID
    offset += 1 + packet[offset];  // the Source Connection ID
    std::uint64_t token_length = 0;
    offset += read_varint(packet.subspan(offset), token_length);
    offset += static_cast<std::size_t>(token_length);
    std::uint64_t length = 0;
    offset += read_varint(packet.subspan(offset), length);
    return offset;
}

/** Section 5.4.1: the bits of the first byte header protection masks, by the header's form. */
inline unsigned first_byte_mask(std::uint8_t first_byte) {
    return (first_byte & 0x80U) != 0 ? 0x0fU : 0x1fU;
}

/**
 * Sections 5.3 and 5.4: protects an Initial packet, `header` (unprotected, ending with its packet
 * number) followed by `payload`: seals the payload with the header as associated data, then
 * masks the first byte and the packet number with the sample at 4 bytes past its start.
 */
template <class Aead, class Block>
std::vector<std::uint8_t> protect(packet_keys const& keys, std::span<std::uint8_t const> header,
                                  std::uint64_t packet_number,
                                  std::span<std::uint8_t const> payload) {
    std::vector<std::uint8_t> packet(header.begin(), header.end());
    packet.insert(packet.end(), payload.begin(), payload.end());
    auto aead = Aead::from_key(keys.key);
    require(BOOST_TEST(aead.has_value()));
    auto const nonce = packet_nonce(keys.iv, packet_number);
    auto const tag =
        aead->seal(nonce, header, std::span(packet).subspan(header.size(), payload.size()));
    require(BOOST_TEST(tag.has_value()));
    packet.insert(packet.end(), tag->begin(), tag->end());

    std::size_t const packet_number_length = (header[0] & 0x03U) + 1U;
    std::size_t const packet_number_offset = header.size() - packet_number_length;
    auto const mask = header_protection_mask<Block>(
        keys.hp, std::span(packet).subspan(packet_number_offset + 4, 16));
    packet[0] ^= static_cast<std::uint8_t>(mask[0] & first_byte_mask(packet[0]));
    for (std::size_t i = 0; i < packet_number_length; ++i) {
        packet[packet_number_offset + i] ^= mask[1 + i];
    }
    return packet;
}

/** What `unprotect` gives back. */
struct unprotected_packet {
    /** The header, its first byte and packet number unmasked. */
    std::vector<std::uint8_t> header;
    /** The payload, opened in place; zeroed when the open failed. */
    std::vector<std::uint8_t> payload;
    /** The packet number as the packet carries it (RFC 9001's examples need no reconstruction). */
    std::uint64_t packet_number = 0;
    /** The open's result. */
    boost::system::result<void> opened;
};

/**
 * Sections 5.3 and 5.4, as a receiver: removes an Initial packet's header protection, the packet
 * number's length read from the unmasked first byte, then opens the payload.
 */
template <class Aead, class Block>
unprotected_packet unprotect(packet_keys const& keys, std::span<std::uint8_t const> packet) {
    std::size_t const packet_number_offset = initial_packet_number_offset(packet);
    auto const mask =
        header_protection_mask<Block>(keys.hp, packet.subspan(packet_number_offset + 4, 16));
    auto const first_byte = static_cast<std::uint8_t>(static_cast<unsigned>(packet[0]) ^
                                                      (mask[0] & first_byte_mask(packet[0])));
    std::size_t const packet_number_length = (first_byte & 0x03U) + 1U;
    std::size_t const header_size = packet_number_offset + packet_number_length;

    unprotected_packet result{
        .header = {packet.begin(), packet.begin() + header_size},
        .payload = {packet.begin() + header_size, packet.end() - 16},
        .opened = {},
    };
    result.header[0] = first_byte;
    for (std::size_t i = 0; i < packet_number_length; ++i) {
        result.header[packet_number_offset + i] ^= mask[1 + i];
        result.packet_number =
            (result.packet_number << 8U) | result.header[packet_number_offset + i];
    }
    auto aead = Aead::from_key(keys.key);
    require(BOOST_TEST(aead.has_value()));
    auto const nonce = packet_nonce(keys.iv, result.packet_number);
    result.opened = aead->open(nonce, result.header, result.payload, packet.last(16));
    return result;
}

/** A.2's payload: the CRYPTO frame, then PADDING frames (zero bytes) to 1,162 bytes. */
inline std::vector<std::uint8_t> client_payload() {
    std::vector<std::uint8_t> payload = from_hex(client_crypto_frame);
    payload.resize(client_payload_size, 0);
    return payload;
}

/** A.1: the HkdfLabels, the initial secret and both directions' secrets, keys, IVs and hp. */
inline void check_keys() {
    BOOST_TEST_EQ(to_hex(hkdf_label(32, client_in).bytes()), to_hex(label_client_in));
    BOOST_TEST_EQ(to_hex(hkdf_label(32, server_in).bytes()), to_hex(label_server_in));
    BOOST_TEST_EQ(to_hex(hkdf_label(16, quic_key).bytes()), to_hex(label_quic_key));
    BOOST_TEST_EQ(to_hex(hkdf_label(12, quic_iv).bytes()), to_hex(label_quic_iv));
    BOOST_TEST_EQ(to_hex(hkdf_label(16, quic_hp).bytes()), to_hex(label_quic_hp));

    auto const extracted = webcpp::hash::hkdf_extract<webcpp::hash::hmac_sha2_256>(
        initial_salt, client_destination_connection_id);
    if (!BOOST_TEST(extracted.has_value())) {
        return;
    }
    BOOST_TEST_EQ(to_hex(*extracted), to_hex(initial_secret));

    for (auto const& [label, expected] : {
             std::pair{client_in, &client_keys},
             std::pair{server_in, &server_keys},
         }) {
        auto const secret = expand_label<32>(initial_secret, label);
        BOOST_TEST_EQ(to_hex(secret), to_hex(expected->secret));
        auto const keys = derive_packet_keys(secret);
        BOOST_TEST_EQ(to_hex(keys.key), to_hex(expected->key));
        BOOST_TEST_EQ(to_hex(keys.iv), to_hex(expected->iv));
        BOOST_TEST_EQ(to_hex(keys.hp), to_hex(expected->hp));
    }
}

/** A.1's keys of one direction, as `protect` and `unprotect` take them. */
inline packet_keys keys_of(initial_keys const& keys) {
    return {.key = keys.key, .iv = keys.iv, .hp = keys.hp};
}

/** A.2: the client's Initial, its sample and mask, protected and unprotected. */
template <class Aead, class Block>
void check_client_initial() {
    auto const keys = keys_of(client_keys);
    BOOST_TEST_EQ(to_hex(header_protection_mask<Block>(keys.hp, client_sample)),
                  to_hex(client_mask));
    auto const header = from_hex(client_header);
    auto const payload = client_payload();
    auto const packet = protect<Aead, Block>(keys, header, client_packet_number, payload);
    BOOST_TEST_EQ(to_hex(packet), std::string(client_packet));

    auto const expected_packet = from_hex(client_packet);
    auto const opened = unprotect<Aead, Block>(keys, expected_packet);
    BOOST_TEST(opened.opened.has_value());
    BOOST_TEST_EQ(opened.packet_number, client_packet_number);
    BOOST_TEST_EQ(to_hex(opened.header), std::string(client_header));
    BOOST_TEST_EQ(to_hex(opened.payload), to_hex(payload));
}

/** A.3: the server's Initial, its sample and mask, protected and unprotected. */
template <class Aead, class Block>
void check_server_initial() {
    auto const keys = keys_of(server_keys);
    BOOST_TEST_EQ(to_hex(header_protection_mask<Block>(keys.hp, server_sample)),
                  to_hex(server_mask));
    auto const header = from_hex(server_header);
    auto const payload = from_hex(server_payload);
    auto const packet = protect<Aead, Block>(keys, header, server_packet_number, payload);
    BOOST_TEST_EQ(to_hex(packet), std::string(server_packet));

    auto const expected_packet = from_hex(server_packet);
    auto const opened = unprotect<Aead, Block>(keys, expected_packet);
    BOOST_TEST(opened.opened.has_value());
    BOOST_TEST_EQ(opened.packet_number, server_packet_number);
    BOOST_TEST_EQ(to_hex(opened.header), std::string(server_header));
    BOOST_TEST_EQ(to_hex(opened.payload), std::string(server_payload));
}

/** A.2's packet with one bit of its protected payload flipped: refused, the payload zeroed. */
template <class Aead, class Block>
void check_tampered_initial() {
    auto packet = from_hex(client_packet);
    packet[100] ^= 0x01U;
    auto const opened = unprotect<Aead, Block>(keys_of(client_keys), packet);
    BOOST_TEST(opened.opened.error() == webcpp::crypto::error::authentication_failed);
    BOOST_TEST(std::ranges::all_of(opened.payload, [](std::uint8_t b) { return b == 0; }));
}

/**
 * Section 5.8's Retry pseudo-packet: the original Destination Connection ID's length and bytes,
 * then the Retry packet without its integrity tag.
 */
inline std::vector<std::uint8_t> retry_pseudo_packet(
    std::span<std::uint8_t const> original_destination_connection_id) {
    auto const retry = from_hex(retry_packet);
    std::vector<std::uint8_t> pseudo_packet{
        static_cast<std::uint8_t>(original_destination_connection_id.size()),
    };
    pseudo_packet.insert(pseudo_packet.end(), original_destination_connection_id.begin(),
                         original_destination_connection_id.end());
    pseudo_packet.insert(pseudo_packet.end(), retry.begin(), retry.end() - 16);
    return pseudo_packet;
}

/** A.4: the Retry integrity tag sealed, opened, and refused for another connection ID. */
template <class Aead>
void check_retry() {
    auto aead = Aead::from_key(retry_key);
    if (!BOOST_TEST(aead.has_value())) {
        return;
    }
    auto const retry = from_hex(retry_packet);
    auto const expected_tag = std::span(retry).last(16);
    auto const pseudo_packet = retry_pseudo_packet(client_destination_connection_id);
    auto const tag = aead->seal(retry_nonce, pseudo_packet, std::span<std::uint8_t>{});
    if (BOOST_TEST(tag.has_value())) {
        BOOST_TEST_EQ(to_hex(*tag), to_hex(expected_tag));
    }
    BOOST_TEST(aead->open(retry_nonce, pseudo_packet, std::span<std::uint8_t>{}, expected_tag)
                   .has_value());

    auto other_connection_id = client_destination_connection_id;
    other_connection_id[0] ^= 0x01U;
    BOOST_TEST(aead->open(retry_nonce, retry_pseudo_packet(other_connection_id),
                          std::span<std::uint8_t>{}, expected_tag)
                   .error() == webcpp::crypto::error::authentication_failed);
}

/** Every check of A.1 to A.4 on the AEAD `Aead` and the header protection's block `Block`. */
template <class Aead, class Block>
void check_appendix_a() {
    check_keys();
    check_client_initial<Aead, Block>();
    check_server_initial<Aead, Block>();
    check_tampered_initial<Aead, Block>();
    check_retry<Aead>();
}

}  // namespace webcpp::test::quic_rfc9001

#endif  // WEBCPP_TEST_CRYPTO_SUPPORT_QUIC_RFC9001_HPP
