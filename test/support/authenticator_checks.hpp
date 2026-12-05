// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The checks of a single-use key authenticator on one backend (design D16): RFC 8439's known
// answers (section 2.5.2 and appendix A.3's test vectors 1 to 11), each through the static
// members and the free forms, verify accepting each tag, and each against a portable Poly1305
// written here from RFC 8439 section 2.5's pseudocode; every guard in its order; forgeries (each
// tag byte with its low and its high bit flipped, a message bit flipped, the message one byte
// shorter); the empty message with a null data(), whose tag is s; the key as a
// secure::secret<32>; and key, message and tag spans that overlap.

#ifndef WEBCPP_TEST_CRYPTO_SUPPORT_AUTHENTICATOR_CHECKS_HPP
#define WEBCPP_TEST_CRYPTO_SUPPORT_AUTHENTICATOR_CHECKS_HPP

#include "hex.hpp"

#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/single_use_key_authentication/authenticator.hpp>
#include <webcpp/secure/secret.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace webcpp::test {

/** One known answer of Poly1305, every field in hex. */
struct authenticator_case {
    /** Where the case is from. */
    std::string_view name;
    /** The 32-byte one-time key, r and s. */
    std::string_view key;
    /** The message. */
    std::string_view message;
    /** The 16-byte tag. */
    std::string_view tag;
};

/** The text of RFC 8439 appendix A.3's test vectors 2 and 3, 375 bytes. */
inline constexpr std::string_view ietf_contribution =
    "416e79207375626d697373696f6e20746f20746865204945544620696e74656e6465642062792074686520436f"
    "6e7472696275746f7220666f72207075626c69636174696f6e20617320616c6c206f722070617274206f662061"
    "6e204945544620496e7465726e65742d4472616674206f722052464320616e6420616e792073746174656d656e"
    "74206d6164652077697468696e2074686520636f6e74657874206f6620616e2049455446206163746976697479"
    "20697320636f6e7369646572656420616e20224945544620436f6e747269627574696f6e222e20537563682073"
    "746174656d656e747320696e636c756465206f72616c2073746174656d656e747320696e204945544620736573"
    "73696f6e732c2061732077656c6c206173207772697474656e20616e6420656c656374726f6e696320636f6d6d"
    "756e69636174696f6e73206d61646520617420616e792074696d65206f7220706c6163652c2077686963682061"
    "72652061646472657373656420746f";

/** RFC 8439's known answers of Poly1305: section 2.5.2 and appendix A.3's vectors 1 to 11. */
inline constexpr std::array<authenticator_case, 12> poly1305_cases{
    authenticator_case{
        .name = "RFC 8439 section 2.5.2",
        .key = "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
        // "Cryptographic Forum Research Group"
        .message = "43727970746f6772617068696320466f72756d2052657365617263682047726f7570",
        .tag = "a8061dc1305136c6c22b8baf0c0127a9",
    },
    authenticator_case{
        .name = "RFC 8439 appendix A.3, test vector 1",
        .key = "0000000000000000000000000000000000000000000000000000000000000000",
        .message = "0000000000000000000000000000000000000000000000000000000000000000"
                   "0000000000000000000000000000000000000000000000000000000000000000",
        .tag = "00000000000000000000000000000000",
    },
    authenticator_case{
        .name = "RFC 8439 appendix A.3, test vector 2",
        .key = "0000000000000000000000000000000036e5f6b5c5e06070f0efca96227a863e",
        .message = ietf_contribution,
        .tag = "36e5f6b5c5e06070f0efca96227a863e",
    },
    authenticator_case{
        .name = "RFC 8439 appendix A.3, test vector 3",
        .key = "36e5f6b5c5e06070f0efca96227a863e00000000000000000000000000000000",
        .message = ietf_contribution,
        .tag = "f3477e7cd95417af89a6b8794c310cf0",
    },
    authenticator_case{
        .name = "RFC 8439 appendix A.3, test vector 4",
        .key = "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0",
        .message = "2754776173206272696c6c69672c20616e642074686520736c6974687920746f7665730a446964"
                   "206779726520616e642067696d626c6520696e2074686520776162653a0a416c6c206d696d73"
                   "7920776572652074686520626f726f676f7665732c0a416e6420746865206d6f6d6520726174"
                   "6873206f757467726162652e",
        .tag = "4541669a7eaaee61e708dc7cbcc5eb62",
    },
    authenticator_case{
        .name = "RFC 8439 appendix A.3, test vector 5",
        .key = "0200000000000000000000000000000000000000000000000000000000000000",
        .message = "ffffffffffffffffffffffffffffffff",
        .tag = "03000000000000000000000000000000",
    },
    authenticator_case{
        .name = "RFC 8439 appendix A.3, test vector 6",
        .key = "02000000000000000000000000000000ffffffffffffffffffffffffffffffff",
        .message = "02000000000000000000000000000000",
        .tag = "03000000000000000000000000000000",
    },
    authenticator_case{
        .name = "RFC 8439 appendix A.3, test vector 7",
        .key = "0100000000000000000000000000000000000000000000000000000000000000",
        .message = "fffffffffffffffffffffffffffffffff0ffffffffffffffffffffffffffffff"
                   "11000000000000000000000000000000",
        .tag = "05000000000000000000000000000000",
    },
    authenticator_case{
        .name = "RFC 8439 appendix A.3, test vector 8",
        .key = "0100000000000000000000000000000000000000000000000000000000000000",
        .message = "fffffffffffffffffffffffffffffffffbfefefefefefefefefefefefefefefe"
                   "01010101010101010101010101010101",
        .tag = "00000000000000000000000000000000",
    },
    authenticator_case{
        .name = "RFC 8439 appendix A.3, test vector 9",
        .key = "0200000000000000000000000000000000000000000000000000000000000000",
        .message = "fdffffffffffffffffffffffffffffff",
        .tag = "faffffffffffffffffffffffffffffff",
    },
    authenticator_case{
        .name = "RFC 8439 appendix A.3, test vector 10",
        .key = "0100000000000000040000000000000000000000000000000000000000000000",
        .message = "e33594d7505e43b900000000000000003394d7505e4379cd0100000000000000"
                   "0000000000000000000000000000000001000000000000000000000000000000",
        .tag = "14000000000000005500000000000000",
    },
    authenticator_case{
        .name = "RFC 8439 appendix A.3, test vector 11",
        .key = "0100000000000000040000000000000000000000000000000000000000000000",
        .message = "e33594d7505e43b900000000000000003394d7505e4379cd0100000000000000"
                   "00000000000000000000000000000000",
        .tag = "13000000000000000000000000000000",
    },
};

/**
 * Poly1305, RFC 8439 section 2.5's pseudocode, portable and slow: the test's own reference, its
 * 130-bit accumulator in five 26-bit limbs, as poly1305-donna's 32-bit form keeps it. Not constant
 * time: the final reduction branches.
 *
 * @param key The 32-byte one-time key, r and s.
 * @param message The message.
 * @return The 16-byte tag.
 */
inline std::array<std::uint8_t, 16> reference_poly1305(std::span<std::uint8_t const> key,
                                                       std::span<std::uint8_t const> message) {
    auto const word = [](std::span<std::uint8_t const> bytes, std::size_t at) {
        return std::uint32_t{bytes[at]} | (std::uint32_t{bytes[at + 1]} << 8U) |
               (std::uint32_t{bytes[at + 2]} << 16U) | (std::uint32_t{bytes[at + 3]} << 24U);
    };
    constexpr std::uint32_t mask = 0x3ffffffU;
    // r, clamped (section 2.5.1), in 26-bit limbs.
    std::array<std::uint64_t, 5> const r{
        word(key, 0) & 0x3ffffffU,          (word(key, 3) >> 2U) & 0x3ffff03U,
        (word(key, 6) >> 4U) & 0x3ffc0ffU,  (word(key, 9) >> 6U) & 0x3f03fffU,
        (word(key, 12) >> 8U) & 0x00fffffU,
    };
    std::array<std::uint64_t, 5> h{};
    for (std::size_t at = 0; at < message.size(); at += 16) {
        // The block, with its byte 0x01 appended, as a number of up to 129 bits.
        std::array<std::uint8_t, 17> block{};
        std::size_t const size = std::min<std::size_t>(16, message.size() - at);
        std::ranges::copy(message.subspan(at, size), block.begin());
        block[size] = 1;
        h[0] += word(block, 0) & mask;
        h[1] += (word(block, 3) >> 2U) & mask;
        h[2] += (word(block, 6) >> 4U) & mask;
        h[3] += (word(block, 9) >> 6U) & mask;
        h[4] += (word(block, 12) >> 8U) | (std::uint64_t{block[16]} << 24U);
        // h times r, modulo 2^130 - 5: a limb past the fifth wraps around times 5.
        std::array<std::uint64_t, 5> product{};
        for (std::size_t i = 0; i < 5; ++i) {
            for (std::size_t j = 0; j < 5; ++j) {
                std::uint64_t const term = h[i] * r[j];
                product[(i + j) % 5] += i + j < 5 ? term : term * 5;
            }
        }
        std::uint64_t carry = 0;
        for (std::size_t i = 0; i < 5; ++i) {
            product[i] += carry;
            h[i] = product[i] & mask;
            carry = product[i] >> 26U;
        }
        h[0] += carry * 5;
        h[1] += h[0] >> 26U;
        h[0] &= mask;
    }
    // The full carry, then h minus p when h is p or more.
    for (int round = 0; round < 2; ++round) {
        std::uint64_t carry = 0;
        for (std::size_t i = 0; i < 5; ++i) {
            h[i] += carry;
            carry = h[i] >> 26U;
            h[i] &= mask;
        }
        h[0] += carry * 5;
    }
    std::array<std::uint64_t, 5> g{};
    std::uint64_t carry = 5;
    for (std::size_t i = 0; i < 5; ++i) {
        g[i] = h[i] + carry;
        carry = g[i] >> 26U;
        g[i] &= mask;
    }
    if (carry != 0) {  // h + 5 reached 2^130: h is p or more
        h = g;
    }
    // h modulo 2^128, plus s, modulo 2^128, little-endian.
    std::array<std::uint64_t, 4> const words{
        (h[0] | (h[1] << 26U)) & 0xffffffffU,
        ((h[1] >> 6U) | (h[2] << 20U)) & 0xffffffffU,
        ((h[2] >> 12U) | (h[3] << 14U)) & 0xffffffffU,
        ((h[3] >> 18U) | (h[4] << 8U)) & 0xffffffffU,
    };
    std::array<std::uint8_t, 16> tag{};
    std::uint64_t sum = 0;
    for (std::size_t i = 0; i < 4; ++i) {
        sum = (sum >> 32U) + words[i] + word(key, 16 + (4 * i));
        for (std::size_t j = 0; j < 4; ++j) {
            tag[(4 * i) + j] = static_cast<std::uint8_t>(sum >> (8U * j));
        }
    }
    return tag;
}

/**
 * The known answers: each case through the static members and the free forms, `verify` accepting
 * each tag, and the reference agreeing with each.
 */
template <class Authenticator>
void check_authenticator_cases() {
    namespace single_use_key_authentication = webcpp::crypto::single_use_key_authentication;
    for (auto const& c : poly1305_cases) {
        auto const key = from_hex(c.key);
        auto const message = from_hex(c.message);
        auto const tag = from_hex(c.tag);
        auto const member = Authenticator::authenticate(key, message);
        auto const free = single_use_key_authentication::authenticate<Authenticator>(key, message);
        if (!BOOST_TEST(member.has_value()) || !BOOST_TEST(free.has_value())) {
            continue;
        }
        BOOST_TEST_EQ(to_hex(*member), c.tag);
        BOOST_TEST_EQ(to_hex(*free), c.tag);
        BOOST_TEST(Authenticator::verify(key, message, tag).has_value());
        BOOST_TEST(
            single_use_key_authentication::verify<Authenticator>(key, message, tag).has_value());
        BOOST_TEST_EQ(to_hex(reference_poly1305(key, message)), c.tag);
    }
}

/**
 * The guards in their order, neither reading a byte: keys of 0, 31 and 33 bytes
 * `invalid_key_size`; tags of 0, 15 and 17 bytes `invalid_tag_size`; both wrong
 * `invalid_key_size`; each through the static members and the free forms.
 */
template <class Authenticator>
void check_authenticator_guards() {
    namespace crypto = webcpp::crypto;
    namespace single_use_key_authentication = crypto::single_use_key_authentication;
    std::array<std::uint8_t, 33> const long_key{};
    std::array<std::uint8_t, 17> const long_tag{};
    std::array<std::uint8_t, 5> const message{1, 2, 3, 4, 5};
    auto const key = std::span(long_key).first(32);
    auto const tag = std::span(long_tag).first(16);
    for (std::size_t const size : {0U, 31U, 33U}) {
        auto const wrong_key = std::span(long_key).first(size);
        BOOST_TEST(Authenticator::authenticate(wrong_key, message).error() ==
                   crypto::error::invalid_key_size);
        BOOST_TEST(single_use_key_authentication::authenticate<Authenticator>(wrong_key, message)
                       .error() == crypto::error::invalid_key_size);
        BOOST_TEST(Authenticator::verify(wrong_key, message, tag).error() ==
                   crypto::error::invalid_key_size);
        BOOST_TEST(
            single_use_key_authentication::verify<Authenticator>(wrong_key, message, tag).error() ==
            crypto::error::invalid_key_size);
    }
    for (std::size_t const size : {0U, 15U, 17U}) {
        auto const wrong_tag = std::span(long_tag).first(size);
        BOOST_TEST(Authenticator::verify(key, message, wrong_tag).error() ==
                   crypto::error::invalid_tag_size);
        BOOST_TEST(
            single_use_key_authentication::verify<Authenticator>(key, message, wrong_tag).error() ==
            crypto::error::invalid_tag_size);
        // Both wrong: the key's size first.
        BOOST_TEST(Authenticator::verify(std::span(long_key), message, wrong_tag).error() ==
                   crypto::error::invalid_key_size);
        BOOST_TEST(single_use_key_authentication::verify<Authenticator>(std::span(long_key),
                                                                        message, wrong_tag)
                       .error() == crypto::error::invalid_key_size);
    }
}

/**
 * Forgeries, each `authentication_failed`: each of the 16 tag bytes with its low and its high bit
 * flipped, a message bit flipped, the message one byte shorter.
 */
template <class Authenticator>
void check_authenticator_forgeries() {
    namespace crypto = webcpp::crypto;
    namespace single_use_key_authentication = crypto::single_use_key_authentication;
    auto const& c = poly1305_cases[0];
    auto const key = from_hex(c.key);
    auto message = from_hex(c.message);
    auto const tag = from_hex(c.tag);
    for (std::size_t at = 0; at < tag.size(); ++at) {
        for (std::uint8_t const bit : {std::uint8_t{0x01}, std::uint8_t{0x80}}) {
            auto forged = tag;
            forged[at] ^= bit;
            BOOST_TEST(Authenticator::verify(key, message, forged).error() ==
                       crypto::error::authentication_failed);
            BOOST_TEST(single_use_key_authentication::verify<Authenticator>(key, message, forged)
                           .error() == crypto::error::authentication_failed);
        }
    }
    message[7] ^= 0x10U;
    BOOST_TEST(Authenticator::verify(key, message, tag).error() ==
               crypto::error::authentication_failed);
    message[7] ^= 0x10U;
    BOOST_TEST(
        Authenticator::verify(key, std::span(message).first(message.size() - 1), tag).error() ==
        crypto::error::authentication_failed);
    BOOST_TEST(Authenticator::verify(key, message, tag).has_value());
}

/**
 * The empty message with a null data(), whose tag is s, and the key as a secure::secret<32>, by its
 * bytes().
 */
template <class Authenticator>
void check_authenticator_uses() {
    namespace crypto = webcpp::crypto;
    namespace single_use_key_authentication = crypto::single_use_key_authentication;
    auto const& c = poly1305_cases[0];
    auto const key = from_hex(c.key);
    auto const message = from_hex(c.message);
    // The empty message: its tag is s, the key's last 16 bytes, member and free.
    std::span<std::uint8_t const> const empty;
    auto const empty_tag = Authenticator::authenticate(key, empty);
    if (BOOST_TEST(empty_tag.has_value())) {
        BOOST_TEST(std::ranges::equal(*empty_tag, std::span(key).subspan(16)));
        BOOST_TEST(Authenticator::verify(key, empty, *empty_tag).has_value());
        BOOST_TEST(single_use_key_authentication::verify<Authenticator>(key, empty, *empty_tag)
                       .has_value());
    }
    auto const free_empty = single_use_key_authentication::authenticate<Authenticator>(key, empty);
    BOOST_TEST(free_empty.has_value() &&
               std::ranges::equal(*free_empty, std::span(key).subspan(16)));
    BOOST_TEST_EQ(to_hex(reference_poly1305(key, empty)), to_hex(std::span(key).subspan(16)));
    // The key as a secure::secret<32>, an HKDF's or a cipher's output, by its bytes().
    webcpp::secure::secret<32> key_secret;
    std::ranges::copy(key, key_secret.writable().begin());
    auto const from_secret = Authenticator::authenticate(key_secret.bytes(), message);
    BOOST_TEST(from_secret.has_value() && to_hex(*from_secret) == c.tag);
    BOOST_TEST(Authenticator::verify(key_secret.bytes(), message, from_hex(c.tag)).has_value());
    BOOST_TEST(single_use_key_authentication::verify<Authenticator>(key_secret.bytes(), message,
                                                                    from_hex(c.tag))
                   .has_value());
}

/**
 * Key, message and tag spans that overlap: the key inside the message gives the tag of copies, and
 * a tag inside both is refused; nothing is written into them.
 */
template <class Authenticator>
void check_authenticator_overlaps() {
    namespace crypto = webcpp::crypto;
    std::array<std::uint8_t, 96> shared{};
    for (std::size_t i = 0; i < shared.size(); ++i) {
        shared[i] = static_cast<std::uint8_t>((i * 37) + 11);
    }
    auto const untouched = shared;
    std::span<std::uint8_t const> const shared_bytes(shared);
    auto const overlapping_key = shared_bytes.subspan(8, 32);
    auto const overlapping_message = shared_bytes.first(80);
    std::vector<std::uint8_t> const key_copy(overlapping_key.begin(), overlapping_key.end());
    std::vector<std::uint8_t> const message_copy(overlapping_message.begin(),
                                                 overlapping_message.end());
    auto const overlapped = Authenticator::authenticate(overlapping_key, overlapping_message);
    auto const copied = Authenticator::authenticate(key_copy, message_copy);
    if (BOOST_TEST(overlapped.has_value()) && BOOST_TEST(copied.has_value())) {
        BOOST_TEST(std::ranges::equal(*overlapped, *copied));
        BOOST_TEST(
            Authenticator::verify(overlapping_key, overlapping_message, *copied).has_value());
        BOOST_TEST(Authenticator::verify(overlapping_key, overlapping_message,
                                         shared_bytes.subspan(24, 16))
                       .error() == crypto::error::authentication_failed);
    }
    BOOST_TEST(shared == untouched);
}

/**
 * Every check of a single-use key authenticator on one backend.
 *
 * @tparam Authenticator `authenticators::poly1305<Backend>`.
 */
template <class Authenticator>
void check_single_use_key_authenticator() {
    static_assert(Authenticator::key_size == 32 && Authenticator::tag_size == 16);
    static_assert(
        webcpp::crypto::single_use_key_authentication::single_use_key_authenticator<Authenticator>);
    check_authenticator_cases<Authenticator>();
    check_authenticator_guards<Authenticator>();
    check_authenticator_forgeries<Authenticator>();
    check_authenticator_uses<Authenticator>();
    check_authenticator_overlaps<Authenticator>();
}

}  // namespace webcpp::test

#endif  // WEBCPP_TEST_CRYPTO_SUPPORT_AUTHENTICATOR_CHECKS_HPP
