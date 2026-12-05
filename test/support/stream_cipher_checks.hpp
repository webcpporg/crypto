// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The checks of a ciphers::basic_chacha20 on one backend (design D9): RFC 8439's known answers
// (section 2.3.2's block, section 2.4.2's sunscreen both ways, appendix A.1's test vectors 1 to 5
// and A.2's 1 to 3), member and free form alike; every guard in its order (the state, the
// nonce's size, the counter's end), each leaving the data untouched; the counter's end, where the
// RFC has no vector, against a portable ChaCha20 block function written here from RFC 8439
// section 2.3's pseudocode; the stream continued across calls; the nonce inside the data; empty
// data with a null data(); the key as a secure::secret<32>; and moves.

#ifndef WEBCPP_TEST_CRYPTO_SUPPORT_STREAM_CIPHER_CHECKS_HPP
#define WEBCPP_TEST_CRYPTO_SUPPORT_STREAM_CIPHER_CHECKS_HPP

#include "hex.hpp"

#include <webcpp/crypto/ciphers/stream_cipher.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/factories.hpp>
#include <webcpp/secure/secret.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace webcpp::test {

/** One known answer of ChaCha20, every field in hex but the counter. */
struct stream_case {
    /** The key. */
    std::string_view key;
    /** The nonce. */
    std::string_view nonce;
    /** The block counter of the first block. */
    std::uint32_t initial_counter;
    /** The plaintext; empty for a keystream, the ciphertext's size of zero bytes. */
    std::string_view plaintext;
    /** The ciphertext. */
    std::string_view ciphertext;
};

/** "Ladies and Gentlemen of the class of '99: ...", the plaintext of RFC 8439 section 2.4.2. */
inline constexpr std::string_view keystream_sunscreen =
    "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a20"
    "4966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f722074686520"
    "6675747572652c2073756e73637265656e20776f756c642062652069742e";

/** RFC 8439's known answers of ChaCha20: sections 2.3.2 and 2.4.2, appendix A.1 and A.2. */
inline constexpr std::array<stream_case, 10> chacha20_cases{
    // RFC 8439 section 2.3.2: the block function.
    stream_case{.key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                .nonce = "000000090000004a00000000",
                .initial_counter = 1,
                .plaintext = "",
                .ciphertext =
                    "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed28264"
                    "46079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"},
    // RFC 8439 section 2.4.2: the sunscreen.
    stream_case{.key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                .nonce = "000000000000004a00000000",
                .initial_counter = 1,
                .plaintext = keystream_sunscreen,
                .ciphertext =
                    "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65"
                    "c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d"
                    "6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b4"
                    "0b8eedf2785e42874d"},
    // appendix A.1, test vector 1.
    stream_case{.key = "0000000000000000000000000000000000000000000000000000000000000000",
                .nonce = "000000000000000000000000",
                .initial_counter = 0,
                .plaintext = "",
                .ciphertext =
                    "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7da4159"
                    "7c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586"},
    // appendix A.1, test vector 2.
    stream_case{.key = "0000000000000000000000000000000000000000000000000000000000000000",
                .nonce = "000000000000000000000000",
                .initial_counter = 1,
                .plaintext = "",
                .ciphertext =
                    "9f07e7be5551387a98ba977c732d080dcb0f29a048e3656912c6533e32ee7aed29b721"
                    "769ce64e43d57133b074d839d531ed1f28510afb45ace10a1f4b794d6f"},
    // appendix A.1, test vector 3.
    stream_case{.key = "0000000000000000000000000000000000000000000000000000000000000001",
                .nonce = "000000000000000000000000",
                .initial_counter = 1,
                .plaintext = "",
                .ciphertext =
                    "3aeb5224ecf849929b9d828db1ced4dd832025e8018b8160b82284f3c949aa5a8eca00"
                    "bbb4a73bdad192b5c42f73f2fd4e273644c8b36125a64addeb006c13a0"},
    // appendix A.1, test vector 4.
    stream_case{.key = "00ff000000000000000000000000000000000000000000000000000000000000",
                .nonce = "000000000000000000000000",
                .initial_counter = 2,
                .plaintext = "",
                .ciphertext =
                    "72d54dfbf12ec44b362692df94137f328fea8da73990265ec1bbbea1ae9af0ca13b25a"
                    "a26cb4a648cb9b9d1be65b2c0924a66c54d545ec1b7374f4872e99f096"},
    // appendix A.1, test vector 5.
    stream_case{.key = "0000000000000000000000000000000000000000000000000000000000000000",
                .nonce = "000000000000000000000002",
                .initial_counter = 0,
                .plaintext = "",
                .ciphertext =
                    "c2c64d378cd536374ae204b9ef933fcd1a8b2288b3dfa49672ab765b54ee27c78a970e"
                    "0e955c14f3a88e741b97c286f75f8fc299e8148362fa198a39531bed6d"},
    // appendix A.2, test vector 1.
    stream_case{.key = "0000000000000000000000000000000000000000000000000000000000000000",
                .nonce = "000000000000000000000000",
                .initial_counter = 0,
                .plaintext = "00000000000000000000000000000000000000000000000000000000000000000000"
                             "000000000000000000000000000000000000000000000000000000000000",
                .ciphertext =
                    "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7da4159"
                    "7c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586"},
    // appendix A.2, test vector 2.
    stream_case{.key = "0000000000000000000000000000000000000000000000000000000000000001",
                .nonce = "000000000000000000000002",
                .initial_counter = 1,
                .plaintext = "416e79207375626d697373696f6e20746f20746865204945544620696e74656e6465"
                             "642062792074686520436f6e7472696275746f7220666f72207075626c6963617469"
                             "6f6e20617320616c6c206f722070617274206f6620616e204945544620496e746572"
                             "6e65742d4472616674206f722052464320616e6420616e792073746174656d656e74"
                             "206d6164652077697468696e2074686520636f6e74657874206f6620616e20494554"
                             "4620616374697669747920697320636f6e7369646572656420616e20224945544620"
                             "436f6e747269627574696f6e222e20537563682073746174656d656e747320696e63"
                             "6c756465206f72616c2073746174656d656e747320696e2049455446207365737369"
                             "6f6e732c2061732077656c6c206173207772697474656e20616e6420656c65637472"
                             "6f6e696320636f6d6d756e69636174696f6e73206d61646520617420616e79207469"
                             "6d65206f7220706c6163652c20776869636820617265206164647265737365642074"
                             "6f",
                .ciphertext =
                    "a3fbf07df3fa2fde4f376ca23e82737041605d9f4f4f57bd8cff2c1d4b7955ec2a9794"
                    "8bd3722915c8f3d337f7d370050e9e96d647b7c39f56e031ca5eb6250d4042e02785ec"
                    "ecfa4b4bb5e8ead0440e20b6e8db09d881a7c6132f420e52795042bdfa7773d8a90514"
                    "47b3291ce1411c680465552aa6c405b7764d5e87bea85ad00f8449ed8f72d0d662ab05"
                    "2691ca66424bc86d2df80ea41f43abf937d3259dc4b2d0dfb48a6c9139ddd7f76966e9"
                    "28e635553ba76c5c879d7b35d49eb2e62b0871cdac638939e25e8a1e0ef9d5280fa8ca"
                    "328b351c3c765989cbcf3daa8b6ccc3aaf9f3979c92b3720fc88dc95ed84a1be059c64"
                    "99b9fda236e7e818b04b0bc39c1e876b193bfe5569753f88128cc08aaa9b63d1a16f80"
                    "ef2554d7189c411f5869ca52c5b83fa36ff216b9c1d30062bebcfd2dc5bce0911934fd"
                    "a79a86f6e698ced759c3ff9b6477338f3da4f9cd8514ea9982ccafb341b2384dd902f3"
                    "d1ab7ac61dd29c6f21ba5b862f3730e37cfdc4fd806c22f221"},
    // appendix A.2, test vector 3.
    stream_case{.key = "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0",
                .nonce = "000000000000000000000002",
                .initial_counter = 42,
                .plaintext = "2754776173206272696c6c69672c20616e642074686520736c6974687920746f7665"
                             "730a446964206779726520616e642067696d626c6520696e2074686520776162653a"
                             "0a416c6c206d696d737920776572652074686520626f726f676f7665732c0a416e64"
                             "20746865206d6f6d65207261746873206f757467726162652e",
                .ciphertext =
                    "62e6347f95ed87a45ffae7426f27a1df5fb69110044c0d73118effa95b01e5cf166d3d"
                    "f2d721caf9b21e5fb14c616871fd84c54f9d65b283196c7fe4f60553ebf39c6402c422"
                    "34e32a356b3e764312a61a5532055716ead6962568f87d3f3f7704c6a8d1bcd1bf4d50"
                    "d6154b6da731b187b58dfd728afa36757a797ac188d1"},
};

/**
 * ChaCha20's block function, RFC 8439 section 2.3's pseudocode, portable and slow: the test's own
 * reference for the counters the RFC has no vector for.
 *
 * @param key The 32-byte key.
 * @param nonce The 12-byte nonce.
 * @param counter The block counter.
 * @return The 64-byte serialized block.
 */
inline std::array<std::uint8_t, 64> reference_chacha20_block(std::span<std::uint8_t const> key,
                                                             std::span<std::uint8_t const> nonce,
                                                             std::uint32_t counter) {
    auto const word = [](std::span<std::uint8_t const> bytes, std::size_t at) {
        return std::uint32_t{bytes[at]} | (std::uint32_t{bytes[at + 1]} << 8U) |
               (std::uint32_t{bytes[at + 2]} << 16U) | (std::uint32_t{bytes[at + 3]} << 24U);
    };
    std::array<std::uint32_t, 16> state{0x61707865U, 0x3320646eU, 0x79622d32U, 0x6b206574U};
    for (std::size_t i = 0; i < 8; ++i) {
        state[4 + i] = word(key, 4 * i);
    }
    state[12] = counter;
    for (std::size_t i = 0; i < 3; ++i) {
        state[13 + i] = word(nonce, 4 * i);
    }
    auto working = state;
    auto const quarter_round = [&working](std::size_t a, std::size_t b, std::size_t c,
                                          std::size_t d) {
        auto const rotate = [](std::uint32_t value, unsigned bits) {
            return static_cast<std::uint32_t>((value << bits) | (value >> (32U - bits)));
        };
        working[a] += working[b];
        working[d] = rotate(working[d] ^ working[a], 16U);
        working[c] += working[d];
        working[b] = rotate(working[b] ^ working[c], 12U);
        working[a] += working[b];
        working[d] = rotate(working[d] ^ working[a], 8U);
        working[c] += working[d];
        working[b] = rotate(working[b] ^ working[c], 7U);
    };
    for (int round = 0; round < 10; ++round) {
        quarter_round(0, 4, 8, 12);
        quarter_round(1, 5, 9, 13);
        quarter_round(2, 6, 10, 14);
        quarter_round(3, 7, 11, 15);
        quarter_round(0, 5, 10, 15);
        quarter_round(1, 6, 11, 12);
        quarter_round(2, 7, 8, 13);
        quarter_round(3, 4, 9, 14);
    }
    std::array<std::uint8_t, 64> block{};
    for (std::size_t i = 0; i < 16; ++i) {
        std::uint32_t const sum = working[i] + state[i];
        for (std::size_t j = 0; j < 4; ++j) {
            block[(4 * i) + j] = static_cast<std::uint8_t>(sum >> (8U * j));
        }
    }
    return block;
}

/** The known answers: each case both ways, through the member and the free form. */
template <class Cipher>
void check_stream_cipher_cases() {
    namespace crypto = webcpp::crypto;
    for (auto const& c : chacha20_cases) {
        auto made = Cipher::from_key(from_hex(c.key));
        if (!BOOST_TEST(made.has_value())) {
            continue;
        }
        auto const nonce = from_hex(c.nonce);
        auto const plaintext = c.plaintext.empty()
                                   ? std::vector<std::uint8_t>(c.ciphertext.size() / 2)
                                   : from_hex(c.plaintext);
        auto data = plaintext;
        BOOST_TEST(made->apply_keystream(nonce, data, c.initial_counter).has_value());
        BOOST_TEST_EQ(to_hex(data), c.ciphertext);
        BOOST_TEST(crypto::unauthenticated_encryption::apply_keystream(*made, nonce, data,
                                                                       c.initial_counter)
                       .has_value());
        BOOST_TEST(data == plaintext);
    }
}

/**
 * The guards in their order, each leaving the data untouched: a key of another size, a nonce of
 * another size, a moved-from object (before the nonce's size), the counter's end.
 */
template <class Cipher>
void check_stream_cipher_guards() {
    namespace crypto = webcpp::crypto;
    std::array<std::uint8_t, 33> long_key{};
    BOOST_TEST(Cipher::from_key(std::span(long_key).first(31)).error() ==
               crypto::error::invalid_key_size);
    BOOST_TEST(Cipher::from_key(long_key).error() == crypto::error::invalid_key_size);
    BOOST_TEST(Cipher::from_key({}).error() == crypto::error::invalid_key_size);
    auto made = Cipher::from_key(std::span(long_key).first(32));
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    std::array<std::uint8_t, 24> const nonce{};
    std::array<std::uint8_t, 100> data{};
    data.fill(0x6c);  // a guard's refusal leaves this pattern, not only zeroes, untouched
    auto const untouched = data;
    for (std::size_t const size : {0U, 8U, 11U, 13U, 24U}) {
        BOOST_TEST(made->apply_keystream(std::span(nonce).first(size), data, 0).error() ==
                   crypto::error::invalid_nonce_size);
        BOOST_TEST(crypto::unauthenticated_encryption::apply_keystream(
                       *made, std::span(nonce).first(size), data, 0)
                       .error() == crypto::error::invalid_nonce_size);
    }
    BOOST_TEST(data == untouched);
    Cipher const moved = std::move(*made);
    BOOST_TEST(made->apply_keystream(std::span(nonce).first(12), data, 0).error() ==
               crypto::error::invalid_state);
    // The state before the nonce's size, both wrong.
    BOOST_TEST(made->apply_keystream(std::span(nonce).first(8), data, 0).error() ==
               crypto::error::invalid_state);
    BOOST_TEST(crypto::unauthenticated_encryption::apply_keystream(*made, std::span(nonce).first(8),
                                                                   data, 0)
                   .error() == crypto::error::invalid_state);
    BOOST_TEST(data == untouched);
}

/**
 * The counter's end (owner decision 7): 64 bytes at 2^32 - 1 run, as the reference's block; 65
 * there overflow, the data untouched; 128 at 2^32 - 2 run, as two of the reference's blocks;
 * nothing at 2^32 - 1 runs.
 */
template <class Cipher>
void check_stream_cipher_counter_end() {
    namespace crypto = webcpp::crypto;
    auto const key = from_hex(chacha20_cases[1].key);
    auto const nonce = from_hex(chacha20_cases[1].nonce);
    auto made = Cipher::from_key(key);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    constexpr std::uint32_t last = std::numeric_limits<std::uint32_t>::max();
    std::array<std::uint8_t, 128> data{};
    BOOST_TEST(made->apply_keystream(nonce, std::span(data).first(64), last).has_value());
    BOOST_TEST(
        std::ranges::equal(std::span(data).first(64), reference_chacha20_block(key, nonce, last)));
    data.fill(0x6c);
    auto const untouched = data;
    BOOST_TEST(made->apply_keystream(nonce, std::span(data).first(65), last).error() ==
               crypto::error::counter_overflow);
    BOOST_TEST(crypto::unauthenticated_encryption::apply_keystream(*made, nonce,
                                                                   std::span(data).first(65), last)
                   .error() == crypto::error::counter_overflow);
    BOOST_TEST(made->apply_keystream(nonce, data, last).error() == crypto::error::counter_overflow);
    BOOST_TEST(data == untouched);
    data.fill(0);
    BOOST_TEST(made->apply_keystream(nonce, data, last - 1).has_value());
    BOOST_TEST(std::ranges::equal(std::span(data).first(64),
                                  reference_chacha20_block(key, nonce, last - 1)));
    BOOST_TEST(std::ranges::equal(std::span(data).subspan(64),
                                  reference_chacha20_block(key, nonce, last)));
    BOOST_TEST(made->apply_keystream(nonce, std::span<std::uint8_t>(), last).has_value());
    // The reference agrees with the RFC where the RFC has a vector.
    BOOST_TEST_EQ(to_hex(reference_chacha20_block(from_hex(chacha20_cases[0].key),
                                                  from_hex(chacha20_cases[0].nonce), 1)),
                  chacha20_cases[0].ciphertext);
}

/**
 * The stream across calls, the nonce inside the data, empty data with a null data(), and the key
 * as a secure::secret<32>.
 */
template <class Cipher>
void check_stream_cipher_uses() {
    namespace crypto = webcpp::crypto;
    auto const key = from_hex(chacha20_cases[1].key);
    auto const nonce = from_hex(chacha20_cases[1].nonce);
    auto made = Cipher::from_key(key);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    // 128 bytes from 7 are 64 from 7, then 64 from 8.
    std::array<std::uint8_t, 128> whole{};
    std::array<std::uint8_t, 128> pieces{};
    BOOST_TEST(made->apply_keystream(nonce, whole, 7).has_value());
    BOOST_TEST(made->apply_keystream(nonce, std::span(pieces).first(64), 7).has_value());
    BOOST_TEST(made->apply_keystream(nonce, std::span(pieces).subspan(64), 8).has_value());
    BOOST_TEST(whole == pieces);
    // A partial block, then a later block: the keystream of each block is the block's own.
    std::array<std::uint8_t, 100> partial{};
    BOOST_TEST(made->apply_keystream(nonce, partial, 7).has_value());
    BOOST_TEST(std::ranges::equal(partial, std::span(whole).first(100)));
    // The nonce inside the data, which the call overwrites: the nonce read is the one given.
    std::array<std::uint8_t, 80> inside{};
    std::ranges::copy(nonce, inside.begin());
    std::array<std::uint8_t, 80> expected = inside;
    BOOST_TEST(made->apply_keystream(nonce, expected, 1).has_value());
    BOOST_TEST(made->apply_keystream(std::span(inside).first(12), inside, 1).has_value());
    BOOST_TEST(inside == expected);
    // Empty data whose data() is null runs, member and free.
    BOOST_TEST(made->apply_keystream(nonce, std::span<std::uint8_t>(), 0).has_value());
    BOOST_TEST(crypto::unauthenticated_encryption::apply_keystream(*made, nonce,
                                                                   std::span<std::uint8_t>(), 0)
                   .has_value());
    // The key as a secure::secret<32>, an HKDF's or an agreement's output, by its bytes(), as HPKE
    // keys its AEAD, and crypto::from_key.
    webcpp::secure::secret<32> key_secret;
    std::ranges::copy(key, key_secret.writable().begin());
    auto from_secret = Cipher::from_key(key_secret.bytes());
    auto from_factory = crypto::from_key<Cipher>(key_secret.bytes());
    std::array<std::uint8_t, 128> again{};
    std::array<std::uint8_t, 128> factory{};
    BOOST_TEST(from_secret.has_value() && from_secret->apply_keystream(nonce, again, 7));
    BOOST_TEST(from_factory.has_value() && from_factory->apply_keystream(nonce, factory, 7));
    BOOST_TEST(again == whole);
    BOOST_TEST(factory == whole);
}

/**
 * Moves (Review Focus 6): the target works, the source refuses with invalid_state, moving an
 * empty object gives an empty one, an assignment back carries the key, a self-move keeps it.
 */
template <class Cipher>
void check_stream_cipher_moves() {
    namespace crypto = webcpp::crypto;
    auto const& c = chacha20_cases[1];
    auto const key = from_hex(c.key);
    auto const nonce = from_hex(c.nonce);
    auto const plaintext = from_hex(c.plaintext);
    auto const encrypts_the_case = [&](Cipher& cipher) {
        auto data = plaintext;
        return cipher.apply_keystream(nonce, data, c.initial_counter).has_value() &&
               to_hex(data) == c.ciphertext;
    };
    auto const refused = [&](Cipher& cipher) {
        std::array<std::uint8_t, 4> data{1, 2, 3, 4};
        return cipher.apply_keystream(nonce, data, 0).error() == crypto::error::invalid_state &&
               data == std::array<std::uint8_t, 4>{1, 2, 3, 4};
    };
    auto made = Cipher::from_key(key);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    Cipher moved = std::move(*made);
    BOOST_TEST(encrypts_the_case(moved));
    BOOST_TEST(refused(*made));
    Cipher empty = std::move(*made);
    BOOST_TEST(refused(empty));
    *made = std::move(moved);
    BOOST_TEST(encrypts_the_case(*made));
    BOOST_TEST(refused(moved));
    auto& self = *made;
    *made = std::move(self);
    BOOST_TEST(encrypts_the_case(*made));
    // An assignment over a live object from an empty one leaves it empty.
    auto other = Cipher::from_key(key);
    if (BOOST_TEST(other.has_value())) {
        *other = std::move(empty);
        BOOST_TEST(refused(*other));
    }
}

/**
 * Every check of a ChaCha20 on one backend.
 *
 * @tparam Cipher `ciphers::chacha20<Backend>`.
 */
template <class Cipher>
void check_stream_cipher() {
    static_assert(Cipher::key_size == 32 && Cipher::nonce_size == 12 && Cipher::block_size == 64);
    static_assert(std::is_same_v<typename Cipher::counter_type, std::uint32_t>);
    check_stream_cipher_cases<Cipher>();
    check_stream_cipher_guards<Cipher>();
    check_stream_cipher_counter_end<Cipher>();
    check_stream_cipher_uses<Cipher>();
    check_stream_cipher_moves<Cipher>();
}

}  // namespace webcpp::test

#endif  // WEBCPP_TEST_CRYPTO_SUPPORT_STREAM_CIPHER_CHECKS_HPP
