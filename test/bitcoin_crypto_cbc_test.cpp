// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include "support/bitcoin_crypto.hpp"

#include <webcpp/crypto/unauthenticated_encryption/aes256_cbc_no_padding.hpp>

#ifdef WEBCPP_SECURE_TEST_WIPE_RECORD
#include <crypto/aes.h>
#include <support/wipe_record.hpp>
#endif

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <limits>
#include <span>

namespace {

using cbc = webcpp::crypto::unauthenticated_encryption::aes256_cbc_no_padding;
using webcpp::crypto::error;
using byte = std::uint8_t;

static_assert(cbc::key_type::extent == 32 && cbc::iv_type::extent == 16);
static_assert(cbc::max_input_size + 16 <= std::numeric_limits<int>::max());
static_assert(cbc::max_input_size + 32 > std::numeric_limits<int>::max());
static_assert(cbc::max_input_size % 16 == 0);

template <std::size_t N>
// The bound of the literal determines the result type.
consteval auto hex(char const (&text)[N]) {  // NOLINT(modernize-avoid-c-arrays)
    static_assert(N % 2 == 1);
    std::array<byte, N / 2> bytes{};
    auto const digit = [](char ch) {
        if (ch >= '0' && ch <= '9') {
            return ch - '0';
        }
        if (ch >= 'a' && ch <= 'f') {
            return ch - 'a' + 10;
        }
        std::terminate();
    };
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        bytes[i] = static_cast<byte>((digit(text[2 * i]) * 16) + digit(text[(2 * i) + 1]));
    }
    return bytes;
}

// NIST SP 800-38A F.2.5 and F.2.6, https://doi.org/10.6028/NIST.SP.800-38A
constexpr auto key = hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
constexpr auto iv = hex("000102030405060708090a0b0c0d0e0f");
constexpr auto plain =
    hex("6bc1bee22e409f96e93d7e117393172a"
        "ae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52ef"
        "f69f2445df4f9b17ad2b417be66c3710");
constexpr auto cipher =
    hex("f58c4c04d6e5f1ba779eabfb5f7bfbd6"
        "9cfc4e967edb808d679f777bc6702c7d"
        "39f23369a9d9bacfa530e26304231461"
        "b2eb05e2c39be9fcda6c19078c6a9d1b");

void check_vectors() {
    for (std::size_t count = 16; count <= plain.size(); count += 16) {
        std::array<byte, 66> buffer{};
        buffer.fill(0x55);
        auto const output = std::span{buffer}.subspan(1, count);
        auto const input = std::span{plain}.first(count);
        auto const expected = std::span{cipher}.first(count);
        BOOST_TEST(cbc::encrypt(key, iv, input, output));
        BOOST_TEST(std::ranges::equal(output, expected));
        BOOST_TEST(buffer.front() == 0x55 && buffer[count + 1] == 0x55);
        BOOST_TEST(cbc::decrypt(key, iv, expected, output));
        BOOST_TEST(std::ranges::equal(output, input));
        BOOST_TEST(buffer.front() == 0x55 && buffer[count + 1] == 0x55);
    }
}

void check_last_block() {
    std::array<byte, 16> message{};
    std::array<byte, 16> encrypted{};
    std::array<byte, 16> decrypted{};
    // These are data, including inputs that resemble PKCS#7 padding.
    for (int suffix = 0; suffix <= 255; ++suffix) {
        message.fill(static_cast<byte>(suffix));
        BOOST_TEST(cbc::encrypt(key, iv, message, encrypted));
        BOOST_TEST(cbc::decrypt(key, iv, encrypted, decrypted));
        BOOST_TEST(decrypted == message);
    }
}

#ifdef WEBCPP_SECURE_TEST_WIPE_RECORD
void check_wipes() {
    namespace recorder = webcpp::test;
    recorder::clear_wipes();
    auto const before = recorder::timing_all_entries;
    std::array<byte, 64> output{};
    BOOST_TEST(cbc::encrypt(key, iv, plain, output));
    BOOST_TEST(cbc::decrypt(key, iv, cipher, output));
    BOOST_TEST(!cbc::decrypt(key, iv, cipher, {}));
    BOOST_TEST_EQ(recorder::timing_all_entries, before + 3);
    auto const sizes = recorder::wiped_sizes();
    BOOST_TEST(sizes.size() == 2 && sizes[0] == sizeof(AES256CBCEncrypt) &&
               sizes[1] == sizeof(AES256CBCDecrypt));
}
#endif

void check_buffers(decltype(&cbc::encrypt) operation) {
    std::array<byte, 96> storage{};
    storage.fill(0xa5);
    auto const before = storage;
    auto const bytes = std::span{storage};
    BOOST_TEST(operation(key, iv, {}, {}));
    for (std::size_t count = 1; count < 64; ++count) {
        if (count % 16 != 0) {
            BOOST_TEST(
                operation(key, iv, std::span{plain}.first(count), bytes.first(count)).error() ==
                error::invalid_input_size);
        }
    }
    BOOST_TEST(operation(key, iv, plain, bytes.first(63)).error() == error::invalid_input_size);
    BOOST_TEST(operation(key, iv, plain, bytes.first(65)).error() == error::invalid_input_size);
    for (std::size_t const offset : {0, 1, 16, 31}) {
        auto const first = bytes.first(32);
        auto const second = bytes.subspan(offset, 32);
        BOOST_TEST(operation(key, iv, first, second).error() == error::invalid_input_size);
        BOOST_TEST(operation(key, iv, second, first).error() == error::invalid_input_size);
    }
    BOOST_TEST(operation(bytes.first<32>(), iv, plain, bytes.subspan(31, 64)).error() ==
               error::invalid_input_size);
    BOOST_TEST(operation(key, bytes.last<16>(), plain, bytes.subspan(17, 64)).error() ==
               error::invalid_input_size);
    BOOST_TEST(storage == before);
    BOOST_TEST(operation(key, iv, bytes.first(48), bytes.last(48)));
}

}  // namespace

void test_cbc() {
    check_vectors();
    check_buffers(cbc::encrypt);
    check_buffers(cbc::decrypt);
    check_last_block();
#ifdef WEBCPP_SECURE_TEST_WIPE_RECORD
    check_wipes();
#endif
}
