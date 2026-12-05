// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// crypto::async_from_key given a stream cipher without the member async_from_key and without a
// default constructor stops with what the posted error completion needs, and with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/async.hpp:* {{webcpp::crypto: async_from_key posts a stream cipher's synchronous from_key, whose error completion gives an empty cipher: give the type a noexcept default constructor, public or private with webcpp::crypto::detail::async_access a friend.}}
// clang-format on
#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/error.hpp>

#include <webcpp/asio/io_context.hpp>

#include <boost/system/error_code.hpp>
#include <boost/system/result.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace {

// A stream cipher of the concept without the member async_from_key and without a default
// constructor: its key is its only constructor's argument.
class stand_in_stream_cipher {
public:
    static constexpr std::size_t key_size = 16;
    static constexpr std::size_t nonce_size = 8;
    static constexpr std::size_t block_size = 16;
    using counter_type = std::uint8_t;

    explicit stand_in_stream_cipher(std::array<std::uint8_t, key_size> const& key) noexcept
        : key_(key) {}

    static boost::system::result<stand_in_stream_cipher> from_key(
        std::span<std::uint8_t const> key_bytes) noexcept {
        if (key_bytes.size() != key_size) {
            return webcpp::crypto::error::invalid_key_size;
        }
        std::array<std::uint8_t, key_size> key{};
        for (std::size_t i = 0; i < key_size; ++i) {
            key[i] = key_bytes[i];
        }
        return stand_in_stream_cipher{key};
    }

    boost::system::result<void> apply_keystream(std::span<std::uint8_t const> /*nonce_bytes*/,
                                                std::span<std::uint8_t> data_bytes,
                                                counter_type /*initial_counter*/) noexcept {
        for (std::size_t i = 0; i < data_bytes.size(); ++i) {
            data_bytes[i] ^= key_[i % key_size];
        }
        return {};
    }

private:
    std::array<std::uint8_t, key_size> key_;
};

static_assert(webcpp::crypto::unauthenticated_encryption::stream_cipher<stand_in_stream_cipher>);

}  // namespace

int main() {
    namespace crypto = webcpp::crypto;
    std::array<std::uint8_t, stand_in_stream_cipher::key_size> const key{};
    webcpp::asio::io_context context;
    crypto::async_from_key<stand_in_stream_cipher>(
        context.get_executor(), key, [](boost::system::error_code, stand_in_stream_cipher) {});
    return 0;
}
