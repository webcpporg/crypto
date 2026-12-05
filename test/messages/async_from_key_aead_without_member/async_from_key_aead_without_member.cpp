// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// crypto::async_from_key given an AEAD of the concept without the member async_from_key stops
// with what it posts (a stream cipher's synchronous from_key alone), and with that error alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/async.hpp:* {{webcpp::crypto: async_from_key runs the synchronous from_key of a stream cipher alone: an AEAD or a secret box without the member async_from_key cannot be made asynchronously.}}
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

// An AEAD of the concept without the member async_from_key.
struct stand_in_aead {
    static constexpr std::size_t key_size = 16;
    static constexpr std::size_t nonce_size = 12;
    static constexpr std::size_t tag_size = 16;
    using result_type = std::array<std::uint8_t, tag_size>;

    static boost::system::result<stand_in_aead> from_key(
        std::span<std::uint8_t const> key_bytes) noexcept {
        if (key_bytes.size() != key_size) {
            return webcpp::crypto::error::invalid_key_size;
        }
        return stand_in_aead{};
    }

    boost::system::result<result_type> seal(std::span<std::uint8_t const> /*nonce_bytes*/,
                                            std::span<std::uint8_t const> /*associated_data_bytes*/,
                                            std::span<std::uint8_t> /*data_bytes*/) noexcept {
        return result_type{};
    }

    boost::system::result<void> open(std::span<std::uint8_t const> /*nonce_bytes*/,
                                     std::span<std::uint8_t const> /*associated_data_bytes*/,
                                     std::span<std::uint8_t> /*data_bytes*/,
                                     std::span<std::uint8_t const> /*tag_bytes*/) noexcept {
        return {};
    }
};

static_assert(webcpp::crypto::secret_key_encryption::aead::cipher<stand_in_aead>);

}  // namespace

int main() {
    namespace crypto = webcpp::crypto;
    std::array<std::uint8_t, stand_in_aead::key_size> const key{};
    webcpp::asio::io_context context;
    crypto::async_from_key<stand_in_aead>(context.get_executor(), key,
                                          [](boost::system::error_code, stand_in_aead) {});
    return 0;
}
