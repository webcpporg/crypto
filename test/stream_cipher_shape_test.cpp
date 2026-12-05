// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The stream cipher's contract reads the algorithm's own shape, never ChaCha20's (owner decision
// 7, design D3, D9): a test-only stand-in of another shape, a 16-byte key, an 8-byte nonce,
// 16-byte blocks and an 8-bit counter, is an unauthenticated_encryption::stream_cipher, its free
// form runs it, and detail::counter_overflows gives its counter's end, as it gives ChaCha20's and
// a 64-bit counter's. No backend is linked.

#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/factories.hpp>
#include <webcpp/crypto/unauthenticated_encryption/stream_cipher.hpp>
#include <webcpp/test/exit_status.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/result.hpp>

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>

namespace crypto = webcpp::crypto;
namespace unauthenticated_encryption = webcpp::crypto::unauthenticated_encryption;

namespace webcpp::test {
namespace {

/**
 * A stream cipher of another shape than ChaCha20's, for the contract's tests alone: its keystream
 * is no cipher, each byte a function of the key, the nonce, the block's counter and the byte's
 * place.
 */
class stand_in_stream_cipher {
public:
    /** The key's size. */
    static constexpr std::size_t key_size = 16;
    /** The nonce's size. */
    static constexpr std::size_t nonce_size = 8;
    /** The block's size. */
    static constexpr std::size_t block_size = 16;
    /** The block counter: 8 bits. */
    using counter_type = std::uint8_t;

    /**
     * Keys a stand-in.
     *
     * @param key_bytes The key, `key_size` bytes.
     * @return The keyed object, or `invalid_key_size`.
     */
    static boost::system::result<stand_in_stream_cipher> from_key(
        std::span<std::uint8_t const> key_bytes) noexcept {
        if (key_bytes.size() != key_size) {
            return crypto::error::invalid_key_size;
        }
        stand_in_stream_cipher made;
        for (std::size_t i = 0; i < key_size; ++i) {
            made.key_[i] = key_bytes[i];
        }
        return made;
    }

    /**
     * XORs the stand-in's keystream into `data_bytes`.
     *
     * @param nonce_bytes The nonce, `nonce_size` bytes.
     * @param data_bytes The data.
     * @param initial_counter The first block's counter.
     * @return Nothing, or `invalid_nonce_size`, or `counter_overflow`.
     */
    boost::system::result<void> apply_keystream(std::span<std::uint8_t const> nonce_bytes,
                                                std::span<std::uint8_t> data_bytes,
                                                counter_type initial_counter) noexcept {
        if (nonce_bytes.size() != nonce_size) {
            return crypto::error::invalid_nonce_size;
        }
        if (crypto::detail::counter_overflows<block_size>(data_bytes.size(), initial_counter)) {
            return crypto::error::counter_overflow;
        }
        for (std::size_t i = 0; i < data_bytes.size(); ++i) {
            auto const block = static_cast<std::uint8_t>(initial_counter + (i / block_size));
            auto const place = i % block_size;
            data_bytes[i] ^= static_cast<std::uint8_t>(
                static_cast<unsigned>(key_[place]) ^
                static_cast<unsigned>(nonce_bytes[place % nonce_size]) ^ (block * 31U) ^ place);
        }
        return {};
    }

private:
    std::array<std::uint8_t, key_size> key_{};
};

}  // namespace
}  // namespace webcpp::test

namespace {

using stand_in = webcpp::test::stand_in_stream_cipher;

static_assert(unauthenticated_encryption::stream_cipher<stand_in>);
static_assert(requires(stand_in& cipher, std::array<std::uint8_t, 8> const& nonce,
                       std::array<std::uint8_t, 4>& data) {
    {
        unauthenticated_encryption::apply_keystream(cipher, nonce, data, std::uint8_t{})
    } -> std::same_as<boost::system::result<void>>;
});

// The counter's end of the stand-in's shape, 16-byte blocks and an 8-bit counter.
static_assert(!crypto::detail::counter_overflows<16>(16, std::uint8_t{255}));
static_assert(crypto::detail::counter_overflows<16>(17, std::uint8_t{255}));
static_assert(!crypto::detail::counter_overflows<16>(4096, std::uint8_t{0}));
static_assert(crypto::detail::counter_overflows<16>(4097, std::uint8_t{0}));
// ChaCha20's: 64-byte blocks, a 32-bit counter.
constexpr std::uint32_t last32 = std::numeric_limits<std::uint32_t>::max();
static_assert(!crypto::detail::counter_overflows<64>(64, last32));
static_assert(crypto::detail::counter_overflows<64>(65, last32));
static_assert(!crypto::detail::counter_overflows<64>(128, last32 - 1));
static_assert(!crypto::detail::counter_overflows<64>(0, last32));
// A 64-bit counter, whose end no sum may wrap.
constexpr std::uint64_t last64 = std::numeric_limits<std::uint64_t>::max();
static_assert(crypto::detail::counter_overflows<64>(65, last64));
static_assert(!crypto::detail::counter_overflows<64>(last64, std::uint64_t{0}));

/** The free form and the member agree, and the guards leave the data untouched. */
void stand_in_runs() {
    std::array<std::uint8_t, 16> key{};
    key.fill(4);
    std::array<std::uint8_t, 8> const nonce{1, 2, 3};
    auto made = crypto::from_key<stand_in>(key);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    std::array<std::uint8_t, 40> member_data{};
    std::array<std::uint8_t, 40> free_data{};
    BOOST_TEST(made->apply_keystream(nonce, member_data, 7).has_value());
    BOOST_TEST(unauthenticated_encryption::apply_keystream(*made, nonce, free_data, 7).has_value());
    BOOST_TEST(member_data == free_data);
    std::array<std::uint8_t, 17> data{};
    data.fill(0x6c);
    auto const untouched = data;
    BOOST_TEST(
        unauthenticated_encryption::apply_keystream(*made, nonce, std::span(data).first(16), 255)
            .has_value());
    data = untouched;
    BOOST_TEST(unauthenticated_encryption::apply_keystream(*made, nonce, data, 255).error() ==
               crypto::error::counter_overflow);
    BOOST_TEST(data == untouched);
    std::array<std::uint8_t, 12> const long_nonce{};
    BOOST_TEST(unauthenticated_encryption::apply_keystream(*made, long_nonce, data, 0).error() ==
               crypto::error::invalid_nonce_size);
    BOOST_TEST(data == untouched);
}

}  // namespace

int main() {
    stand_in_runs();
    return webcpp::test::exit_status(boost::report_errors());
}
