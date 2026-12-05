// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The stream cipher's contract reads the algorithm's own shape, never ChaCha20's (owner decision
// 7, design D3, D9): a test-only stand-in of another shape, a 16-byte key, an 8-byte nonce,
// 16-byte blocks and an 8-bit counter, is an unauthenticated_encryption::stream_cipher, its free
// form runs it, and detail::counter_overflows gives its counter's end, as it gives ChaCha20's and
// a 64-bit counter's; its asynchronous free forms, crypto::async_from_key and
// unauthenticated_encryption::async_apply_keystream, run it too: through the stand-in's members
// made with detail::complete_by_post where it has them, and over its synchronous from_key and
// apply_keystream, posted, where it has none, a private noexcept default constructor that
// befriends detail::async_access giving the error completion's empty object. No backend is linked.

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/factories.hpp>
#include <webcpp/crypto/unauthenticated_encryption/stream_cipher.hpp>
#include <webcpp/test/exit_status.hpp>

#include <webcpp/asio/io_context.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/result.hpp>

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <type_traits>
#include <utility>

namespace crypto = webcpp::crypto;
namespace unauthenticated_encryption = webcpp::crypto::unauthenticated_encryption;

namespace webcpp::test {
namespace {

/**
 * A stream cipher of another shape than ChaCha20's, for the contract's tests alone: its keystream
 * is no cipher, each byte a function of the key, the nonce, the block's counter and the byte's
 * place.
 *
 * @tparam AsyncMembers Whether it has the members `async_from_key` and `async_apply_keystream`.
 */
template <bool AsyncMembers>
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
    [[nodiscard]] static boost::system::result<stand_in_stream_cipher> from_key(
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
    [[nodiscard]] boost::system::result<void> apply_keystream(
        std::span<std::uint8_t const> nonce_bytes, std::span<std::uint8_t> data_bytes,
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

    /**
     * Keys a stand-in asynchronously: `from_key` run when the operation is initiated, its result
     * posted to `completion_executor`.
     *
     * @tparam Executor The executor's type.
     * @tparam CompletionToken The completion token's type.
     * @param completion_executor The executor the completion is posted to.
     * @param key_bytes The key, `key_size` bytes.
     * @param completion_token The completion token, of signature
     * `void(boost::system::error_code, stand_in_stream_cipher)`.
     * @return What the completion token's `async_result` gives.
     */
    template <class Executor, class CompletionToken>
        requires AsyncMembers
    static auto async_from_key(Executor const& completion_executor,
                               std::span<std::uint8_t const> key_bytes,
                               CompletionToken&& completion_token) {
        return crypto::detail::complete_by_post(
            completion_executor, completion_token,
            [key_bytes]() noexcept { return from_key(key_bytes); });
    }

    /**
     * XORs the keystream asynchronously: `apply_keystream` run when the operation is initiated,
     * its result posted to `completion_executor`.
     *
     * @tparam Executor The executor's type.
     * @tparam CompletionToken The completion token's type.
     * @param completion_executor The executor the completion is posted to.
     * @param nonce_bytes The nonce, `nonce_size` bytes.
     * @param data_bytes The data.
     * @param initial_counter The first block's counter.
     * @param completion_token The completion token, of signature `void(boost::system::error_code)`.
     * @return What the completion token's `async_result` gives.
     */
    template <class Executor, class CompletionToken>
        requires AsyncMembers
    auto async_apply_keystream(Executor const& completion_executor,
                               std::span<std::uint8_t const> nonce_bytes,
                               std::span<std::uint8_t> data_bytes, counter_type initial_counter,
                               CompletionToken&& completion_token) {
        return crypto::detail::complete_by_post(
            completion_executor, completion_token,
            [this, nonce_bytes, data_bytes, initial_counter]() noexcept {
                return apply_keystream(nonce_bytes, data_bytes, initial_counter);
            });
    }

private:
    std::array<std::uint8_t, key_size> key_{};
};

/** No friend of the stand-in below: makes_empty_v finds its constructor out of reach. */
struct nobody {};

/**
 * The stand-in without the asynchronous members, with a private `noexcept` default constructor
 * that `Friend` reaches: through `crypto::detail::async_access`, the free `async_from_key` posts
 * its synchronous `from_key` and gives the empty object on an error.
 *
 * @tparam Friend The class befriended.
 */
template <class Friend>
class private_empty_stream_cipher {
    friend Friend;
    using inner_type = stand_in_stream_cipher<false>;

public:
    /** The key's size. */
    static constexpr std::size_t key_size = inner_type::key_size;
    /** The nonce's size. */
    static constexpr std::size_t nonce_size = inner_type::nonce_size;
    /** The block's size. */
    static constexpr std::size_t block_size = inner_type::block_size;
    /** The block counter: the inner stand-in's. */
    using counter_type = inner_type::counter_type;

    /**
     * Keys a stand-in.
     *
     * @param key_bytes The key, `key_size` bytes.
     * @return The keyed object, or `invalid_key_size`.
     */
    [[nodiscard]] static boost::system::result<private_empty_stream_cipher> from_key(
        std::span<std::uint8_t const> key_bytes) noexcept {
        auto inner = inner_type::from_key(key_bytes);
        if (!inner) {
            return inner.error();
        }
        private_empty_stream_cipher made;
        made.inner_ = inner.unsafe_value();
        return made;
    }

    /**
     * XORs the inner stand-in's keystream into `data_bytes`.
     *
     * @param nonce_bytes The nonce, `nonce_size` bytes.
     * @param data_bytes The data.
     * @param initial_counter The first block's counter.
     * @return Nothing, or `invalid_nonce_size`, or `counter_overflow`.
     */
    [[nodiscard]] boost::system::result<void> apply_keystream(
        std::span<std::uint8_t const> nonce_bytes, std::span<std::uint8_t> data_bytes,
        counter_type initial_counter) noexcept {
        return inner_.apply_keystream(nonce_bytes, data_bytes, initial_counter);
    }

private:
    private_empty_stream_cipher() noexcept = default;

    inner_type inner_;
};

}  // namespace
}  // namespace webcpp::test

namespace {

/** The stand-in with the asynchronous members. */
using stand_in = webcpp::test::stand_in_stream_cipher<true>;
/** The stand-in without them, which the free forms run over its synchronous members. */
using bare_stand_in = webcpp::test::stand_in_stream_cipher<false>;

/** The stand-in whose private default constructor `crypto::detail::async_access` reaches. */
using befriended_stand_in = webcpp::test::private_empty_stream_cipher<crypto::detail::async_access>;
/** The same stand-in, its private default constructor reached by no class of crypto's. */
using unfriended_stand_in = webcpp::test::private_empty_stream_cipher<webcpp::test::nobody>;

/** Whether `Cipher` has the members `async_from_key` and `async_apply_keystream`. */
template <class Cipher>
concept has_async_members = requires(Cipher& cipher, webcpp::asio::io_context& context,
                                     std::span<std::uint8_t const> bytes,
                                     std::span<std::uint8_t> data) {
    Cipher::async_from_key(context.get_executor(), bytes, [](boost::system::error_code, Cipher) {});
    cipher.async_apply_keystream(context.get_executor(), bytes, data,
                                 typename Cipher::counter_type{}, [](boost::system::error_code) {});
};

static_assert(unauthenticated_encryption::stream_cipher<stand_in>);
static_assert(unauthenticated_encryption::stream_cipher<bare_stand_in>);
static_assert(unauthenticated_encryption::stream_cipher<befriended_stand_in>);
// The fallback's empty object: a private noexcept default constructor counts through friendship
// alone, so the free async_from_key posts the befriended stand-in and refuses the other.
static_assert(crypto::detail::async_access::makes_empty_v<befriended_stand_in>);
static_assert(!crypto::detail::async_access::makes_empty_v<unfriended_stand_in>);
static_assert(!std::is_default_constructible_v<befriended_stand_in>);
static_assert(has_async_members<stand_in>);
static_assert(!has_async_members<bare_stand_in>);
static_assert(requires(stand_in& cipher, std::array<std::uint8_t, 8> const& nonce,
                       std::array<std::uint8_t, 4>& data) {
    {
        unauthenticated_encryption::apply_keystream(cipher, nonce, data, std::uint8_t{})
    } -> std::same_as<boost::system::result<void>>;
});

static_assert(requires(stand_in& cipher, webcpp::asio::io_context& context,
                       std::array<std::uint8_t, 8> const& nonce,
                       std::array<std::uint8_t, 4>& data) {
    unauthenticated_encryption::async_apply_keystream(context.get_executor(), cipher, nonce, data,
                                                      std::uint8_t{},
                                                      [](boost::system::error_code) {});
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

/**
 * The asynchronous free forms with a callback: async_from_key gives an object whose keystream is
 * the synchronous one's, and a short key completes with invalid_key_size; 16 bytes at counter
 * 255 give the synchronous bytes, 17 complete with counter_overflow, the data untouched. Each
 * completes through a post, never inside the call.
 *
 * @tparam StandIn The stand-in, with or without the asynchronous members.
 */
template <class StandIn>
void stand_in_runs_asynchronously() {
    std::array<std::uint8_t, 16> key{};
    key.fill(4);
    std::array<std::uint8_t, 8> const nonce{1, 2, 3};
    webcpp::asio::io_context context;
    std::optional<StandIn> made;
    boost::system::error_code made_code = crypto::error::backend_failure;
    boost::system::error_code short_code;
    crypto::async_from_key<StandIn>(
        context.get_executor(), key,
        [&made, &made_code](boost::system::error_code code, StandIn value) {
            made_code = code;
            made.emplace(std::move(value));
        });
    crypto::async_from_key<StandIn>(
        context.get_executor(), std::span(key).first(15),
        [&short_code](boost::system::error_code code, StandIn) { short_code = code; });
    BOOST_TEST(!made.has_value());
    context.run();  // lint-run: the test's event loop
    BOOST_TEST(!made_code);
    BOOST_TEST(short_code == crypto::error::invalid_key_size);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    std::array<std::uint8_t, 16> expected{};
    BOOST_TEST(made->apply_keystream(nonce, expected, 255).has_value());
    std::array<std::uint8_t, 16> data{};
    boost::system::error_code code = crypto::error::backend_failure;
    unauthenticated_encryption::async_apply_keystream(
        context.get_executor(), *made, nonce, data, std::uint8_t{255},
        [&code](boost::system::error_code done) { code = done; });
    BOOST_TEST(code == crypto::error::backend_failure);
    context.restart();
    context.run();  // lint-run: the test's event loop
    BOOST_TEST(!code);
    BOOST_TEST(data == expected);
    std::array<std::uint8_t, 17> long_data{};
    long_data.fill(0x6c);
    auto const untouched = long_data;
    unauthenticated_encryption::async_apply_keystream(
        context.get_executor(), *made, nonce, long_data, std::uint8_t{255},
        [&code](boost::system::error_code done) { code = done; });
    context.restart();
    context.run();  // lint-run: the test's event loop
    BOOST_TEST(code == crypto::error::counter_overflow);
    BOOST_TEST(long_data == untouched);
}

}  // namespace

int main() {
    stand_in_runs();
    stand_in_runs_asynchronously<stand_in>();
    stand_in_runs_asynchronously<bare_stand_in>();
    stand_in_runs_asynchronously<befriended_stand_in>();
    return webcpp::test::exit_status(boost::report_errors());
}
