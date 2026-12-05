// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A test-only P-256 backend for the message tests of the capability assertions (backend-concepts
// design D5, D9): its engine, marked as its header's own (`specialized_engine_v`), as a shipped
// backend's is, signs and verifies a message, never a digest (`p256_ecdsa_message_signing`,
// `p256_ecdsa_message_verifying`, the form WebCrypto's ECDSA has), draws its keys and gives their
// public point, and checks a point without decompressing one (`valid_point` and no `decompress`,
// so not `p256_point`). Its operations are stand-ins with known answers, which
// p256_message_form_test runs: a key is a handle, its point fixed bytes, and a signature of a
// message carries the message's size in r and a high S, which crypto makes low; the message tests
// compile against it, and stop.

#ifndef WEBCPP_TEST_CRYPTO_BACKENDS_MESSAGE_ONLY_HPP
#define WEBCPP_TEST_CRYPTO_BACKENDS_MESSAGE_ONLY_HPP

#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/detail/backend/p256.hpp>
#include <webcpp/crypto/detail/engines.hpp>
#include <webcpp/crypto/detail/p_curves.hpp>
#include <webcpp/crypto/error.hpp>

#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace webcpp::test::message_only_backend {

/** The backend's tag. */
struct message_only {};

/** Its state: a handle, as an opaque key's. */
struct handle_state {
    /** The key's index in the backend. */
    std::size_t handle = 0;
};

}  // namespace webcpp::test::message_only_backend

namespace webcpp::crypto::detail {

/** P-256's state on the message-only backend: a handle. */
template <>
struct p_curve_state<families::p256, test::message_only_backend::message_only>
    : test::message_only_backend::handle_state {};

}  // namespace webcpp::crypto::detail

namespace webcpp::test::message_only_backend {

/** The order n of P-256 less one: a high S, which crypto's low-S form replaces with 1. */
inline constexpr std::array<std::uint8_t, 32> order_less_one{
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x50,
};

/** The byte every coordinate of a key's point holds. */
inline constexpr std::uint8_t point_byte = 0x11;

/** The number of `verify_message` calls the engine has had, which a test resets and reads. */
[[nodiscard]] inline std::size_t& verify_message_calls() noexcept {
    static std::size_t calls = 0;
    return calls;
}

/** Its engine: the message form of ECDSA, generation, the public point, a point's check. */
struct p256_engine {
    /** The state. */
    using state = crypto::detail::p_curve_state<crypto::families::p256, message_only>;

    /** Draws a key: the handle 1. */
    [[nodiscard]] static boost::system::result<void> generate(state& key_state) noexcept {
        key_state.handle = 1;
        return {};
    }

    /** The public point: the uncompressed prefix, then `point_byte` throughout. */
    [[nodiscard]] static boost::system::result<void> public_key(
        state const& /*key_state*/, std::span<std::uint8_t, 65> point_output) noexcept {
        point_output[0] = 0x04;
        std::ranges::fill(point_output.subspan(1), point_byte);
        return {};
    }

    /**
     * Signs a message, which it would hash: r the message's size, at most 255, and S the high
     * `order_less_one`.
     */
    [[nodiscard]] static boost::system::result<void> sign_message(
        state const& key_state, std::span<std::uint8_t const> message_bytes,
        std::span<std::uint8_t, 64> signature_output) noexcept {
        if (key_state.handle == 0 || message_bytes.size() > 255) {
            return crypto::error::backend_failure;
        }
        std::ranges::fill(signature_output.first<32>(), std::uint8_t{0});
        signature_output[31] = static_cast<std::uint8_t>(message_bytes.size());
        std::ranges::copy(order_less_one, signature_output.last<32>().begin());
        return {};
    }

    /**
     * Verifies a signature of a message, which it would hash: valid when r is the message's size
     * and S is 1, `sign_message`'s signature made low S; `invalid_signature` otherwise. Counts the
     * call in `verify_message_calls`.
     */
    [[nodiscard]] static boost::system::result<void> verify_message(
        std::span<std::uint8_t const, 65> /*point_bytes*/,
        std::span<std::uint8_t const> message_bytes,
        std::span<std::uint8_t const, 64> signature_bytes) noexcept {
        ++verify_message_calls();
        std::array<std::uint8_t, 64> expected{};
        expected[31] = static_cast<std::uint8_t>(message_bytes.size());
        expected[63] = 1;
        if (message_bytes.size() > 255 || !std::ranges::equal(signature_bytes, expected)) {
            return crypto::error::invalid_signature;
        }
        return {};
    }

    /** Whether a point is on the curve. */
    [[nodiscard]] static bool valid_point(
        std::span<std::uint8_t const, 65> /*point_bytes*/) noexcept {
        return false;
    }

    /** Moves a state, leaving the source as `reset` leaves it. */
    static void move(state& target_state, state& source_state) noexcept {
        target_state.handle = source_state.handle;
        source_state.handle = 0;
    }

    /** Releases a state. */
    static void reset(state& key_state) noexcept { key_state.handle = 0; }
};

}  // namespace webcpp::test::message_only_backend

namespace webcpp::crypto::detail {

/** P-256's engine on the message-only backend. */
template <>
struct p_curve_engine<families::p256, test::message_only_backend::message_only>
    : test::message_only_backend::p256_engine {};

/** The engine is this header's own, as a shipped backend's is (design D9). */
template <>
inline constexpr bool
    specialized_engine_v<p_curve_engine<families::p256, test::message_only_backend::message_only>> =
        true;

}  // namespace webcpp::crypto::detail

// The split the message tests rely on.
static_assert(
    webcpp::crypto::detail::backend::p256_ecdsa_message_signing<
        webcpp::crypto::detail::p_curve_engine<webcpp::crypto::families::p256,
                                               webcpp::test::message_only_backend::message_only>>);
static_assert(
    !webcpp::crypto::detail::backend::p256_ecdsa_signing<webcpp::crypto::detail::p_curve_engine<
        webcpp::crypto::families::p256, webcpp::test::message_only_backend::message_only>>);
static_assert(
    webcpp::crypto::detail::backend::p256_ecdsa_message_verifying<
        webcpp::crypto::detail::p_curve_engine<webcpp::crypto::families::p256,
                                               webcpp::test::message_only_backend::message_only>>);
static_assert(
    !webcpp::crypto::detail::backend::p256_ecdsa_verifying<webcpp::crypto::detail::p_curve_engine<
        webcpp::crypto::families::p256, webcpp::test::message_only_backend::message_only>>);
static_assert(
    !webcpp::crypto::detail::backend::p256_point<webcpp::crypto::detail::p_curve_engine<
        webcpp::crypto::families::p256, webcpp::test::message_only_backend::message_only>>);

#endif  // WEBCPP_TEST_CRYPTO_BACKENDS_MESSAGE_ONLY_HPP
