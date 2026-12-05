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
// so not `p256_point`). Its functions are never run: the message tests compile, and stop.

#ifndef WEBCPP_TEST_CRYPTO_BACKENDS_MESSAGE_ONLY_HPP
#define WEBCPP_TEST_CRYPTO_BACKENDS_MESSAGE_ONLY_HPP

#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/detail/backend/p256.hpp>
#include <webcpp/crypto/detail/engines.hpp>
#include <webcpp/crypto/detail/p_curves.hpp>
#include <webcpp/crypto/error.hpp>

#include <boost/system/result.hpp>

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

/** Its engine: the message form of ECDSA, generation, the public point, a point's check. */
struct p256_engine {
    /** The state. */
    using state = crypto::detail::p_curve_state<crypto::families::p256, message_only>;

    /** Draws a key. */
    [[nodiscard]] static boost::system::result<void> generate(state& /*key_state*/) noexcept {
        return crypto::error::backend_failure;
    }

    /** The public point. */
    [[nodiscard]] static boost::system::result<void> public_key(
        state const& /*key_state*/, std::span<std::uint8_t, 65> /*point_output*/) noexcept {
        return crypto::error::backend_failure;
    }

    /** Signs a message, which it hashes. */
    [[nodiscard]] static boost::system::result<void> sign_message(
        state const& /*key_state*/, std::span<std::uint8_t const> /*message_bytes*/,
        std::span<std::uint8_t, 64> /*signature_output*/) noexcept {
        return crypto::error::backend_failure;
    }

    /** Verifies a signature of a message, which it hashes. */
    [[nodiscard]] static boost::system::result<void> verify_message(
        std::span<std::uint8_t const, 65> /*point_bytes*/,
        std::span<std::uint8_t const> /*message_bytes*/,
        std::span<std::uint8_t const, 64> /*signature_bytes*/) noexcept {
        return crypto::error::invalid_signature;
    }

    /** Whether a point is on the curve. */
    [[nodiscard]] static bool valid_point(
        std::span<std::uint8_t const, 65> /*point_bytes*/) noexcept {
        return false;
    }

    /** Moves a state. */
    static void move(state& /*target_state*/, state& /*source_state*/) noexcept {}

    /** Releases a state. */
    static void reset(state& /*key_state*/) noexcept {}
};

}  // namespace webcpp::test::message_only_backend

namespace webcpp::crypto::detail {

/** P-256's state on the message-only backend: a handle. */
template <>
struct p_curve_state<families::p256, test::message_only_backend::message_only>
    : test::message_only_backend::handle_state {};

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
    !webcpp::crypto::detail::backend::p256_point<webcpp::crypto::detail::p_curve_engine<
        webcpp::crypto::families::p256, webcpp::test::message_only_backend::message_only>>);

#endif  // WEBCPP_TEST_CRYPTO_BACKENDS_MESSAGE_ONLY_HPP
