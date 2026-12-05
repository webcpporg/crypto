// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The key engines' fallible public_key and export_secret (backend concepts, task 2.1): on a
// stand-in backend whose engine fails them, an Ed25519 and a P-256 key pair's public_key() and
// secret() pass the engine's error on, and Ed25519's PKCS#8 encode, which exports first, writes
// nothing. The shipped engines never fail there, so only a stand-in reaches these paths.

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/ed25519/formats.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/test/exit_status.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>

namespace webcpp::test {
namespace {

/** A backend tag for the key pairs' generic layer alone. */
struct failing_stand_in {};

/** The error public_key and export_secret return, when set; import always succeeds. */
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables): the knob a test turns
boost::system::error_code failing_stand_in_error;

/** The knob's error, or success. */
boost::system::result<void> knob() noexcept {
    if (failing_stand_in_error) {
        return failing_stand_in_error;
    }
    return {};
}

}  // namespace
}  // namespace webcpp::test

namespace webcpp::crypto::detail {

/** The stand-in's Ed25519 key engine: its state holds nothing. */
template <>
struct ed25519_engine<families::ed25519, test::failing_stand_in> {
    using state = ed25519_state<families::ed25519, test::failing_stand_in>;

    /** Succeeds. */
    [[nodiscard]] static boost::system::result<void> import_secret(
        state& /*keyed_state*/, std::span<std::uint8_t const, 32> /*seed_bytes*/) noexcept {
        return {};
    }

    /** Writes zeros, or returns the knob's error. */
    [[nodiscard]] static boost::system::result<void> public_key(
        state const& /*keyed_state*/, std::span<std::uint8_t, 32> output_bytes) noexcept {
        std::ranges::fill(output_bytes, std::uint8_t{0});
        return test::knob();
    }

    /** Writes zeros, or returns the knob's error. */
    [[nodiscard]] static boost::system::result<void> export_secret(
        state const& /*keyed_state*/, std::span<std::uint8_t, 32> output_bytes) noexcept {
        std::ranges::fill(output_bytes, std::uint8_t{0});
        return test::knob();
    }

    /** Nothing to move. */
    static void move(state& /*target_state*/, state& /*source_state*/) noexcept {}

    /** Nothing to wipe. */
    static void reset(state& /*keyed_state*/) noexcept {}
};

/** The stand-in's P-256 key engine: its state holds nothing. */
template <>
struct p_curve_engine<families::p256, test::failing_stand_in> {
    using state = p_curve_state<families::p256, test::failing_stand_in>;

    /** Succeeds. */
    [[nodiscard]] static boost::system::result<void> import_secret(
        state& /*keyed_state*/, std::span<std::uint8_t const, 32> /*scalar_bytes*/) noexcept {
        return {};
    }

    /** Writes zeros, or returns the knob's error. */
    [[nodiscard]] static boost::system::result<void> public_key(
        state const& /*keyed_state*/, std::span<std::uint8_t, 65> output_bytes) noexcept {
        std::ranges::fill(output_bytes, std::uint8_t{0});
        return test::knob();
    }

    /** Writes zeros, or returns the knob's error. */
    [[nodiscard]] static boost::system::result<void> export_secret(
        state const& /*keyed_state*/, std::span<std::uint8_t, 32> output_bytes) noexcept {
        std::ranges::fill(output_bytes, std::uint8_t{0});
        return test::knob();
    }

    /** Nothing to move. */
    static void move(state& /*target_state*/, state& /*source_state*/) noexcept {}

    /** Nothing to wipe. */
    static void reset(state& /*keyed_state*/) noexcept {}
};

}  // namespace webcpp::crypto::detail

namespace {

namespace crypto = webcpp::crypto;
namespace test = webcpp::test;

using ed25519_keypair = crypto::curves::ed25519::basic_keypair<test::failing_stand_in>;
using p256_keypair = crypto::curves::p256::basic_keypair<test::failing_stand_in>;

/** Whether `made` failed with the engine's error. */
template <class Result>
bool failed_with_backend_failure(Result const& made) {
    return !made.has_value() && made.error() == crypto::error::backend_failure;
}

void ed25519_errors_passed_on() {
    test::failing_stand_in_error = {};
    std::array<std::uint8_t, 32> const seed{1};
    auto const key = ed25519_keypair::from_secret(seed).value();
    BOOST_TEST(key.public_key().has_value());

    test::failing_stand_in_error = crypto::error::backend_failure;
    BOOST_TEST(failed_with_backend_failure(key.public_key()));
    BOOST_TEST(failed_with_backend_failure(key.secret()));

    // The PKCS#8 encode exports first: on the engine's error it writes nothing.
    std::array<std::uint8_t, 48> output{};
    std::ranges::fill(output, std::uint8_t{0xa5});
    auto const written =
        webcpp::codecs::value_codec<crypto::formats::pkcs8_t, ed25519_keypair>::encode(
            crypto::formats::pkcs8, key, output);
    BOOST_TEST(failed_with_backend_failure(written));
    BOOST_TEST(std::ranges::all_of(output, [](std::uint8_t byte) { return byte == 0xa5; }));
    BOOST_TEST(failed_with_backend_failure(webcpp::codecs::encode(crypto::formats::pkcs8, key)));
    test::failing_stand_in_error = {};
}

void p256_errors_passed_on() {
    test::failing_stand_in_error = {};
    std::array<std::uint8_t, 32> scalar{};
    scalar.back() = 1;
    auto const key = p256_keypair::from_secret(scalar).value();
    BOOST_TEST(key.secret().has_value());

    test::failing_stand_in_error = crypto::error::backend_failure;
    BOOST_TEST(failed_with_backend_failure(key.public_key()));
    BOOST_TEST(failed_with_backend_failure(key.secret()));
    test::failing_stand_in_error = {};
}

}  // namespace

int main() {
    ed25519_errors_passed_on();
    p256_errors_passed_on();
    return test::exit_status(boost::report_errors());
}
