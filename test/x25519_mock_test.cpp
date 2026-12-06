// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// X25519's generic layer on a stand-in backend whose engine reports success for every shared
// secret: a key pair's agree, member and free, refuses an all-zero result itself (design D8), as
// libsodium does, so that a backend that does not refuse it gives the same answer; any other
// result is the shared secret, and an engine's error is passed on, by agree, by from_secret (its
// import's and its public key's), by secret() and by the PKCS#8 encode, which then writes nothing.

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/curves/x25519/formats.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/crypto/keypair.hpp>
#include <webcpp/test/exit_status.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>

namespace webcpp::test {
namespace {

/** A backend tag for X25519's generic layer alone. */
struct x25519_stand_in {};

/** What the stand-in's agree writes, or the error it returns instead. */
struct x25519_stand_in_knobs {
    /** The byte every byte of the shared secret is set to. */
    std::uint8_t fill = 0;
    /** The error every operation returns, when set. */
    boost::system::error_code error;
    /** The error public_key alone returns, when set: import succeeds, so from_secret reaches it. */
    boost::system::error_code public_key_error;
};

// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables): the knobs a test turns
x25519_stand_in_knobs x25519_stand_in_control{};

}  // namespace
}  // namespace webcpp::test

namespace webcpp::crypto::detail {

/** The stand-in's engine: agree writes the knob's byte and succeeds, as a backend that does
 *  not refuse an all-zero shared secret would. Its state holds nothing. */
template <>
struct x25519_engine<families::x25519, test::x25519_stand_in> {
    using state = x25519_state<families::x25519, test::x25519_stand_in>;

    /** Succeeds, or returns the knob's error. */
    [[nodiscard]] static boost::system::result<void> import_secret(
        state& /*keyed_state*/, std::span<std::uint8_t const, 32> /*secret_key*/) noexcept {
        if (test::x25519_stand_in_control.error) {
            return test::x25519_stand_in_control.error;
        }
        return {};
    }

    /** Writes the knob's byte, or returns the knob's error. */
    [[nodiscard]] static boost::system::result<void> public_key(
        state const& /*keyed_state*/, std::span<std::uint8_t, 32> out) noexcept {
        if (test::x25519_stand_in_control.error) {
            return test::x25519_stand_in_control.error;
        }
        if (test::x25519_stand_in_control.public_key_error) {
            return test::x25519_stand_in_control.public_key_error;
        }
        std::ranges::fill(out, test::x25519_stand_in_control.fill);
        return {};
    }

    /** Writes the knob's byte, or returns the knob's error. */
    [[nodiscard]] static boost::system::result<void> export_secret(
        state const& /*keyed_state*/, std::span<std::uint8_t, 32> out) noexcept {
        if (test::x25519_stand_in_control.error) {
            return test::x25519_stand_in_control.error;
        }
        std::ranges::fill(out, test::x25519_stand_in_control.fill);
        return {};
    }

    /** Writes the knob's byte, or returns the knob's error. */
    [[nodiscard]] static boost::system::result<void> agree(
        state const& /*keyed_state*/, std::span<std::uint8_t const, 32> /*peer_public_key*/,
        std::span<std::uint8_t, 32> out) noexcept {
        if (test::x25519_stand_in_control.error) {
            return test::x25519_stand_in_control.error;
        }
        std::ranges::fill(out, test::x25519_stand_in_control.fill);
        return {};
    }

    /** Nothing to move. */
    static void move(state& /*target_state*/, state& /*source_state*/) noexcept {}

    /** Nothing to wipe. */
    static void reset(state& /*keyed_state*/) noexcept {}
};

}  // namespace webcpp::crypto::detail

// Its state holds no secret key's bytes: crypto_kx, crypto_box and the sealed box, which read them,
// refuse it by name (x25519_access::secret_bytes).
static_assert(
    !webcpp::crypto::detail::x25519_state_holds_secret_key<webcpp::test::x25519_stand_in>);

namespace {

namespace crypto = webcpp::crypto;
namespace test = webcpp::test;
using stand_in = crypto::curves::x25519::basic_keypair<test::x25519_stand_in>;

/** The stand-in's key pair of the secret key {9}, made while the knobs are clear. */
stand_in made_keypair() {
    test::x25519_stand_in_control = {};
    std::array<std::uint8_t, 32> const key{9};
    return stand_in::from_secret(key).value();
}

/** The peer key {9}. */
crypto::curves::x25519::public_key peer_key() {
    std::array<std::uint8_t, 32> const key{9};
    return crypto::curves::x25519::public_key::from_bytes(key).value();
}

void all_zero_refused() {
    auto const key = made_keypair();
    test::x25519_stand_in_control = {};
    auto const shared = key.agree(peer_key());
    BOOST_TEST(!shared.has_value());
    if (!shared) {
        BOOST_TEST(shared.error() == crypto::error::weak_public_key);
    }
    auto const free_shared = crypto::agree(key, peer_key());
    BOOST_TEST(!free_shared.has_value());
    if (!free_shared) {
        BOOST_TEST(free_shared.error() == crypto::error::weak_public_key);
    }
}

void other_result_kept() {
    auto const key = made_keypair();
    test::x25519_stand_in_control = {.fill = 0x5a, .error = {}, .public_key_error = {}};
    auto const shared = key.agree(peer_key());
    BOOST_TEST(shared.has_value());
    if (shared) {
        auto const bytes = shared->bytes();
        BOOST_TEST(std::ranges::all_of(bytes, [](std::uint8_t byte) { return byte == 0x5a; }));
    }
}

void engine_error_passed_on() {
    auto const key = made_keypair();
    test::x25519_stand_in_control = {
        .fill = 0,
        .error = crypto::error::backend_failure,
        .public_key_error = {},
    };
    auto const shared = key.agree(peer_key());
    BOOST_TEST(!shared.has_value());
    if (!shared) {
        BOOST_TEST(shared.error() == crypto::error::backend_failure);
    }
    std::array<std::uint8_t, 32> const secret_key{9};
    auto const refused = stand_in::from_secret(secret_key);
    BOOST_TEST(!refused.has_value());
    if (!refused) {
        BOOST_TEST(refused.error() == crypto::error::backend_failure);
    }
}

void export_error_passed_on() {
    auto const key = made_keypair();
    test::x25519_stand_in_control = {
        .fill = 0,
        .error = crypto::error::backend_failure,
        .public_key_error = {},
    };
    auto const secret_key = key.secret();
    BOOST_TEST(!secret_key.has_value());
    if (!secret_key) {
        BOOST_TEST(secret_key.error() == crypto::error::backend_failure);
    }

    // The PKCS#8 encode exports first: on the engine's error it writes nothing.
    std::array<std::uint8_t, 48> output{};
    std::ranges::fill(output, std::uint8_t{0xa5});
    auto const written = webcpp::codecs::value_codec<crypto::formats::pkcs8_t, stand_in>::encode(
        crypto::formats::pkcs8, key, output);
    BOOST_TEST(!written.has_value());
    if (!written) {
        BOOST_TEST(written.error() == crypto::error::backend_failure);
    }
    BOOST_TEST(std::ranges::all_of(output, [](std::uint8_t byte) { return byte == 0xa5; }));

    // codecs' verb passes the error on.
    auto const encoded = webcpp::codecs::encode(crypto::formats::pkcs8, key);
    BOOST_TEST(!encoded.has_value());
    if (!encoded) {
        BOOST_TEST(encoded.error() == crypto::error::backend_failure);
    }
    test::x25519_stand_in_control = {};
}

/** from_secret passes on the engine's public_key error after a successful import. */
void public_key_error_passed_on() {
    test::x25519_stand_in_control = {};
    test::x25519_stand_in_control.public_key_error = crypto::error::backend_failure;
    std::array<std::uint8_t, 32> const key{9};
    auto const made = stand_in::from_secret(key);
    BOOST_TEST(!made.has_value() && made.error() == crypto::error::backend_failure);
    test::x25519_stand_in_control = {};
}

}  // namespace

int main() {
    all_zero_refused();
    other_result_kept();
    engine_error_passed_on();
    export_error_passed_on();
    public_key_error_passed_on();
    return test::exit_status(boost::report_errors());
}
