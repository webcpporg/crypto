// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// An HPKE context on the browser's AEAD must not move while its asynchronous message is in flight
// (ruling on review 9 M4): the message keeps the context's core, the caller's until the
// completion. A move constructor's or a move assignment's source in flight asserts (the program's
// assertion handler counts it); the message still completes once on the source, which stays
// alive until then. A context moved after its message completed seals again.

#include <webcpp/crypto/backends/browser.hpp>

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>
#include <webcpp/test/exit_status.hpp>

#include <webcpp/asio/io_context.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>

#include "support/browser.hpp"
#include "support/browser_completion.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>

namespace {

namespace asio = webcpp::asio;
namespace crypto = webcpp::crypto;
namespace hpke = crypto::public_key_encryption::hpke;
namespace browser = webcpp::test::crypto_browser;

using suite =
    hpke::suite<hpke::key_encapsulation::x25519_hkdf_sha256, hpke::key_derivation::hkdf_sha256,
                hpke::cipher::aes128_gcm, crypto::backends::browser>;

// The assertions the program's handler counted.
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables)
std::size_t assertions = 0;

/** Moves a sender while its asynchronous seal is in flight, by `move(source)`. */
template <class Move>
void moved_in_flight(suite::sender_context_type& source, Move move) {
    asio::io_context context;
    std::array<std::uint8_t, 3> const plaintext{1, 2, 3};
    std::array<std::uint8_t, plaintext.size() + suite::tag_size> sealed{};
    int calls = 0;
    std::size_t const before = assertions;
    source.async_seal(context.get_executor(), std::span<std::uint8_t const>{}, plaintext, sealed,
                      [&calls](boost::system::error_code /*code*/) { ++calls; });
    move(source);
    BOOST_TEST_EQ(assertions, before + 1);
    browser::run_until(context, [&calls] { return calls == 1; });
    BOOST_TEST_EQ(calls, 1);
}

}  // namespace

namespace boost {

void assertion_failed(const char* /*expr*/, const char* /*function*/, const char* /*file*/,
                      long /*line*/) {
    ++assertions;
}

void assertion_failed_msg(const char* /*expr*/, const char* /*msg*/, const char* /*function*/,
                          const char* /*file*/, long /*line*/) {
    ++assertions;
}

}  // namespace boost

int main() {
    auto const recipient = suite::derive_from_seed(std::array<std::uint8_t, 32>{});
    if (!BOOST_TEST(recipient.has_value())) {
        return webcpp::test::exit_status(boost::report_errors());
    }
    auto const recipient_public_key = recipient->public_key();
    if (!BOOST_TEST(recipient_public_key.has_value())) {
        return webcpp::test::exit_status(boost::report_errors());
    }
    auto first = suite::begin_sending(*recipient_public_key, std::span<std::uint8_t const>{});
    auto second = suite::begin_sending(*recipient_public_key, std::span<std::uint8_t const>{});
    if (!BOOST_TEST(first.has_value() && second.has_value())) {
        return webcpp::test::exit_status(boost::report_errors());
    }
    std::optional<suite::sender_context_type> constructed;
    moved_in_flight(*first, [&constructed](suite::sender_context_type& source) {
        constructed.emplace(std::move(source));
    });
    suite::sender_context_type assigned = std::move(*second);
    auto third = suite::begin_sending(*recipient_public_key, std::span<std::uint8_t const>{});
    if (!BOOST_TEST(third.has_value())) {
        return webcpp::test::exit_status(boost::report_errors());
    }
    moved_in_flight(
        *third, [&assigned](suite::sender_context_type& source) { assigned = std::move(source); });
    // A context moved after its message completed seals again.
    std::array<std::uint8_t, 1> const plaintext{1};
    std::array<std::uint8_t, plaintext.size() + suite::tag_size> sealed{};
    auto fourth = suite::begin_sending(*recipient_public_key, std::span<std::uint8_t const>{});
    if (BOOST_TEST(fourth.has_value())) {
        BOOST_TEST(fourth->seal({}, plaintext, sealed).has_value());
        suite::sender_context_type moved = std::move(*fourth);
        BOOST_TEST(moved.seal({}, plaintext, sealed).has_value());
    }
    BOOST_TEST_EQ(assertions, 2U);
    return webcpp::test::exit_status(boost::report_errors());
}
