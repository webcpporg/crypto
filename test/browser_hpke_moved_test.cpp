// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// An HPKE context on the browser's AEAD must not move while its asynchronous message is in flight
// (ruling on review 9 M4, N2): the message keeps the context's core, the caller's until the
// completion. Built twice: with an assertion handler that counts (each such move asserts once)
// and with assertions off (BOOST_DISABLE_ASSERTS), where the ruling's behaviour is checked:
// - a source in flight, moved by construction and by assignment: the destination is empty (its
//   seal is invalid_state), the source's message completes on the source, whose ciphertext opens
//   at the recipient, and whose sequence number advanced (its next seal opens too);
// - a destination in flight, assigned over: neither side changes; the destination's message
//   completes on it and opens, and the source still seals messages that open at its recipient.
// A context moved after its message completed seals again.

#include <webcpp/crypto/backends/browser.hpp>

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/error.hpp>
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

/** Whether this build counts its assertions (else they are off). */
#ifdef BOOST_DISABLE_ASSERTS
constexpr bool counting = false;
#else
constexpr bool counting = true;
#endif

// The assertions the program's handler counted.
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables)
std::size_t assertions = 0;

/** The plaintext of every message. */
constexpr std::array<std::uint8_t, 3> plaintext{1, 2, 3};

/** A ciphertext of the plaintext. */
using sealed_type = std::array<std::uint8_t, plaintext.size() + suite::tag_size>;

/** A sender and its recipient's context, set up together. */
struct pair {
    suite::sender_context_type sender;
    suite::recipient_context_type recipient;
};

/** A sender to the recipient key pair, and the recipient's context of it. */
std::optional<pair> paired(suite::recipient_keypair_type const& recipient_keypair) {
    auto const public_key = recipient_keypair.public_key();
    if (!BOOST_TEST(public_key.has_value())) {
        return std::nullopt;
    }
    auto sender = suite::begin_sending(*public_key, std::span<std::uint8_t const>{});
    if (!BOOST_TEST(sender.has_value())) {
        return std::nullopt;
    }
    auto recipient = suite::begin_receiving(sender->encapsulated_key(), recipient_keypair,
                                            std::span<std::uint8_t const>{});
    if (!BOOST_TEST(recipient.has_value())) {
        return std::nullopt;
    }
    return pair{.sender = std::move(sender).value(), .recipient = std::move(recipient).value()};
}

/** Whether `ciphertext` opens at `recipient` to the plaintext. */
bool opens(suite::recipient_context_type& recipient, sealed_type const& ciphertext) {
    std::array<std::uint8_t, plaintext.size()> opened{};
    return recipient.open({}, ciphertext, opened).has_value() && opened == plaintext;
}

/** Whether `sender` refuses to seal: an empty context. */
bool empty(suite::sender_context_type& sender) {
    sealed_type sealed{};
    return sender.seal({}, plaintext, sealed).error() == crypto::error::invalid_state;
}

/**
 Seals asynchronously on `source`, runs `move(source)` while the seal is in flight, then
 completes the seal: one assertion, the destination empty (`empty_destination()`), the source's
 ciphertext and its next one opening at its recipient.
*/
template <class Move, class EmptyDestination>
void source_in_flight(pair& source, Move move, EmptyDestination empty_destination) {
    asio::io_context context;
    sealed_type sealed{};
    int calls = 0;
    boost::system::error_code seen;
    std::size_t const before = assertions;
    source.sender.async_seal(context.get_executor(), std::span<std::uint8_t const>{}, plaintext,
                             sealed, [&](boost::system::error_code code) {
                                 ++calls;
                                 seen = code;
                             });
    move(source.sender);
    if constexpr (counting) {
        BOOST_TEST_EQ(assertions, before + 1);
    }
    BOOST_TEST(empty_destination());
    browser::run_until(context, [&calls] { return calls == 1; });
    BOOST_TEST_EQ(calls, 1);
    BOOST_TEST(!seen);
    BOOST_TEST(opens(source.recipient, sealed));
    sealed_type next{};
    BOOST_TEST(source.sender.seal({}, plaintext, next).has_value());
    BOOST_TEST(opens(source.recipient, next));
}

}  // namespace

#ifndef BOOST_DISABLE_ASSERTS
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
#endif

namespace {

/** A source in flight, moved by construction. */
void constructed_from_source_in_flight(suite::recipient_keypair_type const& recipient) {
    if (auto first = paired(recipient)) {
        std::optional<suite::sender_context_type> constructed;
        source_in_flight(
            *first,
            [&constructed](suite::sender_context_type& source) {
                constructed.emplace(std::move(source));
            },
            [&constructed] { return empty(*constructed); });
    }
}

/** A source in flight, moved by assignment over a keyed destination. */
void assigned_from_source_in_flight(suite::recipient_keypair_type const& recipient) {
    auto destination = paired(recipient);
    auto source = paired(recipient);
    if (destination && source) {
        source_in_flight(
            *source,
            [&destination](suite::sender_context_type& moved) {
                destination->sender = std::move(moved);
            },
            [&destination] { return empty(destination->sender); });
    }
}

/** A destination in flight, assigned over: neither side changes. */
void assigned_over_destination_in_flight(suite::recipient_keypair_type const& recipient) {
    auto destination = paired(recipient);
    auto source = paired(recipient);
    if (!destination || !source) {
        return;
    }
    asio::io_context context;
    sealed_type sealed{};
    int calls = 0;
    std::size_t const before = assertions;
    destination->sender.async_seal(context.get_executor(), std::span<std::uint8_t const>{},
                                   plaintext, sealed, [&calls](boost::system::error_code code) {
                                       BOOST_TEST(!code);
                                       ++calls;
                                   });
    destination->sender = std::move(source->sender);
    if constexpr (counting) {
        BOOST_TEST_EQ(assertions, before + 1);
    }
    browser::run_until(context, [&calls] { return calls == 1; });
    BOOST_TEST(opens(destination->recipient, sealed));
    sealed_type next{};
    BOOST_TEST(destination->sender.seal({}, plaintext, next).has_value());
    BOOST_TEST(opens(destination->recipient, next));
    BOOST_TEST(source->sender.seal({}, plaintext, next).has_value());
    BOOST_TEST(opens(source->recipient, next));
}

/** A context moved after its message completed seals again. */
void moved_after_completion(suite::recipient_keypair_type const& recipient) {
    if (auto fourth = paired(recipient)) {
        sealed_type sealed{};
        BOOST_TEST(fourth->sender.seal({}, plaintext, sealed).has_value());
        BOOST_TEST(opens(fourth->recipient, sealed));
        suite::sender_context_type moved = std::move(fourth->sender);
        BOOST_TEST(moved.seal({}, plaintext, sealed).has_value());
        BOOST_TEST(opens(fourth->recipient, sealed));
    }
}

}  // namespace

int main() {
    auto const recipient = suite::derive_from_seed(std::array<std::uint8_t, 32>{});
    if (BOOST_TEST(recipient.has_value())) {
        constructed_from_source_in_flight(*recipient);
        assigned_from_source_in_flight(*recipient);
        assigned_over_destination_in_flight(*recipient);
        moved_after_completion(*recipient);
    }
    if constexpr (counting) {
        BOOST_TEST_EQ(assertions, 3U);
    }
    return webcpp::test::exit_status(boost::report_errors());
}
