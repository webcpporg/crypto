// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// AES-GCM's refusal of a message whose size with the tag passes INT_MAX comes before the check of
// crypto.subtle, in both waits, sealing and opening, with crypto.subtle hidden and with a getter
// that throws: message_too_long, no call into WebCrypto, the message neither read nor zeroed (final
// review A, M2). The message is reserved on the heap by std::allocator, uninitialized, its pages
// never touched but its two marked ends, which a write over it changes; calls() counts every
// operation webcrypto.js starts, the copy into JavaScript a read would be. The program links with
// memory growth to 4 GB, which browser_errors, at the default memory, does not need (fix-wave
// re-review, round 1 Minor 2). The first refusal out of order stops the program: a regression
// costs one call over the message, not one per case.

#include <webcpp/crypto/backends/browser.hpp>

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/ciphers/aes.hpp>
#include <webcpp/crypto/ciphers/gcm.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/test/exit_status.hpp>

#include <webcpp/asio/io_context.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/result.hpp>

#include "support/browser.hpp"
#include "support/browser_completion.hpp"

#include <climits>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace {

namespace asio = webcpp::asio;
namespace crypto = webcpp::crypto;
namespace browser = webcpp::test::crypto_browser;
using backend = crypto::backends::browser;
using gcm256 = crypto::ciphers::gcm<crypto::ciphers::aes256<backend>>;
using tag_type = gcm256::result_type;

/** Gives back the message, reserved uninitialized by std::allocator. */
struct reservation_release {
    std::size_t size = 0;

    void operator()(std::uint8_t* bytes) const noexcept {
        std::allocator<std::uint8_t>{}.deallocate(bytes, size);
    }
};

/** The message's first byte, which nothing else writes. */
constexpr std::uint8_t first_mark = 0xa5;
/** The message's last byte. */
constexpr std::uint8_t last_mark = 0x5a;

/** How a refused call is made: missing how, in which wait, which operation. */
struct refused_call {
    bool throwing = false;
    bool synchronous = true;
    bool sealing = true;
};

/** The error of `done`, none for a success. */
template <class Value>
boost::system::error_code code_of(boost::system::result<Value> const& done) {
    return done ? boost::system::error_code{} : done.error();
}

/**
 One refused seal or open of `message` without crypto.subtle; whether it was refused with
 message_too_long, no operation started and both marks kept.
*/
bool refused_once(asio::io_context& context, gcm256& aead, std::vector<std::uint8_t> const& nonce,
                  std::span<std::uint8_t> message, refused_call const& call) {
    tag_type const tag{};
    int const calls_before = browser::calls();
    if (call.throwing) {
        browser::throw_at_crypto();
    } else {
        browser::hide_subtle(true);
    }
    boost::system::error_code code;
    if (call.synchronous) {
        code = call.sealing ? code_of(aead.seal(nonce, {}, message))
                            : code_of(aead.open(nonce, {}, message, tag));
    } else if (call.sealing) {
        code = browser::complete<tag_type>(context, [&](auto const& executor, auto handler) {
                   aead.async_seal(executor, nonce, {}, message, std::move(handler));
               }).code;
    } else {
        code = browser::complete_plain(context, [&](auto const& executor, auto handler) {
                   aead.async_open(executor, nonce, {}, message, tag, std::move(handler));
               }).code;
    }
    browser::hide_subtle(false);
    bool const unread = browser::calls() == calls_before;
    bool const unwritten = message.front() == first_mark && message.back() == last_mark;
    if (!BOOST_TEST(code == crypto::error::message_too_long && unread && unwritten)) {
        BOOST_LIGHTWEIGHT_TEST_OSTREAM
            << "  AES-GCM " << (call.sealing ? "seal" : "open") << " of a message past INT_MAX"
            << " without crypto.subtle" << (call.throwing ? " (a throwing getter)" : "")
            << (call.synchronous ? ", synchronous" : ", asynchronous") << ": " << code.message()
            << (unread ? "" : ", WebCrypto called") << (unwritten ? "" : ", message changed")
            << "\n";
        return false;
    }
    return true;
}
}  // namespace

int main() {
    auto made = gcm256::from_key(std::vector<std::uint8_t>(32, 7));
    if (!BOOST_TEST(made.has_value())) {
        return webcpp::test::exit_status(boost::report_errors());
    }
    std::vector<std::uint8_t> const nonce(12, 1);
    std::size_t const past_int = static_cast<std::size_t>(INT_MAX) - gcm256::tag_size + 1;
    std::unique_ptr<std::uint8_t, reservation_release> const reserved(
        std::allocator<std::uint8_t>{}.allocate(past_int), reservation_release{past_int});
    std::span<std::uint8_t> const message(reserved.get(), past_int);
    message.front() = first_mark;
    message.back() = last_mark;
    asio::io_context context;
    bool refused = true;
    for (auto const throwing : {false, true}) {
        for (auto const synchronous : {true, false}) {
            for (bool const sealing : {true, false}) {
                refused =
                    refused &&
                    refused_once(
                        context, *made, nonce, message,
                        {.throwing = throwing, .synchronous = synchronous, .sealing = sealing});
            }
        }
    }
    BOOST_TEST(refused);
    return webcpp::test::exit_status(boost::report_errors());
}
