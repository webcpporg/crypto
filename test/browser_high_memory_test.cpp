// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The browser's glue with every heap buffer at or above 2 GB (fix-wave re-review, round 1, out of
// scope): the program links with memory growth to 4 GB and reserves 2 GB first, so that each heap
// buffer allocated after, the program's and the library's, lies at an address a signed 32-bit
// number reads as negative. Stack buffers (a tag, a signature, a secret built on the stack) stay
// below 2 GB, since Emscripten places the stack before the heap. Through it: AES-256-GCM's
// from_key, seal and open in both waits (the glue's copies of the key, nonce, associated data and
// message, and the envelope's copy back into the message), Ed25519's from_secret, sign and verify
// (the seed, the message), and random_device's fill (the entropy draw's write). Each gives what the
// same call gives at a low address: a round trip, a signature that verifies over its message and
// not over another, random bytes.

#include <webcpp/crypto/backends/browser.hpp>

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/ciphers/aes.hpp>
#include <webcpp/crypto/ciphers/gcm.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/keypair.hpp>
#include <webcpp/crypto/random_device.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/test/exit_status.hpp>

#include <webcpp/asio/io_context.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>

#include "support/browser.hpp"
#include "support/browser_completion.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <utility>
#include <vector>

namespace {

namespace asio = webcpp::asio;
namespace crypto = webcpp::crypto;
namespace ed25519 = crypto::curves::ed25519;
namespace browser = webcpp::test::crypto_browser;
using backend = crypto::backends::browser;
using gcm256 = crypto::ciphers::gcm<crypto::ciphers::aes256<backend>>;
using tag_type = gcm256::result_type;
using browser_keypair = ed25519::basic_keypair<backend>;
using crypto::signing_schemes::eddsa;
using crypto::verification_policies::canonical;

/** 2 GB, the first address a signed 32-bit number reads as negative. */
constexpr std::uintptr_t two_gigabytes = std::uintptr_t{1} << 31U;

/** Whether `bytes` lies at or above 2 GB. */
bool high(std::vector<std::uint8_t> const& bytes) {
    return reinterpret_cast<std::uintptr_t>(bytes.data()) >= two_gigabytes;
}

/** `size` bytes counting from `start`, allocated now, above the reservation. */
std::vector<std::uint8_t> counting(std::size_t size, std::uint8_t start) {
    std::vector<std::uint8_t> bytes(size);
    for (std::size_t index = 0; index < size; ++index) {
        bytes[index] = static_cast<std::uint8_t>(start + index);
    }
    return bytes;
}

/** Gives back the reservation, made uninitialized by std::allocator. */
struct reservation_release {
    std::size_t size = 0;

    void operator()(std::uint8_t* bytes) const noexcept {
        std::allocator<std::uint8_t>{}.deallocate(bytes, size);
    }
};

/** AES-256-GCM through high buffers: from_key, then seal and open in both waits. */
void gcm_above_two_gigabytes(asio::io_context& context) {
    auto const key = counting(32, 7);
    auto const nonce = counting(12, 1);
    auto const associated_data = counting(16, 40);
    auto const original = counting(64, 90);
    if (!BOOST_TEST(high(key) && high(nonce) && high(associated_data) && high(original))) {
        return;
    }
    auto made = gcm256::from_key(key);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    auto message = original;
    BOOST_TEST(high(message));
    auto const tag = made->seal(nonce, associated_data, message);
    BOOST_TEST(tag.has_value());
    BOOST_TEST(message != original);
    auto const sealed = message;
    BOOST_TEST(tag.has_value() && made->open(nonce, associated_data, message, *tag).has_value());
    BOOST_TEST(message == original);

    auto const async_tag =
        browser::complete<tag_type>(context, [&](auto const& executor, auto handler) {
            made->async_seal(executor, nonce, associated_data, message, std::move(handler));
        });
    BOOST_TEST(!async_tag.code);
    BOOST_TEST(message == sealed);
    BOOST_TEST(async_tag.value.has_value() && tag.has_value() && *async_tag.value == *tag);
    if (!async_tag.value.has_value()) {
        return;
    }
    auto const opened = browser::complete_plain(context, [&](auto const& executor, auto handler) {
        made->async_open(executor, nonce, associated_data, message, *async_tag.value,
                         std::move(handler));
    });
    BOOST_TEST(!opened.code);
    BOOST_TEST(message == original);
}

/** Ed25519 through high buffers: from_secret, sign, and verify over the message and another. */
void ed25519_above_two_gigabytes() {
    auto const seed = counting(32, 3);
    auto const message = counting(100, 11);
    auto other = message;
    other.front() ^= 1U;
    if (!BOOST_TEST(high(seed) && high(message) && high(other))) {
        return;
    }
    auto const key_pair = browser_keypair::from_secret(seed);
    if (!BOOST_TEST(key_pair.has_value())) {
        return;
    }
    auto const signature = key_pair->sign(eddsa, message);
    if (!BOOST_TEST(signature.has_value())) {
        return;
    }
    auto const public_key = key_pair->public_key();
    if (!BOOST_TEST(public_key.has_value())) {
        return;
    }
    BOOST_TEST(public_key->verify<backend>(eddsa, canonical, *signature, message).has_value());
    BOOST_TEST(!public_key->verify<backend>(eddsa, canonical, *signature, other).has_value());
}

/** random_device's fill into a high buffer. */
void entropy_above_two_gigabytes() {
    std::vector<std::uint8_t> buffer(64, 0);
    if (!BOOST_TEST(high(buffer))) {
        return;
    }
    auto const filled = crypto::random_device{}.fill(buffer);
    BOOST_TEST(filled.has_value());
    BOOST_TEST(std::ranges::any_of(buffer, [](std::uint8_t byte) { return byte != 0; }));
}
}  // namespace

int main() {
    std::size_t const reserved_size = two_gigabytes;
    std::unique_ptr<std::uint8_t, reservation_release> const reserved(
        std::allocator<std::uint8_t>{}.allocate(reserved_size), reservation_release{reserved_size});
    BOOST_TEST(reserved != nullptr);
    asio::io_context context;
    gcm_above_two_gigabytes(context);
    ed25519_above_two_gigabytes();
    entropy_above_two_gigabytes();
    browser::check_tables_empty();
    return webcpp::test::exit_status(boost::report_errors());
}
