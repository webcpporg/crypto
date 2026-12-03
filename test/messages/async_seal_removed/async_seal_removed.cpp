// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// What a program that still calls crypto::async_seal and crypto::async_open as it did sees (design
// D11): each call stops the build, although async.hpp, which brings
// secret_key_encryption::aead::async_seal and async_open, is included: those two errors alone.
// What clang offers after each is its typo correction, which differs by version and is not pinned:
// Clang 18 and Apple Clang 17 offer secret_key_encryption::aead::async_seal and async_open, the
// right forms, and the corrected calls compile; Clang 22 offers the box forms,
// secret_key_encryption::async_seal and async_open, whose arity is one less, and each corrected
// call adds its own error, which may be absent (0-1). The program links AES-GCM's default backend,
// as a program that calls it does. The object is a parameter: the calls are compiled, never run.

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/ciphers/aes256_gcm.hpp>

#include <webcpp/asio/io_context.hpp>

#include <boost/hash2/digest.hpp>
#include <boost/system/error_code.hpp>

#include <array>
#include <cstdint>

namespace {

/** Seals and opens asynchronously through the removed free forms. */
void sealed_and_opened(webcpp::crypto::ciphers::aes256_gcm& cipher) {
    std::array<std::uint8_t, 12> const nonce{};
    std::array<std::uint8_t, 3> const associated_data{1, 2, 3};
    std::array<std::uint8_t, 5> data{'h', 'e', 'l', 'l', 'o'};
    std::array<std::uint8_t, 16> const tag{};
    webcpp::asio::io_context context;
    auto const executor = context.get_executor();
    // expected-error@+2 {{no member named 'async_seal' in namespace 'webcpp::crypto'}}
    // expected-error@+1 0-1 {{no matching function for call to 'async_seal'}} (knock-on)
    webcpp::crypto::async_seal(executor, cipher, nonce, associated_data, data,
                               [](boost::system::error_code, boost::hash2::digest<16>) {});
    // expected-error@+2 {{no member named 'async_open' in namespace 'webcpp::crypto'}}
    // expected-error@+1 0-1 {{no matching function for call to 'async_open'}} (knock-on)
    webcpp::crypto::async_open(executor, cipher, nonce, associated_data, data, tag,
                               [](boost::system::error_code) {});
}

}  // namespace

// The function is compiled, which is the test; it is never run.
int main() {
    static_cast<void>(&sealed_and_opened);
    return 0;
}
