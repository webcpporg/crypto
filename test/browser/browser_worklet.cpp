// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The audio worklet (the foundation's task 4.4; the lane browser): run inside an
// AudioWorkletGlobalScope, which has no WebCrypto, every form of each algorithm of the browser's
// backend reports not_supported as a value: the synchronous and the asynchronous forms of
// from_key for AES-128, AES-192 and AES-256-GCM, of from_secret and generate for Ed25519, X25519
// and P-256, and random_device's fill, its output zeroed, with no crash, no hang and no exception
// escaping into the WebAssembly. run.mjs loads it into Chromium's audio worklet through
// page_worklet.html, and the program prints "browser worklet: ok".

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/ciphers/aes.hpp>
#include <webcpp/crypto/ciphers/gcm.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/random_device.hpp>
#include <webcpp/test/exit_status.hpp>

#include <webcpp/asio/io_context.hpp>

#include <boost/system/errc.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <utility>

namespace {

namespace asio = webcpp::asio;
namespace crypto = webcpp::crypto;
using crypto::backends::browser;

/** Checks that `code`, a form's error, is not_supported, and prints it; counts a failure. */
void not_supported(int& failures, char const* form, boost::system::error_code code) {
    bool const right = code == make_error_code(boost::system::errc::not_supported);
    std::printf("%s: %s\n", form, code.message().c_str());
    if (!right) {
        ++failures;
        std::printf("browser worklet: %s gave %s, not not_supported\n", form,
                    code.message().c_str());
    }
}

/** A synchronous form's result: its error, or none for a value. */
template <class Result>
boost::system::error_code error_of(Result const& made) {
    return made ? boost::system::error_code{} : made.error();
}

/** An asynchronous form's completion: its error, the loop run until it came. */
template <class Value, class Start>
boost::system::error_code completed(int& failures, asio::io_context& context, Start start) {
    boost::system::error_code seen = make_error_code(boost::system::errc::operation_in_progress);
    int calls = 0;
    start(context.get_executor(), [&seen, &calls](boost::system::error_code code, Value) {
        seen = code;
        ++calls;
    });
    context.restart();
    context.run();  // lint-run: the program's event loop, until the completion
    if (calls != 1) {
        ++failures;
        std::printf("browser worklet: a completion came %d times\n", calls);
    }
    return seen;
}

/** AES-GCM of one key size: from_key, in both forms. */
template <std::size_t KeySize, class Cipher>
void cipher_forms(int& failures, asio::io_context& context) {
    std::array<std::uint8_t, KeySize> const key{};
    std::array<char, 96> form{};
    static_cast<void>(std::snprintf(form.data(), form.size(), "AES-%zu-GCM from_key", KeySize * 8));
    not_supported(failures, form.data(), error_of(Cipher::from_key(key)));
    static_cast<void>(
        std::snprintf(form.data(), form.size(), "AES-%zu-GCM async_from_key", KeySize * 8));
    not_supported(failures, form.data(),
                  completed<Cipher>(failures, context, [&key](auto const& executor, auto handler) {
                      crypto::async_from_key<Cipher>(executor, key, std::move(handler));
                  }));
}

/** random_device's fill: not_supported, the output zeroed. */
void fill_form(int& failures) {
    std::array<std::uint8_t, 64> buffer{};
    buffer.fill(0xa5);
    auto const filled = crypto::random_device{}.fill(buffer);
    not_supported(failures, "random_device fill", error_of(filled));
    if (!std::ranges::all_of(buffer, [](std::uint8_t byte) { return byte == 0; })) {
        ++failures;
        std::printf("browser worklet: random_device fill left its output unzeroed\n");
    }
}

/** A key pair family's from_secret and generate, in both forms. */
template <class Keypair>
void key_pair_forms(int& failures, asio::io_context& context, char const* family) {
    std::array<std::uint8_t, 32> secret{};
    secret.fill(3);
    std::array<char, 96> form{};
    static_cast<void>(std::snprintf(form.data(), form.size(), "%s from_secret", family));
    not_supported(failures, form.data(), error_of(Keypair::from_secret(secret)));
    static_cast<void>(std::snprintf(form.data(), form.size(), "%s generate", family));
    not_supported(failures, form.data(), error_of(Keypair::generate()));
    static_cast<void>(std::snprintf(form.data(), form.size(), "%s async_from_secret", family));
    not_supported(
        failures, form.data(),
        completed<Keypair>(failures, context, [&secret](auto const& executor, auto handler) {
            crypto::async_from_secret<Keypair>(executor, secret, std::move(handler));
        }));
    static_cast<void>(std::snprintf(form.data(), form.size(), "%s async_generate", family));
    not_supported(failures, form.data(),
                  completed<Keypair>(failures, context, [](auto const& executor, auto handler) {
                      crypto::async_generate<Keypair>(executor, std::move(handler));
                  }));
}

}  // namespace

int main() {
    int failures = 0;
    asio::io_context context;
    using crypto::ciphers::gcm;
    cipher_forms<16, gcm<crypto::ciphers::aes128<browser>>>(failures, context);
    cipher_forms<24, gcm<crypto::ciphers::aes192<browser>>>(failures, context);
    cipher_forms<32, gcm<crypto::ciphers::aes256<browser>>>(failures, context);
    fill_form(failures);
    key_pair_forms<crypto::curves::ed25519::basic_keypair<browser>>(failures, context, "Ed25519");
    key_pair_forms<crypto::curves::x25519::basic_keypair<browser>>(failures, context, "X25519");
    key_pair_forms<crypto::curves::p256::basic_keypair<browser>>(failures, context, "P-256");
    if (failures == 0) {
        std::printf("browser worklet: ok\n");
    }
    return webcpp::test::exit_status(failures == 0 ? 0 : 1);
}
