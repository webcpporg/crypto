// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// crypto's asynchronous calls in Cobalt coroutines (design D13): a P-256 key pair made, "hello"
// signed and the signature verified, each a co_await of an async_ call with cobalt::use_op. Errors
// arrive as values through cobalt::as_result, and, in a build with exceptions, as exceptions. On
// Emscripten the key pair is the browser's (WebCrypto), and the page's event loop runs while
// WebCrypto works; elsewhere it is P-256's native default. The output is the same on every
// target: it prints no signature bytes.

// GCC 14 warns that Cobalt's promise, a coroutine, deletes its frame with an operator delete that
// does not pair with the operator new that made it (-Wmismatched-new-delete); the pair is Cobalt's
// own, from its promise_memory_resource_base, and GCC 15 does not warn (boostorg/cobalt#7).
#if defined(__GNUC__) && !defined(__clang__) && __GNUC__ == 14
#pragma GCC diagnostic ignored "-Wmismatched-new-delete"
#endif

// tag::program[]
#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/signing.hpp>
#ifdef __EMSCRIPTEN__
#include <webcpp/crypto/backends/browser.hpp>
#endif

#include <webcpp/cobalt/main.hpp>
#include <webcpp/cobalt/op.hpp>
#include <webcpp/cobalt/promise.hpp>
#include <webcpp/cobalt/result.hpp>
#include <webcpp/cobalt/this_coro.hpp>
#include <webcpp/test/exit_status.hpp>

#include <boost/system/result.hpp>

#include <array>
#include <cstdint>
#include <cstdio>

namespace cobalt = webcpp::cobalt;
namespace crypto = webcpp::crypto;

namespace {

#ifdef __EMSCRIPTEN__
using backend = crypto::backends::browser;  // the browser's WebCrypto
#else
using backend = crypto::default_backend_t<crypto::families::p256>;
#endif
using keypair = crypto::curves::p256::basic_keypair<backend>;

constexpr std::array<std::uint8_t, 5> message{'h', 'e', 'l', 'l', 'o'};

// Errors as values: cobalt::as_result gives a boost::system::result of each completion.
cobalt::promise<boost::system::result<void>> sign_and_verify(cobalt::executor executor) {
    auto key =
        co_await cobalt::as_result(crypto::async_generate<keypair>(executor, cobalt::use_op));
    if (!key) {
        co_return key.error();
    }
    auto signature = co_await cobalt::as_result(
        key->async_sign(executor, crypto::signing_schemes::ecdsa_sha256, message, cobalt::use_op));
    if (!signature) {
        co_return signature.error();
    }
    auto const public_key = key->public_key();
    if (!public_key) {
        co_return public_key.error();
    }
    co_return co_await cobalt::as_result(crypto::async_verify(
        executor, crypto::signing_schemes::ecdsa_sha256, crypto::verification_policies::low_s_only,
        *signature, message, *public_key, cobalt::use_op));
}

#ifdef __cpp_exceptions
// Errors as exceptions: use_op throws boost::system::system_error.
cobalt::promise<void> sign_and_verify_or_throw(cobalt::executor executor) {
    auto const key = co_await crypto::async_generate<keypair>(executor, cobalt::use_op);
    auto const signature = co_await key.async_sign(executor, crypto::signing_schemes::ecdsa_sha256,
                                                   message, cobalt::use_op);
    co_await crypto::async_verify(executor, crypto::signing_schemes::ecdsa_sha256,
                                  crypto::verification_policies::low_s_only, signature, message,
                                  key.public_key().value(), cobalt::use_op);
}
#endif

}  // namespace

cobalt::main co_main([[maybe_unused]] int argc, [[maybe_unused]] char** argv) {
    // NOLINTNEXTLINE(readability-static-accessed-through-instance)
    auto const executor = co_await cobalt::this_coro::executor;
    auto const verified = co_await sign_and_verify(executor);
    std::printf("signed and verified, errors as values: %s\n", verified ? "yes" : "no");
#ifdef __cpp_exceptions
    co_await sign_and_verify_or_throw(executor);
#endif
    std::printf("signed and verified, errors as exceptions where the build has them\n");
    // Under Asyncify a main that suspended loses the value it returns: the status goes through
    // webcpp's node support, as asio's examples end (asio's "The exit status").
    co_return webcpp::test::exit_status(verified ? 0 : 1);
}

// end::program[]
