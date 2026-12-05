// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The browser's asynchronous wait given a main_thread_context's executor (design D9): the promise
// settles on the JavaScript event loop, which an io_context's run returns to, so the build stops
// with the message that asks for an io_context's executor. The executor is a parameter of the
// caller.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/detail/browser/envelope.hpp:* {{webcpp::crypto: the browser's asynchronous calls need an io_context's executor: WebCrypto's promise settles on the JavaScript event loop, which an io_context run on the calling thread returns to; pass that io_context's executor, not a main_thread_context's or a thread_pool's.}}
// clang-format on
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/detail/browser/envelope.hpp>

#include <webcpp/asio/browser/main_thread_context.hpp>

#include <boost/system/error_code.hpp>
#include <boost/system/result.hpp>

#include <cstdint>

void settle_on(webcpp::asio::browser::main_thread_context::executor_type const& executor) {
    namespace browser = webcpp::crypto::detail::browser;
    browser::async_settle<std::uint32_t>(
        executor, [] { return std::uint32_t{0}; },
        [](browser::envelope const&, std::uint32_t&) { return boost::system::result<void>{}; },
        [](boost::system::error_code, std::uint32_t) {});
}
