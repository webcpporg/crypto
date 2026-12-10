// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The operations of bench/operations.hpp that the lane sizes builds on the browser's backend
// (test/sizes/Jamfile, the table crypto_browser_cells): each made and checked once in node, so
// that a sized program measures an operation that works, P-256's signing and verification of a
// message among them (WebCrypto has no prehashed form).

#include <webcpp/crypto/backends/browser.hpp>

#include <boost/core/lightweight_test.hpp>

#include "operations.hpp"

#include <webcpp/test/exit_status.hpp>

namespace {

namespace bench = webcpp::crypto::bench;
using webcpp::crypto::backends::browser;

template <class Operation>
void checked() {
    Operation operation(1);
    BOOST_TEST(operation.check());
    static_cast<void>(operation.run());
}

}  // namespace

int main() {
    checked<bench::gcm<browser>>();
    checked<bench::ed25519<browser>>();
    checked<bench::x25519<browser>>();
    checked<bench::p256_message<browser>>();
    checked<bench::p256_verify_message<browser>>();
    checked<bench::p256_ecdh_x<browser>>();
    return webcpp::test::exit_status(boost::report_errors());
}
