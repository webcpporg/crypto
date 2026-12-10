// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A program that links dynamically (-sMAIN_MODULE, design D5, T37): AES-256-GCM on the browser,
// from main's stack. Under JSPI the synchronous from_key and seal suspend and complete, as in a
// program linked statically. Under Asyncify the runtime finds main by name, not as the export the
// detector knows, so a synchronous form refuses with cannot_suspend, the seal's data untouched on a
// key the asynchronous form imported, while the async_ forms still complete.

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/ciphers/aes.hpp>
#include <webcpp/crypto/ciphers/gcm.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/secret_key_encryption/aead.hpp>

#include <webcpp/asio/io_context.hpp>

#include <boost/core/lightweight_test.hpp>

#include <webcpp/test/exit_status.hpp>

#include "support/browser_completion.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <vector>

namespace {

namespace asio = webcpp::asio;
namespace crypto = webcpp::crypto;
namespace browser = webcpp::test::crypto_browser;
using gcm = crypto::ciphers::gcm<crypto::ciphers::aes256<crypto::backends::browser>>;

/** Whether the program runs under JSPI, the Jamfile defining WEBCPP_TEST_CRYPTO_ASYNCIFY else. */
constexpr bool jspi() {
#ifdef WEBCPP_TEST_CRYPTO_ASYNCIFY
    return false;
#else
    return true;
#endif
}

/** The key and the nonce of every seal. */
constexpr std::array<std::uint8_t, 32> key = [] {
    std::array<std::uint8_t, 32> bytes{};
    bytes.fill(7);
    return bytes;
}();
constexpr std::array<std::uint8_t, 12> nonce{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};

/**
 The asynchronous forms, which complete in both variants: the key imported, `sealed` sealed.
 @return The keyed object.
*/
std::optional<gcm> sealed_asynchronously(std::vector<std::uint8_t>& sealed) {
    asio::io_context context;
    auto imported = browser::complete<gcm>(context, [](auto const& executor, auto handler) {
        crypto::async_from_key<gcm>(executor, key, std::move(handler));
    });
    if (!BOOST_TEST(!imported.code && imported.value.has_value())) {
        return std::nullopt;
    }
    auto const done =
        browser::complete<gcm::result_type>(context, [&](auto const& executor, auto handler) {
            crypto::secret_key_encryption::aead::async_seal(executor, *imported.value, nonce, {},
                                                            sealed, std::move(handler));
        });
    BOOST_TEST(!done.code);
    return std::move(imported.value);
}

/**
 The synchronous forms on main's stack, with a key the asynchronous form imported: under JSPI
 from_key imports and seal seals `data`; under Asyncify both refuse with cannot_suspend, `data`
 untouched (final review B, m2). @return Whether sealed.
*/
bool sealed_synchronously(gcm& keyed, std::vector<std::uint8_t>& data) {
    auto const made = gcm::from_key(key);
    auto const tag = keyed.seal(nonce, {}, data);
    bool const untouched = std::ranges::all_of(data, [](std::uint8_t byte) { return byte == 3; });
    if (!jspi()) {
        BOOST_TEST(!made.has_value() && made.error() == crypto::error::cannot_suspend);
        BOOST_TEST(!tag.has_value() && tag.error() == crypto::error::cannot_suspend);
        BOOST_TEST(untouched);
        return false;
    }
    BOOST_TEST(made.has_value());
    BOOST_TEST(tag.has_value());
    BOOST_TEST(!untouched);
    return tag.has_value();
}

}  // namespace

int main() {
    std::vector<std::uint8_t> sealed(40, 3);
    auto keyed = sealed_asynchronously(sealed);
    std::vector<std::uint8_t> data(40, 3);
    if (BOOST_TEST(keyed.has_value()) && sealed_synchronously(*keyed, data)) {
        BOOST_TEST(sealed == data);
    }
    std::printf("browser main module: %s\n", jspi() ? "JSPI suspends" : "Asyncify refuses");
    return webcpp::test::exit_status(boost::report_errors());
}
