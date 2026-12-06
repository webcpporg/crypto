// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// On a backend that completes by itself and keeps its keys (crypto::imports_secret_keys_v false),
// a P-256 key pair's async_from_secret stops with the import trait's refusal even where the
// backend's engine has an async_import_secret: the trait speaks before any capability, as the
// synchronous from_secret's does (backend-concepts design D6's amendment, D9). The backend here is
// this test's own: the opaque backend's engines, and an asynchronous engine whose from_secret
// would import.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/async.hpp:* {{webcpp::crypto: this backend keeps its keys: no secret key enters it (crypto::imports_secret_keys_v is false), so async_from_secret is not available on it; make a key with async_generate.}}
// clang-format on
#include "../../backends/opaque.hpp"

#include <webcpp/asio/io_context.hpp>
#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/curves/p256.hpp>

#include <boost/system/error_code.hpp>
#include <boost/system/result.hpp>

#include <array>
#include <cstdint>
#include <span>

namespace webcpp::test::kept_importing {

/** A backend that completes by itself, keeps its keys, and whose engine would import one. */
struct kept_importing {};

}  // namespace webcpp::test::kept_importing

namespace webcpp::crypto::detail {

/** P-256's state: the opaque backend's handle. */
template <>
struct p_curve_state<families::p256, test::kept_importing::kept_importing>
    : test::opaque_backend::handle_state {};

/** P-256's engine: the opaque backend's. */
template <>
struct p_curve_engine<families::p256, test::kept_importing::kept_importing>
    : test::opaque_backend::p256_engine<test::kept_importing::kept_importing> {};

/** The engine is this test's own, as a shipped backend's is. */
template <>
inline constexpr bool
    specialized_engine_v<p_curve_engine<families::p256, test::kept_importing::kept_importing>> =
        true;

/** The backend completes by itself. */
template <>
inline constexpr bool asynchronous_backend_v<test::kept_importing::kept_importing> = true;

/** An asynchronous engine with `from_secret`, which the import trait must refuse before it. */
template <>
struct async_engine<test::kept_importing::kept_importing> {
    /**
     * A key pair from its secret bytes, which this backend's trait says never enter it.
     *
     * @tparam Keypair P-256's key pair on this backend.
     * @param completion_executor The executor the completion is posted to.
     * @param secret_bytes The secret bytes.
     * @param completion_token The completion token, of signature `void(error_code, Keypair)`.
     * @return What the completion token's `async_result` gives.
     */
    template <class Keypair, class Executor, class CompletionToken>
    static auto from_secret(Executor const& completion_executor,
                            std::span<std::uint8_t const> secret_bytes,
                            CompletionToken&& completion_token) {
        static_cast<void>(secret_bytes);
        return complete_by_post(completion_executor, completion_token, []() noexcept {
            return boost::system::result<Keypair>(error::backend_failure);
        });
    }
};

}  // namespace webcpp::crypto::detail

namespace {

using p256_keypair =
    webcpp::crypto::curves::p256::basic_keypair<webcpp::test::kept_importing::kept_importing>;

static_assert(
    webcpp::crypto::detail::backend::async_import_secret<
        webcpp::crypto::detail::async_engine<webcpp::test::kept_importing::kept_importing>,
        p256_keypair, webcpp::asio::io_context::executor_type,
        void (*)(boost::system::error_code, p256_keypair)>,
    "the stand-in engine has the capability, so only the trait can refuse");

/** Makes a P-256 key pair from a scalar, asynchronously, on that backend. */
void imported(webcpp::asio::io_context& context) {
    static constexpr std::array<std::uint8_t, 32> scalar{1};
    p256_keypair::async_from_secret(context.get_executor(), scalar,
                                    [](boost::system::error_code, p256_keypair) {});
}

}  // namespace

// The function is compiled, which is the test; it is never run.
int main() {
    static_cast<void>(&imported);
    return 0;
}
