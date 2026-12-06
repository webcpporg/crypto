// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// P-256's async_verify on a backend that completes by itself, natively: a stand-in whose
// detail::asynchronous_backend_v is true and whose detail::async_engine answers verify, as the
// browser's backend will, with success, counting its calls. crypto applies the verification policy
// before it names the engine (design D9): RFC 6979 section A.2.5's "sample" signature, whose S is
// high, completes with invalid_signature under low_s_only with the engine never called, and reaches
// the engine once under any_s, which completes without error; its low-S form reaches the engine
// under low_s_only; a signature whose r is 0 is refused under both without the engine. The free
// form and the member alike, each completion after the initiating call returned.

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/detail/p_curves.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/test/exit_status.hpp>

#include <webcpp/asio/io_context.hpp>

#include "support/p256_data.hpp"

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <utility>

namespace crypto = webcpp::crypto;
namespace asio = webcpp::asio;

namespace {

// A backend that completes by itself, as the browser's does.
struct stand_in_browser {};

// The stand-in engine's calls of verify, which the test resets before each operation.
int& engine_verifications() {
    static int calls = 0;
    return calls;
}

}  // namespace

namespace webcpp::crypto::detail {

template <>
inline constexpr bool asynchronous_backend_v<stand_in_browser> = true;

// P-256's types name their engine: the stand-in's has nothing to reset and is never asked a point.
template <>
struct p_curve_engine<families::p256, stand_in_browser> {
    using state = p_curve_state<families::p256, stand_in_browser>;

    static void move(state& /*target_state*/, state& /*source_state*/) noexcept {}

    static void reset(state& /*engine_state*/) noexcept {}
};

// The stand-in's engine: verify counts its call and completes, through a post, without error, as
// a browser that found the signature valid.
template <>
struct async_engine<stand_in_browser> {
    template <class Executor, class Scheme, class Policy, class Signature, class Input,
              class PublicKey, class CompletionToken>
    static auto verify(Executor const& completion_executor, Scheme /*signing_scheme*/,
                       Policy /*verification_policy*/, Signature const& /*signature_value*/,
                       Input const& /*signing_input*/, PublicKey const& /*public_key*/,
                       CompletionToken&& completion_token) {
        ++engine_verifications();
        return complete_by_post(completion_executor, completion_token,
                                []() noexcept -> boost::system::result<void> { return {}; });
    }
};

}  // namespace webcpp::crypto::detail

namespace {

using public_key = crypto::curves::p256::basic_public_key<stand_in_browser>;
using signature_type = crypto::curves::p256::ecdsa_signature;

// Runs `start(executor, handler)`, then the context: one completion, after the initiating call
// returned; its error code, and the engine's calls in `calls`.
template <class Start>
boost::system::error_code completed(asio::io_context& context, int& calls, Start start) {
    engine_verifications() = 0;
    int completions = 0;
    bool returned = false;
    bool after_return = false;
    boost::system::error_code completion_code;
    start(context.get_executor(), [&](boost::system::error_code code) {
        ++completions;
        after_return = returned;
        completion_code = code;
    });
    returned = true;
    BOOST_TEST_EQ(completions, 0);
    context.restart();
    context.run();  // lint-run: the test's event loop
    BOOST_TEST_EQ(completions, 1);
    BOOST_TEST(after_return);
    calls = engine_verifications();
    return completion_code;
}

// The free form and the member of async_verify under `policy`: each its error code, and the
// engine's calls, `expected_calls` in each.
template <class Policy>
void both_forms(asio::io_context& context, public_key const& key, signature_type const& signature,
                Policy policy, boost::system::error_code expected_code, int expected_calls) {
    std::array<std::uint8_t, 6> const message{'s', 'a', 'm', 'p', 'l', 'e'};
    auto const message_bytes = std::span<std::uint8_t const>(message);
    int calls = -1;
    BOOST_TEST(completed(context, calls, [&](auto const& executor, auto handler) {
                   crypto::async_verify(executor, crypto::signing_schemes::ecdsa_sha256, policy,
                                        signature, message_bytes, key, std::move(handler));
               }) == expected_code);
    BOOST_TEST_EQ(calls, expected_calls);
    calls = -1;
    BOOST_TEST(completed(context, calls, [&](auto const& executor, auto handler) {
                   key.async_verify(executor, crypto::signing_schemes::ecdsa_sha256, policy,
                                    signature, message_bytes, std::move(handler));
               }) == expected_code);
    BOOST_TEST_EQ(calls, expected_calls);
}

}  // namespace

int main() {
    asio::io_context context;
    auto const key = crypto::detail::p_curve_access::blank<public_key>();
    auto const high = signature_type::from_bytes(webcpp::test::p256::rfc6979_sample);
    auto const low = signature_type::from_bytes(webcpp::test::p256::rfc6979_sample_low_s);
    std::array<std::uint8_t, 64> zero_r = webcpp::test::p256::rfc6979_sample_low_s;
    std::fill_n(zero_r.begin(), 32, std::uint8_t{0});
    auto const out_of_range = signature_type::from_bytes(zero_r);
    if (!BOOST_TEST(high.has_value()) || !BOOST_TEST(low.has_value()) ||
        !BOOST_TEST(out_of_range.has_value())) {
        return webcpp::test::exit_status(boost::report_errors());
    }
    boost::system::error_code const refused = crypto::error::invalid_signature;
    both_forms(context, key, *high, crypto::verification_policies::low_s_only, refused, 0);
    both_forms(context, key, *high, crypto::verification_policies::any_s, {}, 1);
    both_forms(context, key, *low, crypto::verification_policies::low_s_only, {}, 1);
    both_forms(context, key, *out_of_range, crypto::verification_policies::any_s, refused, 0);
    both_forms(context, key, *out_of_range, crypto::verification_policies::low_s_only, refused, 0);
    return webcpp::test::exit_status(boost::report_errors());
}
