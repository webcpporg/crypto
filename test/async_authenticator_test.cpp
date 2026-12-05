// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Poly1305's asynchronous forms (design D15): the static async_authenticate and async_verify and
// the free single_use_key_authentication::async_authenticate and async_verify, on libsodium and,
// where linked, on OpenSSL, synchronous backends: each runs the synchronous call when the
// operation is initiated and completes through a post, never inside the call.
// - callbacks: every form gives RFC 8439 section 2.5.2's tag and verifies it; invalid_key_size,
//   invalid_tag_size and authentication_failed complete as the synchronous calls return them, and
//   an error's tag is zeroed.
// - coroutine: in a coroutine (use_awaitable), the four forms, the tag and the verification.
// - deferred: with deferred, each form completes nothing before it is launched, then the same tag
//   and verdict.
// - never_inline: a callback's flag is unset when each form returns and set after the context
//   runs.
// - fallback: a single-use key authenticator without the asynchronous members, through the free
//   forms, has its synchronous calls posted.
// - At compile time, on a stand-in backend that completes by itself: authenticators::poly1305 is
//   still a single_use_key_authenticator by its shape (its members refuse when instantiated, the
//   message tests pin it).

#include "support/authenticator_checks.hpp"
#include "support/hex.hpp"

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/authenticators/poly1305.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/detail/asynchronous.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/single_use_key_authentication/authenticator.hpp>
#include <webcpp/test/exit_status.hpp>
#ifdef WEBCPP_TEST_ASYNC_AUTHENTICATOR_OPENSSL
#include <webcpp/crypto/backends/openssl.hpp>
#endif

#include <webcpp/asio/awaitable.hpp>
#include <webcpp/asio/co_spawn.hpp>
#include <webcpp/asio/deferred.hpp>
#include <webcpp/asio/io_context.hpp>
#include <webcpp/asio/this_coro.hpp>
#include <webcpp/asio/use_awaitable.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/result.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <span>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

// A backend that completes by itself, as part B's browser backend will: its types are named, never
// made.
namespace {

struct stand_in_browser {};

}  // namespace

template <>
inline constexpr bool webcpp::crypto::detail::asynchronous_backend_v<stand_in_browser> = true;

namespace asio = webcpp::asio;
namespace crypto = webcpp::crypto;
namespace single_use_key_authentication = crypto::single_use_key_authentication;

// The concept reads the shape alone: on the stand-in, which completes by itself, the type still has
// it, and each member stops the build only where it is instantiated.
static_assert(crypto::detail::asynchronous_backend_v<stand_in_browser>);
static_assert(single_use_key_authentication::single_use_key_authenticator<
              crypto::authenticators::poly1305<stand_in_browser>>);

namespace {

using webcpp::test::from_hex;
using webcpp::test::to_hex;

/** RFC 8439 section 2.5.2's key, message and tag. */
struct known_answer {
    std::vector<std::uint8_t> key = from_hex(webcpp::test::poly1305_cases[0].key);
    std::vector<std::uint8_t> message = from_hex(webcpp::test::poly1305_cases[0].message);
    std::vector<std::uint8_t> tag = from_hex(webcpp::test::poly1305_cases[0].tag);
};

/** What one completion with a tag handed over. */
struct tag_completion {
    int calls = 0;
    boost::system::error_code code;
    std::string tag;
};

/** What one completion of a verification handed over. */
struct verify_completion {
    int calls = 0;
    boost::system::error_code code = crypto::error::backend_failure;
};

/** Keeps a completion with a tag, which must be the authenticator's `result_type`. */
template <class Authenticator>
auto keep_tag(tag_completion& done) {
    return [&done](boost::system::error_code code, auto const& tag) {
        static_assert(std::is_same_v<std::remove_cvref_t<decltype(tag)>,
                                     typename Authenticator::result_type>);
        ++done.calls;
        done.code = code;
        done.tag = to_hex(tag);
    };
}

/** Keeps a completion of a verification. */
inline auto keep_verdict(verify_completion& done) {
    return [&done](boost::system::error_code code) {
        ++done.calls;
        done.code = code;
    };
}

void run(asio::io_context& context) {
    context.restart();
    context.run();  // lint-run: the test's event loop
}

// Every form with a callback: the known tag, its verification, and the synchronous errors, an
// error's tag zeroed.
template <class Authenticator>
void callback_case(asio::io_context& context) {
    known_answer const answer;
    auto const executor = context.get_executor();
    auto const zeroed = std::string(32, '0');
    std::array<tag_completion, 4> tags{};
    Authenticator::async_authenticate(executor, answer.key, answer.message,
                                      keep_tag<Authenticator>(tags[0]));
    single_use_key_authentication::async_authenticate<Authenticator>(
        executor, answer.key, answer.message, keep_tag<Authenticator>(tags[1]));
    Authenticator::async_authenticate(executor, std::span(answer.key).first(31), answer.message,
                                      keep_tag<Authenticator>(tags[2]));
    single_use_key_authentication::async_authenticate<Authenticator>(
        executor, std::span(answer.key).first(31), answer.message,
        keep_tag<Authenticator>(tags[3]));
    auto wrong_tag = answer.tag;
    wrong_tag.back() ^= 0x01U;
    std::array<verify_completion, 8> verdicts{};
    Authenticator::async_verify(executor, answer.key, answer.message, answer.tag,
                                keep_verdict(verdicts[0]));
    single_use_key_authentication::async_verify<Authenticator>(
        executor, answer.key, answer.message, answer.tag, keep_verdict(verdicts[1]));
    Authenticator::async_verify(executor, answer.key, answer.message, wrong_tag,
                                keep_verdict(verdicts[2]));
    single_use_key_authentication::async_verify<Authenticator>(
        executor, answer.key, answer.message, wrong_tag, keep_verdict(verdicts[3]));
    Authenticator::async_verify(executor, answer.key, answer.message,
                                std::span(answer.tag).first(15), keep_verdict(verdicts[4]));
    single_use_key_authentication::async_verify<Authenticator>(executor, answer.key, answer.message,
                                                               std::span(answer.tag).first(15),
                                                               keep_verdict(verdicts[5]));
    Authenticator::async_verify(executor, std::span(answer.key).first(31), answer.message,
                                std::span(answer.tag).first(15), keep_verdict(verdicts[6]));
    single_use_key_authentication::async_verify<Authenticator>(
        executor, std::span(answer.key).first(31), answer.message, std::span(answer.tag).first(15),
        keep_verdict(verdicts[7]));
    // Nothing completes inline, an error included: each completion is posted.
    for (auto const& done : tags) {
        BOOST_TEST_EQ(done.calls, 0);
    }
    for (auto const& done : verdicts) {
        BOOST_TEST_EQ(done.calls, 0);
    }
    run(context);
    for (auto const& done : tags) {
        BOOST_TEST_EQ(done.calls, 1);
    }
    for (auto const& done : verdicts) {
        BOOST_TEST_EQ(done.calls, 1);
    }
    for (std::size_t const index : {0U, 1U}) {
        BOOST_TEST(!tags[index].code);
        BOOST_TEST_EQ(tags[index].tag, webcpp::test::poly1305_cases[0].tag);
        BOOST_TEST(!verdicts[index].code);
        BOOST_TEST(verdicts[2 + index].code == crypto::error::authentication_failed);
        BOOST_TEST(verdicts[4 + index].code == crypto::error::invalid_tag_size);
        BOOST_TEST(verdicts[6 + index].code == crypto::error::invalid_key_size);
        BOOST_TEST(tags[2 + index].code == crypto::error::invalid_key_size);
        BOOST_TEST_EQ(tags[2 + index].tag, zeroed);
    }
}

// The four forms in a coroutine: the tag, member and free, and its verification, member and free.
template <class Authenticator>
asio::awaitable<void> coroutine_round_trip() {
    known_answer const answer;
    auto const executor = co_await asio::this_coro::executor;
    auto const member = co_await Authenticator::async_authenticate(
        executor, answer.key, answer.message, asio::use_awaitable);
    BOOST_TEST_EQ(to_hex(member), webcpp::test::poly1305_cases[0].tag);
    auto const free = co_await single_use_key_authentication::async_authenticate<Authenticator>(
        executor, answer.key, answer.message, asio::use_awaitable);
    BOOST_TEST_EQ(to_hex(free), webcpp::test::poly1305_cases[0].tag);
    co_await Authenticator::async_verify(executor, answer.key, answer.message, member,
                                         asio::use_awaitable);
    co_await single_use_key_authentication::async_verify<Authenticator>(
        executor, answer.key, answer.message, free, asio::use_awaitable);
}

// Runs a coroutine to its end on the context, which it must reach without an exception.
void run_coroutine(asio::io_context& context, asio::awaitable<void> coroutine) {
    bool finished = false;
    asio::co_spawn(context, std::move(coroutine), [&finished](std::exception_ptr const& failure) {
        BOOST_TEST(!failure);
        finished = true;
    });
    run(context);
    BOOST_TEST(finished);
}

// deferred: each form runs when it is launched, not when it is made, and gives the same tag and
// verdict.
template <class Authenticator>
void deferred_case(asio::io_context& context) {
    known_answer const answer;
    auto const executor = context.get_executor();
    for (bool const member : {false, true}) {
        tag_completion tagged;
        verify_completion verified;
        if (member) {
            auto authenticating = Authenticator::async_authenticate(executor, answer.key,
                                                                    answer.message, asio::deferred);
            auto verifying = Authenticator::async_verify(executor, answer.key, answer.message,
                                                         answer.tag, asio::deferred);
            run(context);
            BOOST_TEST_EQ(tagged.calls + verified.calls, 0);
            std::move(authenticating)(keep_tag<Authenticator>(tagged));
            std::move(verifying)(keep_verdict(verified));
        } else {
            auto authenticating = single_use_key_authentication::async_authenticate<Authenticator>(
                executor, answer.key, answer.message, asio::deferred);
            auto verifying = single_use_key_authentication::async_verify<Authenticator>(
                executor, answer.key, answer.message, answer.tag, asio::deferred);
            run(context);
            BOOST_TEST_EQ(tagged.calls + verified.calls, 0);
            std::move(authenticating)(keep_tag<Authenticator>(tagged));
            std::move(verifying)(keep_verdict(verified));
        }
        BOOST_TEST_EQ(tagged.calls + verified.calls, 0);
        run(context);
        BOOST_TEST_EQ(tagged.calls, 1);
        BOOST_TEST_EQ(verified.calls, 1);
        BOOST_TEST(!tagged.code);
        BOOST_TEST_EQ(tagged.tag, webcpp::test::poly1305_cases[0].tag);
        BOOST_TEST(!verified.code);
    }
}

// A flag a callback sets: unset when the initiating call returns, set once the context runs.
template <class Start>
void check_never_inline(asio::io_context& context, Start start) {
    bool called = false;
    start([&called](auto&&...) { called = true; });
    BOOST_TEST(!called);
    run(context);
    BOOST_TEST(called);
}

template <class Authenticator>
void never_inline_case(asio::io_context& context) {
    known_answer const answer;
    auto const executor = context.get_executor();
    check_never_inline(context, [&](auto handler) {
        Authenticator::async_authenticate(executor, answer.key, answer.message, handler);
    });
    check_never_inline(context, [&](auto handler) {
        single_use_key_authentication::async_authenticate<Authenticator>(executor, answer.key,
                                                                         answer.message, handler);
    });
    check_never_inline(context, [&](auto handler) {
        Authenticator::async_verify(executor, answer.key, answer.message, answer.tag, handler);
    });
    check_never_inline(context, [&](auto handler) {
        single_use_key_authentication::async_verify<Authenticator>(
            executor, answer.key, answer.message, answer.tag, handler);
    });
}

template <class Authenticator>
void every_case(asio::io_context& context) {
    callback_case<Authenticator>(context);
    run_coroutine(context, coroutine_round_trip<Authenticator>());
    deferred_case<Authenticator>(context);
    never_inline_case<Authenticator>(context);
}

/**
 * A single-use key authenticator without the asynchronous members, over libsodium's Poly1305:
 * the free forms post its synchronous calls.
 */
struct synchronous_only {
    using inner = crypto::authenticators::poly1305<crypto::backends::sodium>;
    using result_type = inner::result_type;
    static constexpr std::size_t key_size = inner::key_size;
    static constexpr std::size_t tag_size = inner::tag_size;

    static boost::system::result<result_type> authenticate(
        std::span<std::uint8_t const> key_bytes,
        std::span<std::uint8_t const> message_bytes) noexcept {
        return inner::authenticate(key_bytes, message_bytes);
    }

    static boost::system::result<void> verify(std::span<std::uint8_t const> key_bytes,
                                              std::span<std::uint8_t const> message_bytes,
                                              std::span<std::uint8_t const> tag_bytes) noexcept {
        return inner::verify(key_bytes, message_bytes, tag_bytes);
    }
};

static_assert(single_use_key_authentication::single_use_key_authenticator<synchronous_only>);

// The free forms over an authenticator without the members: the same tag and verdict, posted.
void fallback_case(asio::io_context& context) {
    known_answer const answer;
    tag_completion tagged;
    verify_completion verified;
    single_use_key_authentication::async_authenticate<synchronous_only>(
        context.get_executor(), answer.key, answer.message, keep_tag<synchronous_only>(tagged));
    single_use_key_authentication::async_verify<synchronous_only>(
        context.get_executor(), answer.key, answer.message, answer.tag, keep_verdict(verified));
    BOOST_TEST_EQ(tagged.calls + verified.calls, 0);
    run(context);
    BOOST_TEST_EQ(tagged.calls, 1);
    BOOST_TEST_EQ(tagged.tag, webcpp::test::poly1305_cases[0].tag);
    BOOST_TEST_EQ(verified.calls, 1);
    BOOST_TEST(!verified.code);
}

}  // namespace

int main() {
    asio::io_context context;
    every_case<crypto::authenticators::poly1305<crypto::backends::sodium>>(context);
#ifdef WEBCPP_TEST_ASYNC_AUTHENTICATOR_OPENSSL
    every_case<crypto::authenticators::poly1305<crypto::backends::openssl>>(context);
#endif
    fallback_case(context);
    return webcpp::test::exit_status(boost::report_errors());
}
