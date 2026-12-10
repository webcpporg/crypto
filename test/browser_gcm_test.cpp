// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// AES-GCM on backends::browser, WebCrypto (design D2, D3, D8; tasks.md 2.1), in the four forms of
// each operation, the member and the free, synchronous (waiting by suspension on main's stack)
// and asynchronous (through async_await on an io_context):
// - four_forms: the 18 cases of the GCM specification through each form of from_key, seal and
//   open give the specification's ciphertext, tag and plaintext. Its six AES-192 cases pass
//   wherever the runtime's own WebCrypto imports 192-bit keys (node: runtime_imports_aes192),
//   and give not_supported at each form of from_key only where it does not (Chrome, or node made
//   to refuse them, which the test runs too). Its 8-byte nonces pass wherever the runtime's own
//   WebCrypto seals such a nonce (refused_gcm_nonce), and only where it does not (Node 26.7.0, or
//   node made to refuse nonces under 12 bytes, which the test runs too) give at each form of seal
//   and open the error design D8 maps the refusal to, data zeroed.
// - wycheproof: Wycheproof's 316 AES-GCM tests, each through seal and open in both waits: the
//   valid ones match, the invalid ones give authentication_failed with data zeroed, the empty
//   and the 257-byte nonces give invalid_nonce_size before WebCrypto, data untouched; only where
//   WebCrypto refuses 192-bit keys (Chrome, or node made to), those tests are not_supported; only
//   where it refuses a nonce's size, as four_forms, the tests of that size fail with D8's errors.
// - beside_bearssl: messages of every size to 600 bytes, with a 12-byte nonce and trystero's
//   16-byte one (valid on every backend, 1 to 128 bytes), seal as BearSSL seals and open what
//   BearSSL sealed.
// - errors: a flipped tag's authentication_failed with data zeroed, in both waits; each guard's
//   refusal (key size, nonce sizes, tag size) before any WebCrypto call, data untouched; a
//   moved-from object's invalid_state.
// - aes192_at_from_key: AES-192 at from_key, available where the runtime imports 192-bit keys
//   and not_supported where it does not.
// - throwing_copy: a copy of the inputs that throws fails each form with backend_failure, the
//   tables holding only the object's key.
// - inputs_zeroed: WebCrypto's copies of the raw key and of the plaintext are zeroed once their
//   operation settles, in both waits, and whole while the asynchronous one is in flight.
// - too_long_for_int: a message whose size with the tag passes INT_MAX is message_too_long
//   before WebCrypto, where the sum wraps a 32-bit size_t too.
// - key_locked: from_key's key is non-extractable, AES-GCM of its size, for encrypt and decrypt.
// - spans_into_the_buffer: an IV and additional data inside the opened buffer, and a tag inside
//   the data, in both waits.
// - open_in_a_handler: a synchronous open in a handler while a timer is due returns the
//   plaintext, the timer's handler after it.
// - destroyed_in_flight: an object destroyed after async_seal and async_open were initiated,
//   which complete with the right answer: the key lives in the operation.
// - cancelled_seal: async_seal cancelled through its handler's slot completes at once with
//   operation_aborted, data and the tag zeroed, and the late settlement changes nothing.
// - refused_in_a_plain_export: a plain export called from a JavaScript event while main waits in
//   run seals with cannot_suspend, before the guards, data untouched and no WebCrypto call.
// Every test leaves webcrypto.js's tables empty.

#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/backends/browser.hpp>

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/ciphers/aes.hpp>
#include <webcpp/crypto/ciphers/gcm.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/factories.hpp>
#include <webcpp/crypto/secret_key_encryption/aead.hpp>

#include <webcpp/asio/bind_cancellation_slot.hpp>
#include <webcpp/asio/cancellation_signal.hpp>
#include <webcpp/asio/cancellation_type.hpp>
#include <webcpp/asio/error.hpp>
#include <webcpp/asio/io_context.hpp>
#include <webcpp/asio/post.hpp>
#include <webcpp/asio/steady_timer.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>

#include <webcpp/test/exit_status.hpp>

#include "support/browser.hpp"
#include "support/browser_completion.hpp"
#include "support/gcm_spec_vectors.hpp"
#include "support/hex.hpp"
#include "support/wycheproof_gcm.hpp"

#include <emscripten/em_asm.h>
#include <emscripten/emscripten.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace {

namespace asio = webcpp::asio;
namespace crypto = webcpp::crypto;
namespace aead = crypto::secret_key_encryption::aead;
namespace browser = webcpp::test::crypto_browser;
using browser::check_tables_empty;
using browser::complete;
using browser::complete_plain;
using browser::completion;
using browser::plain_completion;
using crypto::backends::bearssl;
using webcpp::test::from_hex;

template <std::size_t KeySize, class Backend>
struct cipher_of;

template <class Backend>
struct cipher_of<16, Backend> {
    using type = crypto::ciphers::aes128<Backend>;
};

template <class Backend>
struct cipher_of<24, Backend> {
    using type = crypto::ciphers::aes192<Backend>;
};

template <class Backend>
struct cipher_of<32, Backend> {
    using type = crypto::ciphers::aes256<Backend>;
};

template <std::size_t KeySize, class Backend = crypto::backends::browser>
using gcm_of = crypto::ciphers::gcm<typename cipher_of<KeySize, Backend>::type>;

using gcm256 = gcm_of<32>;
using tag_type = gcm256::result_type;

bool all_zero(std::span<std::uint8_t const> bytes) {
    return std::ranges::all_of(bytes, [](std::uint8_t byte) { return byte == 0; });
}

bool same_bytes(std::span<std::uint8_t const> left, std::span<std::uint8_t const> right) {
    return std::ranges::equal(left, right);
}

/** A tag's bytes. */
std::span<std::uint8_t const> bytes_of(tag_type const& tag) {
    return {tag.data(), tag.size()};
}

/** What the four forms of seal, or of open, gave, each with one of four keys. */
struct four_outcomes {
    /** The data after each form: sealed, opened, or what a failure left. */
    std::array<std::vector<std::uint8_t>, 4> data;
    /** Each form's error, none where it succeeded. */
    std::array<boost::system::error_code, 4> codes;
    /** The tag each seal gave; none of a synchronous form that failed, and of an open. */
    std::array<std::optional<tag_type>, 4> tags;
};

/** A key through each form of from_key, or none where one failed, which fails the test. */
template <class Gcm>
std::optional<std::array<Gcm, 4>> four_keys(asio::io_context& context,
                                            std::vector<std::uint8_t> const& key) {
    auto member = Gcm::from_key(key);
    auto free = crypto::from_key<Gcm>(key);
    auto member_async = complete<Gcm>(context, [&](auto const& executor, auto&& token) {
        Gcm::async_from_key(executor, key, std::forward<decltype(token)>(token));
    });
    auto free_async = complete<Gcm>(context, [&](auto const& executor, auto&& token) {
        crypto::async_from_key<Gcm>(executor, key, std::forward<decltype(token)>(token));
    });
    if (!BOOST_TEST(member.has_value()) || !BOOST_TEST(free.has_value()) ||
        !BOOST_TEST(!member_async.code) || !BOOST_TEST(!free_async.code)) {
        return std::nullopt;
    }
    return std::array<Gcm, 4>{
        std::move(*member),
        std::move(*free),
        std::move(*member_async.value),
        std::move(*free_async.value),
    };
}

/** `plaintext` sealed by the four forms. */
template <class Gcm>
four_outcomes four_seals(asio::io_context& context, std::array<Gcm, 4>& made,
                         std::vector<std::uint8_t> const& nonce,
                         std::vector<std::uint8_t> const& associated_data,
                         std::vector<std::uint8_t> const& plaintext) {
    four_outcomes sealed;
    sealed.data.fill(plaintext);
    auto const member = made[0].seal(nonce, associated_data, sealed.data[0]);
    auto const free = aead::seal(made[1], nonce, associated_data, sealed.data[1]);
    auto const member_async = complete<tag_type>(context, [&](auto const& executor, auto&& token) {
        made[2].async_seal(executor, nonce, associated_data, sealed.data[2],
                           std::forward<decltype(token)>(token));
    });
    auto const free_async = complete<tag_type>(context, [&](auto const& executor, auto&& token) {
        aead::async_seal(executor, made[3], nonce, associated_data, sealed.data[3],
                         std::forward<decltype(token)>(token));
    });
    sealed.codes = {
        member.error(),
        free.error(),
        member_async.code,
        free_async.code,
    };
    if (member) {
        sealed.tags[0] = *member;
    }
    if (free) {
        sealed.tags[1] = *free;
    }
    sealed.tags[2] = member_async.value;
    sealed.tags[3] = free_async.value;
    return sealed;
}

/** `ciphertext` opened by the four forms. */
template <class Gcm>
four_outcomes four_opens(asio::io_context& context, std::array<Gcm, 4>& made,
                         std::vector<std::uint8_t> const& nonce,
                         std::vector<std::uint8_t> const& associated_data,
                         std::vector<std::uint8_t> const& ciphertext,
                         std::vector<std::uint8_t> const& tag) {
    four_outcomes opened;
    opened.data.fill(ciphertext);
    auto const member = made[0].open(nonce, associated_data, opened.data[0], tag);
    auto const free = aead::open(made[1], nonce, associated_data, opened.data[1], tag);
    auto const member_async = complete_plain(context, [&](auto const& executor, auto&& token) {
        made[2].async_open(executor, nonce, associated_data, opened.data[2], tag,
                           std::forward<decltype(token)>(token));
    });
    auto const free_async = complete_plain(context, [&](auto const& executor, auto&& token) {
        aead::async_open(executor, made[3], nonce, associated_data, opened.data[3], tag,
                         std::forward<decltype(token)>(token));
    });
    opened.codes = {
        member.error(),
        free.error(),
        member_async.code,
        free_async.code,
    };
    return opened;
}

/**
 The four forms of seal and of open of a nonce whose size the runtime's WebCrypto refuses: each
 gives the refusal's error, the data zeroed, and no tag (a zeroed one from the asynchronous seals).
*/
void check_refused_nonce(four_outcomes const& sealed, four_outcomes const& opened,
                         browser::gcm_nonce_refusal const& refusal) {
    for (std::size_t form = 0; form < 4; ++form) {
        BOOST_TEST_EQ(sealed.codes[form], refusal.seal);
        BOOST_TEST(all_zero(sealed.data[form]));
        BOOST_TEST_EQ(sealed.tags[form].has_value(), form >= 2);
        BOOST_TEST(!sealed.tags[form] || all_zero(bytes_of(*sealed.tags[form])));
        BOOST_TEST_EQ(opened.codes[form], refusal.open);
        BOOST_TEST(all_zero(opened.data[form]));
    }
}

/**
 One case through each form of from_key, seal and open, for the gcm of its key's size; only where
 the runtime's WebCrypto refuses the nonce's size, each form of seal and open refused.
*/
template <class Gcm>
void four_forms_case(asio::io_context& context, webcpp::test::gcm_case const& spec) {
    auto const nonce = from_hex(spec.nonce);
    auto const associated_data = from_hex(spec.associated_data);
    auto const plaintext = from_hex(spec.plaintext);
    auto const ciphertext = from_hex(spec.ciphertext);
    auto const tag = from_hex(spec.tag);

    auto made = four_keys<Gcm>(context, from_hex(spec.key));
    if (!made) {
        return;
    }
    auto const sealed = four_seals(context, *made, nonce, associated_data, plaintext);
    auto const opened = four_opens(context, *made, nonce, associated_data, ciphertext, tag);
    if (auto const refusal = browser::refused_gcm_nonce(nonce.size())) {
        check_refused_nonce(sealed, opened, *refusal);
        return;
    }
    for (std::size_t form = 0; form < 4; ++form) {
        BOOST_TEST_EQ(sealed.codes[form], boost::system::error_code{});
        BOOST_TEST(same_bytes(sealed.data[form], ciphertext));
        BOOST_TEST(sealed.tags[form].has_value() && same_bytes(bytes_of(*sealed.tags[form]), tag));
        BOOST_TEST_EQ(opened.codes[form], boost::system::error_code{});
        BOOST_TEST(same_bytes(opened.data[form], plaintext));
    }
}

/** Each form of from_key of an AES-192 key refused: not_supported, as where WebCrypto has none. */
void four_forms_refused(asio::io_context& context, webcpp::test::gcm_case const& spec) {
    using gcm192 = gcm_of<24>;
    auto const key = from_hex(spec.key);
    auto const not_supported = make_error_code(boost::system::errc::not_supported);
    auto const member = gcm192::from_key(key);
    auto const free = crypto::from_key<gcm192>(key);
    auto const member_async = complete<gcm192>(context, [&](auto const& executor, auto&& token) {
        gcm192::async_from_key(executor, key, std::forward<decltype(token)>(token));
    });
    auto const free_async = complete<gcm192>(context, [&](auto const& executor, auto&& token) {
        crypto::async_from_key<gcm192>(executor, key, std::forward<decltype(token)>(token));
    });
    BOOST_TEST(!member.has_value() && member.error() == not_supported);
    BOOST_TEST(!free.has_value() && free.error() == not_supported);
    BOOST_TEST(member_async.code == not_supported);
    BOOST_TEST(free_async.code == not_supported);
}

/**
 The specification's 18 cases, in the four forms: the AES-192 ones pass where `aes192_imported`
 (the runtime, or node not made to refuse them, imports 192-bit keys) and are refused where not,
 and so each case whose nonce's size the runtime's WebCrypto refuses, in the case's seals and opens.
*/
void four_forms(bool aes192_imported) {
    asio::io_context context;
    std::size_t aes192 = 0;
    for (auto const& spec : webcpp::test::gcm_spec_cases) {
        switch (from_hex(spec.key).size()) {
            case 16: four_forms_case<gcm_of<16>>(context, spec); break;
            case 24:
                ++aes192;
                if (aes192_imported) {
                    four_forms_case<gcm_of<24>>(context, spec);
                } else {
                    four_forms_refused(context, spec);
                }
                break;
            default: four_forms_case<gcm_of<32>>(context, spec); break;
        }
    }
    BOOST_TEST_EQ(aes192, 6U);
    check_tables_empty();
}

/** Both opens of one of Wycheproof's tests: the synchronous and the asynchronous. */
struct wycheproof_opens {
    std::vector<std::uint8_t> synchronous;
    std::vector<std::uint8_t> asynchronous;
    boost::system::result<void> opened;
    plain_completion opened_async;
};

/** Opens the test's ciphertext in both waits. */
template <class Gcm>
wycheproof_opens open_both(asio::io_context& context, Gcm& keyed,
                           webcpp::test::wycheproof_gcm_test const& t) {
    // Assigned one by one: readability-trailing-comma reads the empty braces of a designated
    // initializer differently from one compile command to another.
    wycheproof_opens opens;
    opens.synchronous = t.ciphertext;
    opens.asynchronous = t.ciphertext;
    opens.opened = keyed.open(t.nonce, t.associated_data, opens.synchronous, t.tag);
    opens.opened_async = complete_plain(context, [&](auto const& executor, auto&& token) {
        keyed.async_open(executor, t.nonce, t.associated_data, opens.asynchronous, t.tag,
                         std::forward<decltype(token)>(token));
    });
    return opens;
}

/** A test whose nonce every backend refuses: both seals and opens, before WebCrypto. */
template <class Gcm>
void refused_nonce_case(asio::io_context& context, Gcm& keyed,
                        webcpp::test::wycheproof_gcm_test const& t) {
    int const calls_before = browser::calls();
    auto const opens = open_both(context, keyed, t);
    BOOST_TEST(opens.opened.error() == crypto::error::invalid_nonce_size);
    BOOST_TEST(opens.opened_async.code == crypto::error::invalid_nonce_size);
    BOOST_TEST(opens.synchronous == t.ciphertext);
    BOOST_TEST(opens.asynchronous == t.ciphertext);
    auto plaintext = t.message;
    BOOST_TEST(keyed.seal(t.nonce, t.associated_data, plaintext).error() ==
               crypto::error::invalid_nonce_size);
    auto const sealed_async = complete<tag_type>(context, [&](auto const& executor, auto&& token) {
        keyed.async_seal(executor, t.nonce, t.associated_data, plaintext,
                         std::forward<decltype(token)>(token));
    });
    BOOST_TEST(sealed_async.code == crypto::error::invalid_nonce_size);
    BOOST_TEST(plaintext == t.message);
    BOOST_TEST_EQ(browser::calls(), calls_before);
}

/** An invalid test: both opens give authentication_failed with the data zeroed. */
template <class Gcm>
void invalid_case(asio::io_context& context, Gcm& keyed,
                  webcpp::test::wycheproof_gcm_test const& t) {
    auto const opens = open_both(context, keyed, t);
    BOOST_TEST(opens.opened.error() == crypto::error::authentication_failed);
    BOOST_TEST(opens.opened_async.code == crypto::error::authentication_failed);
    BOOST_TEST(all_zero(opens.synchronous));
    BOOST_TEST(all_zero(opens.asynchronous));
}

/**
 A test whose nonce's size the runtime's WebCrypto refuses, valid or not: both opens and both seals
 give the refusal's errors, the data zeroed.
*/
template <class Gcm>
void engine_refused_nonce_case(asio::io_context& context, Gcm& keyed,
                               webcpp::test::wycheproof_gcm_test const& t,
                               browser::gcm_nonce_refusal const& refusal) {
    auto const opens = open_both(context, keyed, t);
    BOOST_TEST(opens.opened.error() == refusal.open);
    BOOST_TEST(opens.opened_async.code == refusal.open);
    BOOST_TEST(all_zero(opens.synchronous));
    BOOST_TEST(all_zero(opens.asynchronous));
    auto synchronous = t.message;
    auto asynchronous = t.message;
    BOOST_TEST(keyed.seal(t.nonce, t.associated_data, synchronous).error() == refusal.seal);
    auto const sealed_async = complete<tag_type>(context, [&](auto const& executor, auto&& token) {
        keyed.async_seal(executor, t.nonce, t.associated_data, asynchronous,
                         std::forward<decltype(token)>(token));
    });
    BOOST_TEST(sealed_async.code == refusal.seal);
    BOOST_TEST(all_zero(synchronous));
    BOOST_TEST(all_zero(asynchronous));
}

/** A valid test: both opens give the message, both seals the ciphertext and the tag. */
template <class Gcm>
void valid_case(asio::io_context& context, Gcm& keyed, webcpp::test::wycheproof_gcm_test const& t) {
    auto opens = open_both(context, keyed, t);
    BOOST_TEST(opens.opened.has_value());
    BOOST_TEST(!opens.opened_async.code);
    BOOST_TEST(opens.synchronous == t.message);
    BOOST_TEST(opens.asynchronous == t.message);
    auto const sealed = keyed.seal(t.nonce, t.associated_data, opens.synchronous);
    auto const sealed_async = complete<tag_type>(context, [&](auto const& executor, auto&& token) {
        keyed.async_seal(executor, t.nonce, t.associated_data, opens.asynchronous,
                         std::forward<decltype(token)>(token));
    });
    BOOST_TEST(opens.synchronous == t.ciphertext);
    BOOST_TEST(opens.asynchronous == t.ciphertext);
    BOOST_TEST(sealed && same_bytes(bytes_of(*sealed), t.tag));
    BOOST_TEST(!sealed_async.code && sealed_async.value.has_value() &&
               same_bytes(bytes_of(*sealed_async.value), t.tag));
}

/** One of Wycheproof's tests through the synchronous and the asynchronous seal and open. */
template <class Gcm>
void wycheproof_case(asio::io_context& context, webcpp::test::wycheproof_gcm_test const& t,
                     webcpp::test::wycheproof_gcm_counts& counts, std::size_t& not_supported,
                     bool aes192_imported) {
    auto made = Gcm::from_key(t.key);
    if (Gcm::key_size == 24 && !aes192_imported) {
        // A browser without 192-bit AES keys, as Chrome: refused at from_key, and only so.
        BOOST_TEST(!made.has_value() &&
                   made.error() == make_error_code(boost::system::errc::not_supported));
        ++not_supported;
        return;
    }
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    if (t.nonce.empty() || t.nonce.size() > Gcm::max_nonce_size) {
        refused_nonce_case(context, *made, t);
        ++(t.nonce.empty() ? counts.empty_iv : counts.over_cap);
        return;
    }
    // Counted by the file's verdict, also where the runtime refuses the nonce's size.
    ++(t.valid ? counts.valid : counts.invalid);
    if (auto const refusal = browser::refused_gcm_nonce(t.nonce.size())) {
        engine_refused_nonce_case(context, *made, t, *refusal);
    } else if (!t.valid) {
        invalid_case(context, *made, t);
    } else {
        valid_case(context, *made, t);
    }
}

/**
 Wycheproof's AES-GCM file on the browser; only where WebCrypto refuses 192-bit keys (the runtime
 does not import them, `runtime_imports`, as Chrome; or node made to refuse them with
 `refuse_aes192`), each 192-bit test is not_supported at from_key, and the others pass as
 everywhere; where it imports them every test passes. A test whose nonce's size the runtime's
 WebCrypto refuses passes when it fails as that refusal does (`engine_refused_nonce_case`).
*/
void wycheproof(bool runtime_imports, bool refusing_aes192) {
    bool const aes192_imported = runtime_imports && !refusing_aes192;
    asio::io_context context;
    webcpp::test::wycheproof_gcm_counts counts;
    std::size_t aes192 = 0;
    std::size_t not_supported = 0;
    browser::refuse_aes192(refusing_aes192);
    webcpp::test::for_each_wycheproof_gcm_test([&](webcpp::test::wycheproof_gcm_test const& t) {
        switch (t.key.size()) {
            case 16:
                wycheproof_case<gcm_of<16>>(context, t, counts, not_supported, aes192_imported);
                break;
            case 24:
                ++aes192;
                wycheproof_case<gcm_of<24>>(context, t, counts, not_supported, aes192_imported);
                break;
            default:
                wycheproof_case<gcm_of<32>>(context, t, counts, not_supported, aes192_imported);
                break;
        }
    });
    browser::refuse_aes192(false);
    BOOST_TEST_GT(aes192, 0U);
    if (aes192_imported) {
        BOOST_TEST_EQ(not_supported, 0U);
        webcpp::test::check_wycheproof_gcm_counts(counts);
    } else {
        // Every 192-bit test, and no other, refused at from_key.
        BOOST_TEST_EQ(not_supported, aes192);
        BOOST_TEST_EQ(counts.valid + counts.invalid + counts.empty_iv + counts.over_cap + aes192,
                      316U);
    }
    check_tables_empty();
}

/**
 The specification's cases and Wycheproof's file on a runtime made to refuse nonces of fewer than 12
 bytes, as Node 26.7.0's WebCrypto does, which the probe sees.
*/
void short_nonces_refused(bool aes192_imported) {
    browser::refuse_short_nonces(true);
    for (std::size_t size = 1; size < 12; ++size) {
        auto const refusal = browser::refused_gcm_nonce(size);
        BOOST_TEST(refusal && refusal->seal == crypto::error::backend_failure &&
                   refusal->open == crypto::error::authentication_failed);
    }
    four_forms(aes192_imported);
    wycheproof(aes192_imported, false);
    browser::refuse_short_nonces(false);
}

/** Bytes 0, 1, 2, ... scaled by `step`, for the inputs compared with BearSSL. */
std::vector<std::uint8_t> counting(std::size_t size, std::uint8_t step) {
    std::vector<std::uint8_t> bytes(size);
    std::uint8_t value = 0;
    for (auto& byte : bytes) {
        byte = value;
        value = static_cast<std::uint8_t>(value + step);
    }
    return bytes;
}

/** Messages of many sizes, a 12-byte and trystero's 16-byte nonce, as BearSSL seals them. */
void beside_bearssl() {
    auto const key = counting(32, 7);
    auto made = gcm256::from_key(key);
    auto native = gcm_of<32, bearssl>::from_key(key);
    if (!BOOST_TEST(made.has_value()) || !BOOST_TEST(native.has_value())) {
        return;
    }
    for (std::size_t const nonce_size : {std::size_t{12}, std::size_t{16}}) {
        auto const nonce = counting(nonce_size, 3);
        for (std::size_t size = 0; size <= 600; size += 37) {
            auto const associated_data = counting(size % 41, 5);
            auto const message = counting(size, 11);
            auto browser_data = message;
            auto bearssl_data = message;
            auto const browser_tag = made->seal(nonce, associated_data, browser_data);
            auto const bearssl_tag = native->seal(nonce, associated_data, bearssl_data);
            BOOST_TEST(browser_data == bearssl_data);
            BOOST_TEST(browser_tag && bearssl_tag &&
                       same_bytes(bytes_of(*browser_tag), bytes_of(*bearssl_tag)));
            if (bearssl_tag) {
                BOOST_TEST(
                    made->open(nonce, associated_data, bearssl_data, *bearssl_tag).has_value());
                BOOST_TEST(bearssl_data == message);
            }
        }
    }
    // An assignment deletes the key it replaces; the error's empty object holds none.
    made = gcm256::from_key(counting(32, 1));
    BOOST_TEST_EQ(browser::held(browser::table::keys), 1);
    made = boost::system::result<gcm256>(crypto::error::invalid_state);
    check_tables_empty();
}

/** A flipped tag, the guards and a moved-from object. */
void errors() {
    asio::io_context context;
    auto const key = counting(32, 9);
    auto const nonce = counting(12, 1);
    auto const associated_data = counting(5, 2);
    auto const message = counting(40, 3);
    auto made = gcm256::from_key(key);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    gcm256& keyed = *made;
    auto data = message;
    auto const sealed = keyed.seal(nonce, associated_data, data);
    if (!BOOST_TEST(sealed.has_value())) {
        return;
    }
    tag_type flipped = *sealed;
    flipped.data()[0] ^= 1U;
    auto synchronous = data;
    auto asynchronous = data;
    BOOST_TEST(keyed.open(nonce, associated_data, synchronous, flipped).error() ==
               crypto::error::authentication_failed);
    BOOST_TEST(all_zero(synchronous));
    auto const opened_async = complete_plain(context, [&](auto const& executor, auto&& token) {
        keyed.async_open(executor, nonce, associated_data, asynchronous, flipped,
                         std::forward<decltype(token)>(token));
    });
    BOOST_TEST(opened_async.code == crypto::error::authentication_failed);
    BOOST_TEST(all_zero(asynchronous));

    // The guards, before any WebCrypto call, data untouched.
    int const calls_before = browser::calls();
    BOOST_TEST(gcm256::from_key(counting(31, 1)).error() == crypto::error::invalid_key_size);
    auto const refused_key = complete<gcm256>(context, [&](auto const& executor, auto&& token) {
        crypto::async_from_key<gcm256>(executor, counting(16, 1),
                                       std::forward<decltype(token)>(token));
    });
    BOOST_TEST(refused_key.code == crypto::error::invalid_key_size);
    auto untouched = message;
    std::vector<std::uint8_t> const long_nonce(129, 1);
    BOOST_TEST(keyed.seal({}, associated_data, untouched).error() ==
               crypto::error::invalid_nonce_size);
    BOOST_TEST(keyed.seal(long_nonce, associated_data, untouched).error() ==
               crypto::error::invalid_nonce_size);
    BOOST_TEST(keyed.open(nonce, associated_data, untouched, bytes_of(*sealed).first(15)).error() ==
               crypto::error::invalid_tag_size);
    auto const refused_tag = complete_plain(context, [&](auto const& executor, auto&& token) {
        keyed.async_open(executor, nonce, associated_data, untouched, bytes_of(*sealed).first(15),
                         std::forward<decltype(token)>(token));
    });
    BOOST_TEST(refused_tag.code == crypto::error::invalid_tag_size);
    BOOST_TEST(untouched == message);
    BOOST_TEST_EQ(browser::calls(), calls_before);

    // A moved-from object refuses every form with invalid_state, before WebCrypto.
    gcm256 moved = std::move(keyed);
    // NOLINTNEXTLINE(bugprone-use-after-move,clang-analyzer-cplusplus.Move): moved from
    BOOST_TEST(keyed.seal(nonce, associated_data, untouched).error() ==
               crypto::error::invalid_state);
    auto const refused_state = complete<tag_type>(context, [&](auto const& executor, auto&& token) {
        // NOLINTNEXTLINE(bugprone-use-after-move,clang-analyzer-cplusplus.Move): moved from
        keyed.async_seal(executor, nonce, associated_data, untouched,
                         std::forward<decltype(token)>(token));
    });
    BOOST_TEST(refused_state.code == crypto::error::invalid_state);
    BOOST_TEST(refused_state.value.has_value() && all_zero(bytes_of(*refused_state.value)));
    BOOST_TEST(untouched == message);
    BOOST_TEST_EQ(browser::calls(), calls_before);
    // The moved object has the key.
    BOOST_TEST(moved.open(nonce, associated_data, data, *sealed).has_value());
    BOOST_TEST(data == message);
}

/**
 AES-192 at from_key, a run-time cell: available where WebCrypto has 192-bit keys (node,
 `aes192_imported`), not_supported where it has not (Chrome).
*/
void aes192_at_from_key(bool aes192_imported) {
    auto const aes192 = gcm_of<24>::from_key(counting(24, 1));
    if (aes192_imported) {
        BOOST_TEST(aes192.has_value());
    } else {
        BOOST_TEST(!aes192.has_value() &&
                   aes192.error() == make_error_code(boost::system::errc::not_supported));
    }
}

/**
 A copy of the inputs that throws, as an allocation that fails does, fails the operation's envelope
 (ruling R2): each form of from_key, seal and open completes with backend_failure, and the tables
 hold only the object's key.
*/
void throwing_copy() {
    asio::io_context context;
    auto const key = counting(32, 9);
    auto const nonce = counting(12, 1);
    auto const associated_data = counting(5, 2);
    auto const message = counting(40, 3);
    auto made = gcm256::from_key(key);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    gcm256& keyed = *made;
    auto data = message;
    auto const sealed = keyed.seal(nonce, associated_data, data);
    if (!BOOST_TEST(sealed.has_value())) {
        return;
    }
    browser::fail_copies(true);
    BOOST_TEST(gcm256::from_key(key).error() == crypto::error::backend_failure);
    auto const imported = complete<gcm256>(context, [&](auto const& executor, auto&& token) {
        crypto::async_from_key<gcm256>(executor, key, std::forward<decltype(token)>(token));
    });
    BOOST_TEST(imported.code == crypto::error::backend_failure);
    auto plaintext = message;
    BOOST_TEST(keyed.seal(nonce, associated_data, plaintext).error() ==
               crypto::error::backend_failure);
    auto const sealed_async = complete<tag_type>(context, [&](auto const& executor, auto&& token) {
        keyed.async_seal(executor, nonce, associated_data, plaintext,
                         std::forward<decltype(token)>(token));
    });
    BOOST_TEST(sealed_async.code == crypto::error::backend_failure);
    auto ciphertext = data;
    BOOST_TEST(keyed.open(nonce, associated_data, ciphertext, *sealed).error() ==
               crypto::error::backend_failure);
    auto const opened_async = complete_plain(context, [&](auto const& executor, auto&& token) {
        keyed.async_open(executor, nonce, associated_data, ciphertext, *sealed,
                         std::forward<decltype(token)>(token));
    });
    BOOST_TEST(opened_async.code == crypto::error::backend_failure);
    browser::fail_copies(false);
    // keyed's key is the only entry.
    BOOST_TEST_EQ(browser::held(browser::table::keys), 1);
    BOOST_TEST_EQ(browser::held(browser::table::pending), 0);
    BOOST_TEST_EQ(browser::held(browser::table::envelopes), 0);
    BOOST_TEST_EQ(browser::held(browser::table::abandoned), 0);
    BOOST_TEST_EQ(browser::held(browser::table::settling), 0);
    // The object still opens once the copies work.
    BOOST_TEST(keyed.open(nonce, associated_data, data, *sealed).has_value());
    BOOST_TEST(data == message);
}

/**
 WebCrypto's copies of the raw key and of the plaintext are zeroed once their operation settles, in
 both waits; the asynchronous ones are still whole while their operation is in flight.
*/
void inputs_zeroed() {
    asio::io_context context;
    auto const key = counting(32, 9);
    auto const nonce = counting(12, 1);
    auto const associated_data = counting(5, 2);
    auto const message = counting(40, 3);
    browser::remember_inputs(true);
    auto made = gcm256::from_key(key);
    BOOST_TEST_EQ(browser::remembered_zeroed(browser::input::raw_key), 1);
    if (!BOOST_TEST(made.has_value())) {
        browser::remember_inputs(false);
        return;
    }
    auto data = message;
    BOOST_TEST(made->seal(nonce, associated_data, data).has_value());
    BOOST_TEST_EQ(browser::remembered_zeroed(browser::input::plaintext), 1);

    auto const imported = complete<gcm256>(context, [&](auto const& executor, auto&& token) {
        crypto::async_from_key<gcm256>(executor, key, std::forward<decltype(token)>(token));
        BOOST_TEST_EQ(browser::remembered_zeroed(browser::input::raw_key), 0);
    });
    BOOST_TEST(!imported.code);
    BOOST_TEST_EQ(browser::remembered_zeroed(browser::input::raw_key), 1);
    data = message;
    auto const sealed = complete<tag_type>(context, [&](auto const& executor, auto&& token) {
        made->async_seal(executor, nonce, associated_data, data,
                         std::forward<decltype(token)>(token));
        BOOST_TEST_EQ(browser::remembered_zeroed(browser::input::plaintext), 0);
    });
    BOOST_TEST(!sealed.code);
    BOOST_TEST_EQ(browser::remembered_zeroed(browser::input::plaintext), 1);
    // The plaintext decrypt gives, viewed by the envelope, is zeroed once open has copied it out
    // (final review B, m8), in both waits.
    if (BOOST_TEST(sealed.value.has_value())) {
        auto const ciphertext = data;
        BOOST_TEST(made->open(nonce, associated_data, data, *sealed.value).has_value());
        BOOST_TEST(data == message);
        BOOST_TEST_EQ(browser::remembered_zeroed(browser::input::decrypted), 1);
        data = ciphertext;
        auto const opened = complete_plain(context, [&](auto const& executor, auto&& token) {
            made->async_open(executor, nonce, associated_data, data, *sealed.value,
                             std::forward<decltype(token)>(token));
        });
        BOOST_TEST(!opened.code);
        BOOST_TEST(data == message);
        BOOST_TEST_EQ(browser::remembered_zeroed(browser::input::decrypted), 1);
    }
    browser::remember_inputs(false);
}

/**
 A message whose size with the tag passes the int webcrypto.js's functions take is
 message_too_long before WebCrypto, also where the sum would wrap a 32-bit size_t: the engine is
 asked directly, the bytes behind the span never read.
*/
void too_long_for_int() {
    using engine = crypto::detail::browser_gcm_engine<32>;
    engine::state keyed{};
    if (!BOOST_TEST(engine::init(keyed, counting(32, 9)).has_value())) {
        return;
    }
    std::array<std::uint8_t, engine::tag_size> const bytes{};
    auto const nonce = counting(12, 1);
    int const calls_before = browser::calls();
    std::size_t const past_int = static_cast<std::size_t>(INT_MAX) - engine::tag_size + 1;
    std::size_t const wrapping = SIZE_MAX - engine::tag_size + 1;
    for (std::size_t const size : {past_int, wrapping}) {
        // NOLINTNEXTLINE(bugprone-dangling-handle): never read, the check comes first
        std::span<std::uint8_t const> const data(bytes.data(), size);
        BOOST_TEST(engine::start_seal(keyed, nonce, {}, data).error() ==
                   crypto::error::message_too_long);
        BOOST_TEST(engine::start_open(keyed, nonce, {}, data, bytes).error() ==
                   crypto::error::message_too_long);
    }
    BOOST_TEST_EQ(browser::calls(), calls_before);
    engine::reset(keyed);
}

/**
 The key from_key imports is non-extractable, an AES-GCM key of the key's size for encrypt and
 decrypt alone, in both waits (spec: keys that never leave WebCrypto).
*/
void key_locked() {
    asio::io_context context;
    auto const made = gcm_of<16>::from_key(counting(16, 5));
    BOOST_TEST(made.has_value());
    BOOST_TEST_EQ(browser::last_key_locked(128), 1);
    auto const imported = complete<gcm256>(context, [&](auto const& executor, auto&& token) {
        crypto::async_from_key<gcm256>(executor, counting(32, 9),
                                       std::forward<decltype(token)>(token));
    });
    BOOST_TEST(!imported.code);
    BOOST_TEST_EQ(browser::last_key_locked(256), 1);
}

/**
 Spans into one wire buffer, in both waits: an IV and additional data inside it open as copies of
 them do; a tag inside the data, which the open overwrites, is read first: a wrong one fails with
 authentication_failed, the data zeroed.
*/
void spans_into_the_buffer() {
    asio::io_context context;
    auto made = gcm256::from_key(counting(32, 9));
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    gcm256& keyed = *made;
    auto const message = counting(32, 3);
    // [IV | additional data | ciphertext], the IV and the additional data opened from inside it.
    std::vector<std::uint8_t> wire = counting(12, 1);
    auto const additional = counting(16, 2);
    wire.insert(wire.end(), additional.begin(), additional.end());
    wire.insert(wire.end(), message.begin(), message.end());
    auto const sealed = keyed.seal(std::span(wire).first(12), std::span(wire).subspan(12, 16),
                                   std::span(wire).subspan(28));
    if (!BOOST_TEST(sealed.has_value())) {
        return;
    }
    auto const ciphertext = std::vector<std::uint8_t>(wire.begin() + 28, wire.end());
    auto synchronous = wire;
    BOOST_TEST(keyed
                   .open(std::span(synchronous).first(12), std::span(synchronous).subspan(12, 16),
                         std::span(synchronous).subspan(28), *sealed)
                   .has_value());
    BOOST_TEST(std::equal(message.begin(), message.end(), synchronous.begin() + 28));
    BOOST_TEST(std::equal(wire.begin(), wire.begin() + 28, synchronous.begin()));
    auto asynchronous = wire;
    auto const opened = complete_plain(context, [&](auto const& executor, auto&& token) {
        keyed.async_open(
            executor, std::span(asynchronous).first(12), std::span(asynchronous).subspan(12, 16),
            std::span(asynchronous).subspan(28), *sealed, std::forward<decltype(token)>(token));
    });
    BOOST_TEST(!opened.code);
    BOOST_TEST(std::equal(message.begin(), message.end(), asynchronous.begin() + 28));

    // The tag taken from the data's last 16 bytes: not the seal's, so the open fails, after
    // reading it, and zeroes the data.
    auto tag_inside = ciphertext;
    std::span<std::uint8_t const, 16> const synchronous_tag(tag_inside.end() - 16, 16);
    BOOST_TEST(keyed
                   .open(std::span(wire).first(12), std::span(wire).subspan(12, 16), tag_inside,
                         synchronous_tag)
                   .error() == crypto::error::authentication_failed);
    BOOST_TEST(all_zero(tag_inside));
    tag_inside = ciphertext;
    std::span<std::uint8_t const, 16> const asynchronous_tag(tag_inside.end() - 16, 16);
    auto const refused = complete_plain(context, [&](auto const& executor, auto&& token) {
        keyed.async_open(executor, std::span(wire).first(12), std::span(wire).subspan(12, 16),
                         tag_inside, asynchronous_tag, std::forward<decltype(token)>(token));
    });
    BOOST_TEST(refused.code == crypto::error::authentication_failed);
    BOOST_TEST(all_zero(tag_inside));
}

/**
 The spec's waiting inside a handler: a handler run on main's stack opens synchronously while a
 timer of the same context is due; open returns the plaintext, and the timer's handler runs after.
*/
void open_in_a_handler() {
    asio::io_context context;
    auto made = gcm256::from_key(counting(32, 9));
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    gcm256& keyed = *made;
    auto const nonce = counting(12, 1);
    auto const message = counting(40, 3);
    auto data = message;
    auto const sealed = keyed.seal(nonce, {}, data);
    if (!BOOST_TEST(sealed.has_value())) {
        return;
    }
    bool opened = false;
    bool timer_ran = false;
    bool timer_ran_first = false;
    asio::steady_timer due(context, std::chrono::milliseconds(0));
    asio::post(context, [&] {
        opened = keyed.open(nonce, {}, data, *sealed).has_value();
        timer_ran_first = timer_ran;
    });
    due.async_wait([&](boost::system::error_code) { timer_ran = true; });
    context.run();  // lint-run: the test's event loop, until both handlers ran
    BOOST_TEST(opened);
    BOOST_TEST(data == message);
    BOOST_TEST(timer_ran);
    BOOST_TEST(!timer_ran_first);
}

/** An object destroyed once its asynchronous seal and open were initiated. */
void destroyed_in_flight() {
    asio::io_context context;
    auto const key = counting(16, 13);
    auto const nonce = counting(12, 2);
    auto const message = counting(33, 4);
    auto native = gcm_of<16, bearssl>::from_key(key);
    if (!BOOST_TEST(native.has_value())) {
        return;
    }
    auto expected = message;
    auto const expected_tag = native->seal(nonce, {}, expected);
    if (!BOOST_TEST(expected_tag.has_value())) {
        return;
    }
    std::optional<gcm_of<16>> made;
    auto data = message;
    completion<tag_type> sealed;
    {
        auto keyed = gcm_of<16>::from_key(key);
        if (!BOOST_TEST(keyed.has_value())) {
            return;
        }
        made.emplace(std::move(*keyed));
    }
    made->async_seal(context.get_executor(), nonce, {}, data,
                     [&sealed](boost::system::error_code code, tag_type tag) {
                         ++sealed.calls;
                         sealed.code = code;
                         sealed.value = tag;
                     });
    made.reset();
    context.run();  // lint-run: the test's event loop
    BOOST_TEST_EQ(sealed.calls, 1);
    BOOST_TEST(!sealed.code);
    BOOST_TEST(data == expected);
    BOOST_TEST(sealed.value.has_value() && *sealed.value == *expected_tag);

    auto keyed = gcm_of<16>::from_key(key);
    if (!BOOST_TEST(keyed.has_value())) {
        return;
    }
    plain_completion opened;
    keyed->async_open(context.get_executor(), nonce, {}, data, *expected_tag,
                      [&opened](boost::system::error_code code) {
                          ++opened.calls;
                          opened.code = code;
                      });
    keyed = gcm_of<16>::from_key(key);
    context.restart();
    context.run();  // lint-run: the test's event loop
    BOOST_TEST_EQ(opened.calls, 1);
    BOOST_TEST(!opened.code);
    BOOST_TEST(data == message);
    keyed = boost::system::result<gcm_of<16>>(crypto::error::invalid_state);
    check_tables_empty();
}

/** A cancelled async_seal, for every cancellation type (the spec's scenario). */
void cancelled_seal() {
    auto const key = counting(32, 3);
    auto const nonce = counting(12, 6);
    auto const message = counting(48, 9);
    for (auto const type : {
             asio::cancellation_type::terminal,
             asio::cancellation_type::partial,
             asio::cancellation_type::total,
         }) {
        asio::io_context context;
        auto made = gcm256::from_key(key);
        if (!BOOST_TEST(made.has_value())) {
            return;
        }
        asio::cancellation_signal signal;
        auto data = message;
        completion<tag_type> aborted;
        made->async_seal(
            context.get_executor(), nonce, {}, data,
            asio::bind_cancellation_slot(signal.slot(),
                                         [&aborted](boost::system::error_code code, tag_type tag) {
                                             ++aborted.calls;
                                             aborted.code = code;
                                             aborted.value = tag;
                                         }));
        signal.emit(type);
        // The promise settles later: the loop runs until it has, so that its abandoned envelope
        // is dropped before the tables are read.
        browser::run_until(context, [] { return browser::nothing_in_flight(); });
        BOOST_TEST_EQ(aborted.calls, 1);
        BOOST_TEST(aborted.code == asio::error::operation_aborted);
        BOOST_TEST(aborted.value.has_value() && all_zero(bytes_of(*aborted.value)));
        BOOST_TEST(all_zero(data));
        made = boost::system::result<gcm256>(crypto::error::invalid_state);
        check_tables_empty();
    }
}

/** The key the plain export seals with, and what it saw. */
struct plain_export_state {
    std::optional<gcm256> keyed;
    std::vector<std::uint8_t> data;
    boost::system::error_code code;
    int calls_before = 0;
    int calls_after = 0;
    int called = 0;
};

plain_export_state& plain_export() {
    static plain_export_state state;
    return state;
}

}  // namespace

extern "C" {
/** A plain export, called from a JavaScript event while main waits in run: refused. */
EMSCRIPTEN_KEEPALIVE void seal_from_event() {
    auto& state = plain_export();
    ++state.called;
    state.calls_before = browser::calls();
    // An empty nonce: the suspension's refusal comes before the guard's.
    auto const sealed = state.keyed->seal({}, {}, state.data);
    state.code = sealed ? boost::system::error_code{} : sealed.error();
    state.calls_after = browser::calls();
}
}

namespace {

/** A seal in a plain export called from a JavaScript event: cannot_suspend, nothing touched. */
void refused_in_a_plain_export() {
    auto& state = plain_export();
    auto made = gcm256::from_key(counting(32, 5));
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    state.keyed.emplace(std::move(*made));
    state.data = counting(20, 1);
    auto const message = state.data;
    asio::io_context context;
    // clang-format off
    EM_ASM({ setTimeout(function() { Module['_seal_from_event'](); }, 0); });
    // clang-format on
    // main waits in run until the event has called the export.
    browser::run_until(context, [&state] { return state.called == 1; });
    BOOST_TEST_EQ(state.called, 1);
    BOOST_TEST(state.code == crypto::error::cannot_suspend);
    BOOST_TEST(state.data == message);
    BOOST_TEST_EQ(state.calls_after, state.calls_before);
    state.keyed.reset();
    check_tables_empty();
}

}  // namespace

int main() {
    bool const aes192_imported = browser::runtime_imports_aes192();
    // node's WebCrypto has 192-bit keys: there the AES-192 cases are held to pass.
    BOOST_TEST(!browser::on_node() || aes192_imported);
    four_forms(aes192_imported);
    browser::refuse_aes192(true);
    four_forms(false);
    browser::refuse_aes192(false);
    wycheproof(aes192_imported, false);
    wycheproof(aes192_imported, true);
    short_nonces_refused(aes192_imported);
    beside_bearssl();
    errors();
    aes192_at_from_key(aes192_imported);
    throwing_copy();
    inputs_zeroed();
    too_long_for_int();
    key_locked();
    spans_into_the_buffer();
    open_in_a_handler();
    destroyed_in_flight();
    cancelled_seal();
    refused_in_a_plain_export();
    check_tables_empty();
    return webcpp::test::exit_status(boost::report_errors());
}
