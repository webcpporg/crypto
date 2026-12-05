// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The coverage of webcpp::secure::timing_guard by the families every backend shares: each public
// function of the AES block cipher, gcm, ciphers::basic_chacha20_poly1305, ciphers::basic_chacha20
// and authenticators::poly1305, and the free crypto::from_key, secret_key_encryption::aead::seal,
// secret_key_encryption::aead::open, unauthenticated_encryption::apply_keystream,
// single_use_key_authentication::authenticate and single_use_key_authentication::verify that call
// theirs, and their asynchronous forms, called once with valid input and once with input refused
// before the backend is reached, must enter a guard and leave the thread's DIT as it found it. Each
// backend's timing_coverage_<backend>_test.cpp calls these on the algorithms it builds; a test
// includes support/timing_seam.hpp before any webcpp header, then this one. covered and uncovered
// count crypto's own guards, timing_entries (support/timing_seam.hpp), so that a guard of hash's or
// of secure's a call enters inside crypto's is not taken for crypto's.

#ifndef WEBCPP_TEST_CRYPTO_SUPPORT_TIMING_COVERAGE_HPP
#define WEBCPP_TEST_CRYPTO_SUPPORT_TIMING_COVERAGE_HPP

#include "timing_seam.hpp"

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/ciphers/aead.hpp>
#include <webcpp/crypto/ciphers/aes.hpp>
#include <webcpp/crypto/ciphers/gcm.hpp>
#include <webcpp/crypto/ciphers/stream_cipher.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/factories.hpp>
#include <webcpp/crypto/keypair.hpp>
#include <webcpp/crypto/single_use_key_authentication/authenticator.hpp>
#include <webcpp/secure/timing_guard.hpp>

#include <webcpp/asio/io_context.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string>
#include <type_traits>
#include <utility>

namespace webcpp::test {

/**
 * Runs `call` and reports an error when it entered no webcpp::secure::timing_guard of crypto's,
 * when the first guard it entered is not the one of `function` (support/timing_seam.hpp), or when
 * it left the thread's DIT other than it found it.
 *
 * @param name What the call is, `<family>::<function>[ how] on <backend>`, as an error names it.
 * @param function The function whose guard the call must enter first, `<scope>::<identifier>`,
 * where the name cannot say it (an alias of a class template, an operator, a constructor).
 * @param call The call, with its arguments bound.
 */
template <class Call>
void covered(std::string const& name, std::string const& function, Call&& call) {
    bool const before = webcpp::secure::dit_is_set();
    require_enters(name, function, std::forward<Call>(call));
    if (webcpp::secure::dit_is_set() != before) {
        std::string const message = name + " left DIT other than it found it";
        BOOST_ERROR(message.c_str());
    }
}

/**
 * `covered`, for a call whose name begins with the function whose guard it must enter first,
 * `<qualifiers>::<scope>::<identifier>`.
 *
 * @param name What the call is, `<family>::<function>[ how] on <backend>`, as an error names it.
 * @param call The call, with its arguments bound.
 */
template <class Call>
void covered(std::string const& name, Call&& call) {
    covered(name, name, std::forward<Call>(call));
}

/** A key of `Size` bytes whose bytes differ from one another. */
template <std::size_t Size>
std::array<std::uint8_t, Size> coverage_key() {
    std::array<std::uint8_t, Size> key{};
    for (std::size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<std::uint8_t>((i * 29) + 3);
    }
    return key;
}

/**
 * A signature type's functions, which call no backend and enter no guard: `from_bytes`, member
 * and free (`crypto::from_bytes<Signature>`), of its size and of one byte fewer, `bytes()`, and
 * `recovery_id()` where the type has it.
 *
 * @tparam Signature A curve's signature type, `curves::p256::ecdsa_signature` and the others.
 * @param type The type's name, `<curve>::<type>`.
 * @param backend The backend's name, which the test that calls this one covers.
 */
template <class Signature>
void cover_signature(std::string const& type, std::string const& backend) {
    auto const wire_bytes = coverage_key<Signature::size>();
    std::string const on = " on " + backend;
    uncovered(type + "::from_bytes" + on,
              [&] { BOOST_TEST(Signature::from_bytes(wire_bytes).has_value()); });
    uncovered(type + "::from_bytes of one byte fewer" + on, [&] {
        BOOST_TEST(
            Signature::from_bytes(std::span(wire_bytes).first(Signature::size - 1)).error() ==
            webcpp::crypto::error::invalid_signature);
    });
    uncovered("crypto::from_bytes of a " + type + on,
              [&] { BOOST_TEST(webcpp::crypto::from_bytes<Signature>(wire_bytes).has_value()); });
    uncovered("crypto::from_bytes of a short " + type + on, [&] {
        BOOST_TEST(
            webcpp::crypto::from_bytes<Signature>(std::span(wire_bytes).first(Signature::size - 1))
                .error() == webcpp::crypto::error::invalid_signature);
    });
    auto const made = Signature::from_bytes(wire_bytes);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    uncovered(type + "::bytes" + on, [&] { BOOST_TEST(made->bytes() == wire_bytes); });
    if constexpr (requires { made->recovery_id(); }) {
        uncovered(type + "::recovery_id" + on,
                  [&] { BOOST_TEST_EQ(made->recovery_id(), wire_bytes.back()); });
    }
}

/**
 * The AES block cipher's guarded functions: `from_key`, a key of the wrong size included, `encrypt`
 * and `decrypt`, a partial block included.
 *
 * @tparam Cipher `aes128<Backend>`, `aes192<Backend>` or `aes256<Backend>`.
 * @param family The cipher's name, `aes128`, `aes192` or `aes256`.
 * @param backend The backend's name.
 */
template <class Cipher>
void cover_aes(std::string const& family, std::string const& backend) {
    std::string const on = " on " + backend;
    auto const key = coverage_key<Cipher::key_size>();
    covered(family + "::from_key" + on, [&key] { BOOST_TEST(Cipher::from_key(key).has_value()); });
    covered(family + "::from_key with a short key" + on, [&key] {
        BOOST_TEST(Cipher::from_key(std::span(key).first(Cipher::key_size - 1)).error() ==
                   webcpp::crypto::error::invalid_key_size);
    });
    auto made = Cipher::from_key(key);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    std::array<std::uint8_t, 2 * Cipher::block_size> data{};
    covered(family + "::encrypt" + on, "basic_aes::encrypt",
            [&made, &data] { BOOST_TEST(made->encrypt(data).has_value()); });
    covered(family + "::decrypt" + on, "basic_aes::decrypt",
            [&made, &data] { BOOST_TEST(made->decrypt(data).has_value()); });
    covered(family + "::encrypt of a partial block" + on, "basic_aes::encrypt", [&made, &data] {
        BOOST_TEST(made->encrypt(std::span(data).first(1)).error() ==
                   webcpp::crypto::error::invalid_input_size);
    });
    covered(family + "::decrypt of a partial block" + on, "basic_aes::decrypt", [&made, &data] {
        BOOST_TEST(made->decrypt(std::span(data).first(1)).error() ==
                   webcpp::crypto::error::invalid_input_size);
    });
}

/**
 * The bytes gcm's coverage reads and writes: the IV, the additional data, the data, which a seal
 * turns into the ciphertext that the open reads, and the seal's tag.
 *
 * @tparam Gcm `gcm<aes128<Backend>>`, `gcm<aes192<Backend>>` or `gcm<aes256<Backend>>`.
 */
template <class Gcm>
struct gcm_coverage_message {
    /** An IV of the size gcm takes. */
    std::array<std::uint8_t, Gcm::nonce_size> nonce{};
    /** Four bytes of additional data. */
    std::array<std::uint8_t, 4> associated_data{1, 2, 3, 4};
    /** The data, sealed and opened in place. */
    std::array<std::uint8_t, 40> data{};
    /** The tag of the last seal. */
    Gcm::result_type tag{};
};

/**
 * gcm's one-shot `seal` and `open`, and the free `secret_key_encryption::aead::seal` and
 * `secret_key_encryption::aead::open` that call them, a nonce of no byte included.
 *
 * @tparam Gcm `gcm<aes128<Backend>>`, `gcm<aes192<Backend>>` or `gcm<aes256<Backend>>`.
 * @param made A keyed object, with no message in progress, as it is left.
 * @param message The bytes; `data` and `tag` are left sealed.
 * @param family The algorithm's name, `aes128_gcm` or `aes256_gcm`.
 * @param on ` on <backend>`, which ends each name.
 */
template <class Gcm>
void cover_gcm_one_shot(Gcm& made, gcm_coverage_message<Gcm>& message, std::string const& family,
                        std::string const& on) {
    covered(family + " secret_key_encryption::aead::seal" + on, "secret_key_encryption::aead::seal",
            [&] {
                auto const sealed = webcpp::crypto::secret_key_encryption::aead::seal(
                    made, message.nonce, message.associated_data, message.data);
                if (BOOST_TEST(sealed.has_value())) {
                    message.tag = *sealed;
                }
            });
    covered(family + " secret_key_encryption::aead::open" + on, "secret_key_encryption::aead::open",
            [&] {
                BOOST_TEST(webcpp::crypto::secret_key_encryption::aead::open(
                               made, message.nonce, message.associated_data, message.data,
                               std::span(message.tag.data(), message.tag.size()))
                               .has_value());
            });
    covered(family + " secret_key_encryption::aead::seal with an empty nonce" + on,
            "secret_key_encryption::aead::seal", [&] {
                BOOST_TEST(webcpp::crypto::secret_key_encryption::aead::seal(
                               made, {}, message.associated_data, message.data)
                               .error() == webcpp::crypto::error::invalid_nonce_size);
            });
    covered(family + " secret_key_encryption::aead::open with an empty nonce" + on,
            "secret_key_encryption::aead::open", [&] {
                BOOST_TEST(webcpp::crypto::secret_key_encryption::aead::open(
                               made, {}, message.associated_data, message.data,
                               std::span(message.tag.data(), message.tag.size()))
                               .error() == webcpp::crypto::error::invalid_nonce_size);
            });
    covered(family + "::seal" + on, "gcm::seal", [&] {
        auto const sealed = made.seal(message.nonce, message.associated_data, message.data);
        if (BOOST_TEST(sealed.has_value())) {
            message.tag = *sealed;
        }
    });
    covered(family + "::open" + on, "gcm::open", [&] {
        BOOST_TEST(made.open(message.nonce, message.associated_data, message.data,
                             std::span(message.tag.data(), message.tag.size()))
                       .has_value());
    });
    covered(family + "::seal with an empty nonce" + on, "gcm::seal", [&] {
        BOOST_TEST(made.seal({}, message.associated_data, message.data).error() ==
                   webcpp::crypto::error::invalid_nonce_size);
    });
    covered(family + "::open with an empty nonce" + on, "gcm::open", [&] {
        BOOST_TEST(made.open({}, message.associated_data, message.data,
                             std::span(message.tag.data(), message.tag.size()))
                       .error() == webcpp::crypto::error::invalid_nonce_size);
    });
}

/**
 * gcm's incremental `begin_seal`, `update` and `result`, each refused once too.
 *
 * @tparam Gcm `gcm<aes128<Backend>>`, `gcm<aes192<Backend>>` or `gcm<aes256<Backend>>`.
 * @param made A keyed object, with no message in progress, as it is left.
 * @param message The bytes; `data` is left holding the one-shot seal's ciphertext again.
 * @param family The algorithm's name, `aes128_gcm` or `aes256_gcm`.
 * @param on ` on <backend>`, which ends each name.
 */
template <class Gcm>
void cover_gcm_incremental_seal(Gcm& made, gcm_coverage_message<Gcm>& message,
                                std::string const& family, std::string const& on) {
    covered(family + "::begin_seal" + on, "gcm::begin_seal", [&] {
        BOOST_TEST(made.begin_seal(message.nonce, message.associated_data).has_value());
    });
    covered(family + "::update" + on, "gcm::update",
            [&] { BOOST_TEST(made.update(message.data).has_value()); });
    covered(family + "::result" + on, "gcm::result",
            [&] { BOOST_TEST(made.result().has_value()); });
    covered(family + "::begin_seal with an empty nonce" + on, "gcm::begin_seal", [&] {
        BOOST_TEST(made.begin_seal({}, message.associated_data).error() ==
                   webcpp::crypto::error::invalid_nonce_size);
    });
    covered(family + "::update without a message" + on, "gcm::update", [&] {
        BOOST_TEST(made.update(message.data).error() == webcpp::crypto::error::invalid_state);
    });
    covered(family + "::result without a message" + on, "gcm::result",
            [&] { BOOST_TEST(made.result().error() == webcpp::crypto::error::invalid_state); });
}

/**
 * gcm's incremental `begin_open`, `authenticate`, `verify`, `decrypt` and `end_open`, each
 * refused once too.
 *
 * @tparam Gcm `gcm<aes128<Backend>>`, `gcm<aes192<Backend>>` or `gcm<aes256<Backend>>`.
 * @param made A keyed object, with no message in progress, as it is left.
 * @param message The bytes: `data` the ciphertext of `tag`'s seal, which the open reads.
 * @param family The algorithm's name, `aes128_gcm` or `aes256_gcm`.
 * @param on ` on <backend>`, which ends each name.
 */
template <class Gcm>
void cover_gcm_incremental_open(Gcm& made, gcm_coverage_message<Gcm>& message,
                                std::string const& family, std::string const& on) {
    covered(family + "::begin_open" + on, "gcm::begin_open", [&] {
        BOOST_TEST(made.begin_open(message.nonce, message.associated_data).has_value());
    });
    covered(family + "::authenticate" + on, "gcm::authenticate",
            [&] { BOOST_TEST(made.authenticate(message.data).has_value()); });
    covered(family + "::verify" + on, "gcm::verify", [&] {
        BOOST_TEST(made.verify(std::span(message.tag.data(), message.tag.size())).has_value());
    });
    covered(family + "::decrypt" + on, "gcm::decrypt",
            [&] { BOOST_TEST(made.decrypt(message.data).has_value()); });
    covered(family + "::end_open" + on, "gcm::end_open",
            [&] { BOOST_TEST(made.end_open().has_value()); });
    covered(family + "::begin_open with an empty nonce" + on, "gcm::begin_open", [&] {
        BOOST_TEST(made.begin_open({}, message.associated_data).error() ==
                   webcpp::crypto::error::invalid_nonce_size);
    });
    covered(family + "::authenticate without a message" + on, "gcm::authenticate", [&] {
        BOOST_TEST(made.authenticate(message.data).error() == webcpp::crypto::error::invalid_state);
    });
    covered(family + "::verify without a message" + on, "gcm::verify", [&] {
        BOOST_TEST(made.verify(std::span(message.tag.data(), message.tag.size())).error() ==
                   webcpp::crypto::error::invalid_state);
    });
    covered(family + "::decrypt without a message" + on, "gcm::decrypt", [&] {
        BOOST_TEST(made.decrypt(message.data).error() == webcpp::crypto::error::invalid_state);
    });
    covered(family + "::end_open without a message" + on, "gcm::end_open",
            [&] { BOOST_TEST(made.end_open().error() == webcpp::crypto::error::invalid_state); });
}

/**
 * gcm's guarded functions on a message: `seal` and `open`, an IV of no byte included, the
 * incremental `begin_seal`, `update` and `result`, and the incremental `begin_open`,
 * `authenticate`, `verify`, `decrypt` and `end_open`, each refused once too.
 *
 * @tparam Gcm `gcm<aes128<Backend>>`, `gcm<aes192<Backend>>` or `gcm<aes256<Backend>>`.
 * @param made A keyed object, with no message in progress, as it is left.
 * @param family The algorithm's name, `aes128_gcm` or `aes256_gcm`.
 * @param on ` on <backend>`, which ends each name.
 */
template <class Gcm>
void cover_gcm_messages(Gcm& made, std::string const& family, std::string const& on) {
    gcm_coverage_message<Gcm> message;
    cover_gcm_one_shot(made, message, family, on);
    cover_gcm_incremental_seal(made, message, family, on);
    // data holds the ciphertext of the seal above again, which the incremental open reads.
    cover_gcm_incremental_open(made, message, family, on);
}

/**
 * gcm's move constructor and move assignment, which run the backend (ruling R3), of a keyed
 * object and of one in the middle of `begin_seal`, and the move constructor of one in the
 * middle of `begin_open`. Each check does the move alone, so that no other guarded function
 * raises the count.
 *
 * @tparam Gcm `gcm<aes128<Backend>>`, `gcm<aes192<Backend>>` or `gcm<aes256<Backend>>`.
 * @param family The algorithm's name, `aes128_gcm` or `aes256_gcm`.
 * @param on ` on <backend>`, which ends each name.
 */
template <class Gcm>
void cover_gcm_moves(std::string const& family, std::string const& on) {
    auto const key = coverage_key<Gcm::key_size>();
    std::array<std::uint8_t, Gcm::nonce_size> const nonce{};
    auto keyed = Gcm::from_key(key);
    auto other_keyed = Gcm::from_key(key);
    auto target = Gcm::from_key(key);
    auto in_message = Gcm::from_key(key);
    auto in_other_message = Gcm::from_key(key);
    auto in_open = Gcm::from_key(key);
    if (!BOOST_TEST(keyed.has_value()) || !BOOST_TEST(other_keyed.has_value()) ||
        !BOOST_TEST(target.has_value()) || !BOOST_TEST(in_message.has_value()) ||
        !BOOST_TEST(in_other_message.has_value()) || !BOOST_TEST(in_open.has_value()) ||
        !BOOST_TEST(in_message->begin_seal(nonce, {}).has_value()) ||
        !BOOST_TEST(in_other_message->begin_seal(nonce, {}).has_value()) ||
        !BOOST_TEST(in_open->begin_open(nonce, {}).has_value())) {
        return;
    }
    covered(family + "::gcm(gcm&&) of a keyed object" + on, "gcm::gcm",
            [&keyed] { [[maybe_unused]] Gcm const moved(std::move(*keyed)); });
    covered(family + "::operator=(gcm&&) of a keyed object" + on,
            "gcm::operator=", [&other_keyed, &target] { *target = std::move(*other_keyed); });
    covered(family + "::gcm(gcm&&) during begin_seal" + on, "gcm::gcm",
            [&in_message] { [[maybe_unused]] Gcm const moved(std::move(*in_message)); });
    covered(family + "::operator=(gcm&&) during begin_seal" + on, "gcm::operator=",
            [&in_other_message, &target] { *target = std::move(*in_other_message); });
    covered(family + "::gcm(gcm&&) during begin_open" + on, "gcm::gcm",
            [&in_open] { [[maybe_unused]] Gcm const moved(std::move(*in_open)); });
}

/**
 * gcm's guarded functions: `from_key` and the free `crypto::from_key`, a key of the wrong size
 * included; those on a message (`cover_gcm_messages`); and the moves (`cover_gcm_moves`).
 *
 * @tparam Gcm `gcm<aes128<Backend>>`, `gcm<aes192<Backend>>` or `gcm<aes256<Backend>>`.
 * @param family The algorithm's name, `aes128_gcm` or `aes256_gcm`.
 * @param backend The backend's name.
 */
template <class Gcm>
void cover_gcm(std::string const& family, std::string const& backend) {
    std::string const on = " on " + backend;
    auto const key = coverage_key<Gcm::key_size>();
    covered(family + "::from_key" + on, "gcm::from_key",
            [&key] { BOOST_TEST(Gcm::from_key(key).has_value()); });
    covered(family + "::from_key with a short key" + on, "gcm::from_key", [&key] {
        BOOST_TEST(Gcm::from_key(std::span(key).first(Gcm::key_size - 1)).error() ==
                   webcpp::crypto::error::invalid_key_size);
    });
    covered(family + " crypto::from_key" + on, "crypto::from_key",
            [&key] { BOOST_TEST(webcpp::crypto::from_key<Gcm>(key).has_value()); });
    covered(family + " crypto::from_key with a short key" + on, "crypto::from_key", [&key] {
        BOOST_TEST(webcpp::crypto::from_key<Gcm>(std::span(key).first(Gcm::key_size - 1)).error() ==
                   webcpp::crypto::error::invalid_key_size);
    });
    auto made = Gcm::from_key(key);
    if (BOOST_TEST(made.has_value())) {
        cover_gcm_messages(*made, family, on);
    }
    cover_gcm_moves<Gcm>(family, on);
}

/**
 * A completion handler of the `cover_async_*` functions that counts its completions and, given a
 * tag's address, keeps the tag. Not a lambda: a lambda in a template argument keeps
 * `names_function` from reading the guard's function (support/timing_seam.hpp).
 */
template <class Tag = void>
struct async_completion_counter {
    /** Counts the completion. */
    int* completions = nullptr;
    /** Where a seal's tag is kept, or null. */
    Tag* tag = nullptr;

    /** A completion with an error code alone. */
    void operator()(boost::system::error_code /*code*/) const { ++*completions; }

    /** A completion with a value, which is the tag of a seal or an object that is dropped. */
    template <class Value>
    void operator()(boost::system::error_code /*code*/, Value&& value) const {
        ++*completions;
        if constexpr (std::is_same_v<std::remove_cvref_t<Value>, Tag>) {
            if (tag != nullptr) {
                *tag = value;
            }
        }
    }
};

/**
 * gcm's asynchronous functions, `async_from_key`, `async_seal` and `async_open`, free and member,
 * each called with valid input and with input refused before the backend, an `io_context` run after
 * each call so that its completion is delivered. The first guard each enters is its own (the
 * member a free one calls, and the synchronous call the member makes, hold others, which run
 * after).
 *
 * @tparam Gcm `gcm<aes128<Backend>>`, `gcm<aes192<Backend>>` or `gcm<aes256<Backend>>`.
 * @param family The algorithm's name, `aes128_gcm` or `aes256_gcm`.
 * @param backend The backend's name.
 */
template <class Gcm>
void cover_async_gcm(std::string const& family, std::string const& backend) {
    namespace crypto = webcpp::crypto;
    std::string const on = " on " + backend;
    webcpp::asio::io_context context;
    auto const executor = context.get_executor();
    auto const key = coverage_key<Gcm::key_size>();
    int completions = 0;
    typename Gcm::result_type kept{};
    async_completion_counter<typename Gcm::result_type> const counted{.completions = &completions};
    async_completion_counter<typename Gcm::result_type> const keeping{
        .completions = &completions,
        .tag = &kept,
    };
    // Each call's completion is delivered before the next call.
    auto const deliver = [&context] {
        context.restart();
        context.run();  // lint-run: the test's event loop
    };
    covered(family + " crypto::async_from_key" + on, "crypto::async_from_key", [&] {
        crypto::async_from_key<Gcm>(executor, key, counted);
        deliver();
    });
    covered(
        family + " crypto::async_from_key with a short key" + on, "crypto::async_from_key", [&] {
            crypto::async_from_key<Gcm>(executor, std::span(key).first(Gcm::key_size - 1), counted);
            deliver();
        });
    covered(family + "::async_from_key" + on, "gcm::async_from_key", [&] {
        Gcm::async_from_key(executor, key, counted);
        deliver();
    });
    covered(family + "::async_from_key with a short key" + on, "gcm::async_from_key", [&] {
        Gcm::async_from_key(executor, std::span(key).first(Gcm::key_size - 1), counted);
        deliver();
    });
    auto made = Gcm::from_key(key);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    gcm_coverage_message<Gcm> message;
    covered(family + " secret_key_encryption::aead::async_seal" + on,
            "secret_key_encryption::aead::async_seal", [&] {
                crypto::secret_key_encryption::aead::async_seal(
                    executor, *made, message.nonce, message.associated_data, message.data, keeping);
                deliver();
            });
    covered(family + " secret_key_encryption::aead::async_open" + on,
            "secret_key_encryption::aead::async_open", [&] {
                crypto::secret_key_encryption::aead::async_open(
                    executor, *made, message.nonce, message.associated_data, message.data,
                    std::span(kept.data(), kept.size()), counted);
                deliver();
            });
    covered(family + "::async_seal with an empty nonce" + on,
            "secret_key_encryption::aead::async_seal", [&] {
                crypto::secret_key_encryption::aead::async_seal(
                    executor, *made, {}, message.associated_data, message.data, counted);
                deliver();
            });
    covered(family + "::async_open with an empty nonce" + on,
            "secret_key_encryption::aead::async_open", [&] {
                crypto::secret_key_encryption::aead::async_open(
                    executor, *made, {}, message.associated_data, message.data,
                    std::span(kept.data(), kept.size()), counted);
                deliver();
            });
    covered(family + "::async_seal, the member," + on, "gcm::async_seal", [&] {
        made->async_seal(executor, message.nonce, message.associated_data, message.data, keeping);
        deliver();
    });
    covered(family + "::async_open, the member," + on, "gcm::async_open", [&] {
        made->async_open(executor, message.nonce, message.associated_data, message.data,
                         std::span(kept.data(), kept.size()), counted);
        deliver();
    });
    covered(family + "::async_seal, the member, with an empty nonce" + on, "gcm::async_seal", [&] {
        made->async_seal(executor, {}, message.associated_data, message.data, counted);
        deliver();
    });
    covered(family + "::async_open, the member, with an empty nonce" + on, "gcm::async_open", [&] {
        made->async_open(executor, {}, message.associated_data, message.data,
                         std::span(kept.data(), kept.size()), counted);
        deliver();
    });
    BOOST_TEST_EQ(completions, 12);
}

/**
 * Ed25519's asynchronous functions, `async_from_secret`, `async_generate`, `async_sign` and
 * `async_verify` (both overloads, without and with the policy), free and member, each called with
 * valid input, with input refused before the backend (a seed of 31 bytes, a moved-from key pair)
 * and with a signature of zeros, which the backend refuses, an `io_context` run after each call so
 * that its completion is delivered.
 * The first guard each enters is its own (the member a free one calls, and the synchronous call
 * the member makes, hold others, which run after).
 *
 * @tparam Keypair `curves::ed25519::basic_keypair<Backend>`.
 * @param backend The backend's name.
 */
template <class Keypair>
void cover_async_ed25519(std::string const& backend) {
    namespace crypto = webcpp::crypto;
    using signature_type = crypto::curves::ed25519::signature;
    using backend_type = Keypair::backend_type;
    std::string const on = " on " + backend;
    webcpp::asio::io_context context;
    auto const executor = context.get_executor();
    auto const seed = coverage_key<Keypair::seed_size>();
    std::array<std::uint8_t, 3> const message{1, 2, 3};
    int completions = 0;
    signature_type kept{};
    signature_type const zero_signature{};
    async_completion_counter<signature_type> const counted{.completions = &completions};
    async_completion_counter<signature_type> const keeping{
        .completions = &completions,
        .tag = &kept,
    };
    // Each call's completion is delivered before the next call.
    auto const deliver = [&context] {
        context.restart();
        context.run();  // lint-run: the test's event loop
    };
    covered("ed25519 crypto::async_from_secret" + on, "crypto::async_from_secret", [&] {
        crypto::async_from_secret<Keypair>(executor, seed, counted);
        deliver();
    });
    covered("ed25519 crypto::async_from_secret with a short seed" + on, "crypto::async_from_secret",
            [&] {
                crypto::async_from_secret<Keypair>(
                    executor, std::span(seed).first(Keypair::seed_size - 1), counted);
                deliver();
            });
    covered("ed25519::async_generate" + on, "crypto::async_generate", [&] {
        crypto::async_generate<Keypair>(executor, counted);
        deliver();
    });
    covered("ed25519::basic_keypair::async_from_secret" + on, [&] {
        Keypair::async_from_secret(executor, seed, counted);
        deliver();
    });
    covered("ed25519::basic_keypair::async_from_secret with a short seed" + on, [&] {
        Keypair::async_from_secret(executor, std::span(seed).first(Keypair::seed_size - 1),
                                   counted);
        deliver();
    });
    covered("ed25519::basic_keypair::async_generate" + on, [&] {
        Keypair::async_generate(executor, counted);
        deliver();
    });
    auto made = Keypair::from_secret(seed);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    auto const public_key = made->public_key();
    if (!BOOST_TEST(public_key.has_value())) {
        return;
    }
    covered("ed25519::async_sign" + on, "crypto::async_sign", [&] {
        crypto::async_sign(executor, *made, crypto::signing_schemes::eddsa, message, keeping);
        deliver();
    });
    covered("ed25519::async_verify" + on, "crypto::async_verify", [&] {
        crypto::async_verify<backend_type>(executor, crypto::signing_schemes::eddsa,
                                           crypto::verification_policies::canonical, kept, message,
                                           *public_key, counted);
        deliver();
    });
    covered("ed25519::async_verify with a zero signature" + on, "crypto::async_verify", [&] {
        crypto::async_verify<backend_type>(executor, crypto::signing_schemes::eddsa,
                                           crypto::verification_policies::canonical, zero_signature,
                                           message, *public_key, counted);
        deliver();
    });
    covered("ed25519::basic_keypair::async_sign" + on, [&] {
        made->async_sign(executor, crypto::signing_schemes::eddsa, message, counted);
        deliver();
    });
    covered("ed25519::public_key::async_verify" + on, [&] {
        public_key->template async_verify<backend_type>(executor, crypto::signing_schemes::eddsa,
                                                        crypto::verification_policies::canonical,
                                                        kept, message, counted);
        deliver();
    });
    covered("ed25519::public_key::async_verify with a zero signature" + on, [&] {
        public_key->template async_verify<backend_type>(executor, crypto::signing_schemes::eddsa,
                                                        crypto::verification_policies::canonical,
                                                        zero_signature, message, counted);
        deliver();
    });
    [[maybe_unused]] Keypair const taken(std::move(*made));
    covered("ed25519::async_sign moved from" + on, "crypto::async_sign", [&] {
        // NOLINTNEXTLINE(bugprone-use-after-move): the moved-from key pair's refusal
        crypto::async_sign(executor, *made, crypto::signing_schemes::eddsa, message, counted);
        deliver();
    });
    covered("ed25519::basic_keypair::async_sign moved from" + on, [&] {
        // NOLINTNEXTLINE(bugprone-use-after-move): the moved-from key pair's refusal
        made->async_sign(executor, crypto::signing_schemes::eddsa, message, counted);
        deliver();
    });
    BOOST_TEST_EQ(completions, 14);
}

/**
 * X25519's asynchronous functions, `async_from_secret`, `async_generate` and `async_agree`, free
 * and member, each called with valid input and with input refused before the backend (a secret
 * key of 31 bytes, a moved-from key pair), an `io_context` run after each call so that its
 * completion is delivered. The first guard each enters is its own (the member a free one calls,
 * and the synchronous call the member makes, hold others, which run after).
 *
 * @tparam Keypair `curves::x25519::basic_keypair<Backend>`.
 * @param backend The backend's name.
 */
template <class Keypair>
void cover_async_x25519(std::string const& backend) {
    namespace crypto = webcpp::crypto;
    std::string const on = " on " + backend;
    webcpp::asio::io_context context;
    auto const executor = context.get_executor();
    auto const alice = coverage_key<Keypair::secret_key_size>();
    auto bob_secret = coverage_key<Keypair::secret_key_size>();
    bob_secret[0] ^= 0x42U;
    auto const short_key = std::span(alice).first(Keypair::secret_key_size - 1);
    int completions = 0;
    async_completion_counter<> const counted{.completions = &completions};
    // Each call's completion is delivered before the next call.
    auto const deliver = [&context] {
        context.restart();
        context.run();  // lint-run: the test's event loop
    };
    covered("x25519 crypto::async_from_secret" + on, "crypto::async_from_secret", [&] {
        crypto::async_from_secret<Keypair>(executor, alice, counted);
        deliver();
    });
    covered("x25519 crypto::async_from_secret with a short key" + on, "crypto::async_from_secret",
            [&] {
                crypto::async_from_secret<Keypair>(executor, short_key, counted);
                deliver();
            });
    covered("x25519 crypto::async_generate" + on, "crypto::async_generate", [&] {
        crypto::async_generate<Keypair>(executor, counted);
        deliver();
    });
    covered("x25519::basic_keypair::async_from_secret" + on, [&] {
        Keypair::async_from_secret(executor, alice, counted);
        deliver();
    });
    covered("x25519::basic_keypair::async_from_secret with a short key" + on, [&] {
        Keypair::async_from_secret(executor, short_key, counted);
        deliver();
    });
    covered("x25519::basic_keypair::async_generate" + on, [&] {
        Keypair::async_generate(executor, counted);
        deliver();
    });
    auto made = Keypair::from_secret(alice);
    auto const bob = Keypair::from_secret(bob_secret);
    if (!BOOST_TEST(made.has_value()) || !BOOST_TEST(bob.has_value())) {
        return;
    }
    auto const peer = bob->public_key();
    if (!BOOST_TEST(peer.has_value())) {
        return;
    }
    covered("x25519 crypto::async_agree" + on, "crypto::async_agree", [&] {
        crypto::async_agree(executor, *made, *peer, counted);
        deliver();
    });
    covered("x25519::basic_keypair::async_agree" + on, [&] {
        made->async_agree(executor, *peer, counted);
        deliver();
    });
    [[maybe_unused]] Keypair const taken(std::move(*made));
    covered("x25519 crypto::async_agree moved from" + on, "crypto::async_agree", [&] {
        // NOLINTNEXTLINE(bugprone-use-after-move): the moved-from key pair's refusal
        crypto::async_agree(executor, *made, *peer, counted);
        deliver();
    });
    covered("x25519::basic_keypair::async_agree moved from" + on, [&] {
        // NOLINTNEXTLINE(bugprone-use-after-move): the moved-from key pair's refusal
        made->async_agree(executor, *peer, counted);
        deliver();
    });
    BOOST_TEST_EQ(completions, 10);
}

/**
 * The free `crypto::from_key`, `secret_key_encryption::aead::seal` and
 * `secret_key_encryption::aead::open` over a `ciphers::basic_chacha20_poly1305`, each entering its
 * own guard before the member's, a key and a nonce of the wrong size included.
 *
 * @tparam Aead `basic_chacha20_poly1305<Family, Backend>`: ChaCha20-Poly1305 and its forms.
 * @param family The family's name, as the public alias spells it.
 * @param on ` on <backend>`, which ends each name.
 */
template <class Aead>
void cover_aead_free_forms(std::string const& family, std::string const& on) {
    auto const key = coverage_key<Aead::key_size>();
    covered(family + " crypto::from_key" + on, "crypto::from_key",
            [&key] { BOOST_TEST(webcpp::crypto::from_key<Aead>(key).has_value()); });
    covered(family + " crypto::from_key with a short key" + on, "crypto::from_key", [&key] {
        BOOST_TEST(
            webcpp::crypto::from_key<Aead>(std::span(key).first(Aead::key_size - 1)).error() ==
            webcpp::crypto::error::invalid_key_size);
    });
    auto made = Aead::from_key(key);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    std::array<std::uint8_t, Aead::nonce_size> const nonce{};
    std::array<std::uint8_t, 40> data{};
    typename Aead::result_type tag{};
    covered(family + " secret_key_encryption::aead::seal" + on, "secret_key_encryption::aead::seal",
            [&] {
                auto const sealed =
                    webcpp::crypto::secret_key_encryption::aead::seal(*made, nonce, {}, data);
                if (BOOST_TEST(sealed.has_value())) {
                    tag = *sealed;
                }
            });
    covered(family + " secret_key_encryption::aead::open" + on, "secret_key_encryption::aead::open",
            [&] {
                BOOST_TEST(webcpp::crypto::secret_key_encryption::aead::open(
                               *made, nonce, {}, data, std::span(tag.data(), tag.size()))
                               .has_value());
            });
    covered(family + " secret_key_encryption::aead::seal with a short nonce" + on,
            "secret_key_encryption::aead::seal", [&] {
                BOOST_TEST(webcpp::crypto::secret_key_encryption::aead::seal(
                               *made, std::span(nonce).first(Aead::nonce_size - 1), {}, data)
                               .error() == webcpp::crypto::error::invalid_nonce_size);
            });
    covered(family + " secret_key_encryption::aead::open with a short nonce" + on,
            "secret_key_encryption::aead::open", [&] {
                BOOST_TEST(webcpp::crypto::secret_key_encryption::aead::open(
                               *made, std::span(nonce).first(Aead::nonce_size - 1), {}, data,
                               std::span(tag.data(), tag.size()))
                               .error() == webcpp::crypto::error::invalid_nonce_size);
            });
}

/**
 * ciphers::basic_chacha20_poly1305's asynchronous functions (design D6): `crypto::async_from_key`
 * and the static `async_from_key`, a key of the wrong size included, and `async_seal` and
 * `async_open`, free (`secret_key_encryption::aead`) and member, a nonce of the wrong size
 * included, an `io_context` run after each call so that its completion is delivered. The first
 * guard each enters is its own.
 *
 * @tparam Aead `basic_chacha20_poly1305<Family, Backend>`: ChaCha20-Poly1305 and its forms.
 * @param family The family's name, as the public alias spells it.
 * @param on ` on <backend>`, which ends each name.
 */
template <class Aead>
void cover_async_aead(std::string const& family, std::string const& on) {
    namespace aead = webcpp::crypto::secret_key_encryption::aead;
    webcpp::asio::io_context context;
    auto const executor = context.get_executor();
    auto const key = coverage_key<Aead::key_size>();
    auto const short_key = std::span(key).first(Aead::key_size - 1);
    int completions = 0;
    typename Aead::result_type kept{};
    async_completion_counter<typename Aead::result_type> const counted{.completions = &completions};
    async_completion_counter<typename Aead::result_type> const keeping{
        .completions = &completions,
        .tag = &kept,
    };
    auto const deliver = [&context] {
        context.restart();
        context.run();  // lint-run: the test's event loop
    };
    covered(family + " crypto::async_from_key" + on, "crypto::async_from_key", [&] {
        webcpp::crypto::async_from_key<Aead>(executor, key, counted);
        deliver();
    });
    covered(family + " crypto::async_from_key with a short key" + on, "crypto::async_from_key",
            [&] {
                webcpp::crypto::async_from_key<Aead>(executor, short_key, counted);
                deliver();
            });
    covered(family + "::async_from_key" + on, "ciphers::basic_chacha20_poly1305::async_from_key",
            [&] {
                Aead::async_from_key(executor, key, counted);
                deliver();
            });
    covered(family + "::async_from_key with a short key" + on,
            "ciphers::basic_chacha20_poly1305::async_from_key", [&] {
                Aead::async_from_key(executor, short_key, counted);
                deliver();
            });
    auto made = Aead::from_key(key);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    std::array<std::uint8_t, Aead::nonce_size> const nonce{};
    auto const short_nonce = std::span(nonce).first(Aead::nonce_size - 1);
    std::array<std::uint8_t, 40> data{};
    auto const tag = [&kept] { return std::span<std::uint8_t const>(kept.data(), kept.size()); };
    covered(family + " secret_key_encryption::aead::async_seal" + on,
            "secret_key_encryption::aead::async_seal", [&] {
                aead::async_seal(executor, *made, nonce, {}, data, keeping);
                deliver();
            });
    covered(family + " secret_key_encryption::aead::async_open" + on,
            "secret_key_encryption::aead::async_open", [&] {
                aead::async_open(executor, *made, nonce, {}, data, tag(), counted);
                deliver();
            });
    covered(family + " secret_key_encryption::aead::async_seal with a short nonce" + on,
            "secret_key_encryption::aead::async_seal", [&] {
                aead::async_seal(executor, *made, short_nonce, {}, data, counted);
                deliver();
            });
    covered(family + " secret_key_encryption::aead::async_open with a short nonce" + on,
            "secret_key_encryption::aead::async_open", [&] {
                aead::async_open(executor, *made, short_nonce, {}, data, tag(), counted);
                deliver();
            });
    covered(family + "::async_seal" + on, "ciphers::basic_chacha20_poly1305::async_seal", [&] {
        made->async_seal(executor, nonce, {}, data, keeping);
        deliver();
    });
    covered(family + "::async_open" + on, "ciphers::basic_chacha20_poly1305::async_open", [&] {
        made->async_open(executor, nonce, {}, data, tag(), counted);
        deliver();
    });
    covered(family + "::async_seal with a short nonce" + on,
            "ciphers::basic_chacha20_poly1305::async_seal", [&] {
                made->async_seal(executor, short_nonce, {}, data, counted);
                deliver();
            });
    covered(family + "::async_open with a short nonce" + on,
            "ciphers::basic_chacha20_poly1305::async_open", [&] {
                made->async_open(executor, short_nonce, {}, data, tag(), counted);
                deliver();
            });
    BOOST_TEST_EQ(completions, 12);
}

/**
 * ciphers::basic_chacha20_poly1305's guarded functions: `from_key`, a key of the wrong size
 * included, `seal` and `open`, a nonce of the wrong size included, and the free forms that call
 * them (`cover_aead_free_forms`), and their asynchronous forms (`cover_async_aead`).
 *
 * @tparam Aead `basic_chacha20_poly1305<Family, Backend>`: ChaCha20-Poly1305 and its forms.
 * @param family The family's name, as the public alias spells it.
 * @param backend The backend's name.
 */
template <class Aead>
void cover_aead(std::string const& family, std::string const& backend) {
    std::string const on = " on " + backend;
    auto const key = coverage_key<Aead::key_size>();
    covered(family + "::from_key" + on, "ciphers::basic_chacha20_poly1305::from_key",
            [&key] { BOOST_TEST(Aead::from_key(key).has_value()); });
    covered(family + "::from_key with a short key" + on,
            "ciphers::basic_chacha20_poly1305::from_key", [&key] {
                BOOST_TEST(Aead::from_key(std::span(key).first(Aead::key_size - 1)).error() ==
                           webcpp::crypto::error::invalid_key_size);
            });
    auto made = Aead::from_key(key);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    std::array<std::uint8_t, Aead::nonce_size> const nonce{};
    std::array<std::uint8_t, 40> data{};
    typename Aead::result_type tag{};
    covered(family + "::seal" + on, "ciphers::basic_chacha20_poly1305::seal", [&] {
        auto const sealed = made->seal(nonce, {}, data);
        if (BOOST_TEST(sealed.has_value())) {
            tag = *sealed;
        }
    });
    covered(family + "::open" + on, "ciphers::basic_chacha20_poly1305::open", [&] {
        BOOST_TEST(made->open(nonce, {}, data, std::span(tag.data(), tag.size())).has_value());
    });
    covered(
        family + "::seal with a short nonce" + on, "ciphers::basic_chacha20_poly1305::seal", [&] {
            BOOST_TEST(made->seal(std::span(nonce).first(Aead::nonce_size - 1), {}, data).error() ==
                       webcpp::crypto::error::invalid_nonce_size);
        });
    covered(family + "::open with a short nonce" + on, "ciphers::basic_chacha20_poly1305::open",
            [&] {
                BOOST_TEST(made->open(std::span(nonce).first(Aead::nonce_size - 1), {}, data,
                                      std::span(tag.data(), tag.size()))
                               .error() == webcpp::crypto::error::invalid_nonce_size);
            });
    cover_aead_free_forms<Aead>(family, on);
    cover_async_aead<Aead>(family, on);
}

/**
 * A stream cipher's free forms (design D3): `crypto::from_key`, a key of the wrong size included,
 * and `unauthenticated_encryption::apply_keystream`, a nonce of the wrong size and an overflowing
 * counter included. The first guard each enters is its own.
 *
 * @tparam Cipher `basic_chacha20<Family, Backend>`.
 * @param family The family's name, as the public alias spells it.
 * @param on ` on <backend>`, which ends each name.
 */
template <class Cipher>
void cover_stream_cipher_free_forms(std::string const& family, std::string const& on) {
    namespace unauthenticated_encryption = webcpp::crypto::unauthenticated_encryption;
    auto const key = coverage_key<Cipher::key_size>();
    covered(family + " crypto::from_key" + on, "crypto::from_key",
            [&key] { BOOST_TEST(webcpp::crypto::from_key<Cipher>(key).has_value()); });
    covered(family + " crypto::from_key with a short key" + on, "crypto::from_key", [&key] {
        BOOST_TEST(
            webcpp::crypto::from_key<Cipher>(std::span(key).first(Cipher::key_size - 1)).error() ==
            webcpp::crypto::error::invalid_key_size);
    });
    auto made = Cipher::from_key(key);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    std::array<std::uint8_t, Cipher::nonce_size> const nonce{};
    std::array<std::uint8_t, 2 * Cipher::block_size> data{};
    auto const last = std::numeric_limits<typename Cipher::counter_type>::max();
    covered(family + " unauthenticated_encryption::apply_keystream" + on,
            "unauthenticated_encryption::apply_keystream", [&] {
                BOOST_TEST(
                    unauthenticated_encryption::apply_keystream(*made, nonce, data, 1).has_value());
            });
    covered(family + " unauthenticated_encryption::apply_keystream with a short nonce" + on,
            "unauthenticated_encryption::apply_keystream", [&] {
                BOOST_TEST(unauthenticated_encryption::apply_keystream(
                               *made, std::span(nonce).first(Cipher::nonce_size - 1), data, 1)
                               .error() == webcpp::crypto::error::invalid_nonce_size);
            });
    covered(family + " unauthenticated_encryption::apply_keystream past the counter's end" + on,
            "unauthenticated_encryption::apply_keystream", [&] {
                BOOST_TEST(
                    unauthenticated_encryption::apply_keystream(*made, nonce, data, last).error() ==
                    webcpp::crypto::error::counter_overflow);
            });
}

/**
 * A stream cipher's asynchronous functions, `crypto::async_from_key` and the static
 * `async_from_key`, a key of the wrong size included, and `async_apply_keystream`, free and
 * member, a nonce of the wrong size and an overflowing counter included, an `io_context` run after
 * each call so that its completion is delivered. The first guard each enters is its own.
 *
 * @tparam Cipher `basic_chacha20<Family, Backend>`.
 * @param family The family's name, as the public alias spells it.
 * @param on ` on <backend>`, which ends each name.
 */
template <class Cipher>
void cover_async_stream_cipher(std::string const& family, std::string const& on) {
    namespace unauthenticated_encryption = webcpp::crypto::unauthenticated_encryption;
    webcpp::asio::io_context context;
    auto const executor = context.get_executor();
    auto const key = coverage_key<Cipher::key_size>();
    auto const short_key = std::span(key).first(Cipher::key_size - 1);
    int completions = 0;
    async_completion_counter<> const counted{.completions = &completions};
    auto const deliver = [&context] {
        context.restart();
        context.run();  // lint-run: the test's event loop
    };
    covered(family + " crypto::async_from_key" + on, "crypto::async_from_key", [&] {
        webcpp::crypto::async_from_key<Cipher>(executor, key, counted);
        deliver();
    });
    covered(family + " crypto::async_from_key with a short key" + on, "crypto::async_from_key",
            [&] {
                webcpp::crypto::async_from_key<Cipher>(executor, short_key, counted);
                deliver();
            });
    covered(family + "::async_from_key" + on, "ciphers::basic_chacha20::async_from_key", [&] {
        Cipher::async_from_key(executor, key, counted);
        deliver();
    });
    covered(family + "::async_from_key with a short key" + on,
            "ciphers::basic_chacha20::async_from_key", [&] {
                Cipher::async_from_key(executor, short_key, counted);
                deliver();
            });
    auto made = Cipher::from_key(key);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    std::array<std::uint8_t, Cipher::nonce_size> const nonce{};
    auto const short_nonce = std::span(nonce).first(Cipher::nonce_size - 1);
    std::array<std::uint8_t, 2 * Cipher::block_size> data{};
    auto const last = std::numeric_limits<typename Cipher::counter_type>::max();
    covered(family + " unauthenticated_encryption::async_apply_keystream" + on,
            "unauthenticated_encryption::async_apply_keystream", [&] {
                unauthenticated_encryption::async_apply_keystream(executor, *made, nonce, data, 1,
                                                                  counted);
                deliver();
            });
    covered(family + " unauthenticated_encryption::async_apply_keystream with a short nonce" + on,
            "unauthenticated_encryption::async_apply_keystream", [&] {
                unauthenticated_encryption::async_apply_keystream(executor, *made, short_nonce,
                                                                  data, 1, counted);
                deliver();
            });
    covered(
        family + " unauthenticated_encryption::async_apply_keystream past the counter's end" + on,
        "unauthenticated_encryption::async_apply_keystream", [&] {
            unauthenticated_encryption::async_apply_keystream(executor, *made, nonce, data, last,
                                                              counted);
            deliver();
        });
    covered(family + "::async_apply_keystream" + on,
            "ciphers::basic_chacha20::async_apply_keystream", [&] {
                made->async_apply_keystream(executor, nonce, data, 1, counted);
                deliver();
            });
    covered(family + "::async_apply_keystream with a short nonce" + on,
            "ciphers::basic_chacha20::async_apply_keystream", [&] {
                made->async_apply_keystream(executor, short_nonce, data, 1, counted);
                deliver();
            });
    covered(family + "::async_apply_keystream past the counter's end" + on,
            "ciphers::basic_chacha20::async_apply_keystream", [&] {
                made->async_apply_keystream(executor, nonce, data, last, counted);
                deliver();
            });
    BOOST_TEST_EQ(completions, 10);
}

/**
 * Every function of a stream cipher (design D9): the static `from_key`, a key of the wrong size
 * included, and the member `apply_keystream`, a nonce of the wrong size and an overflowing
 * counter included; then the free forms that call them (`cover_stream_cipher_free_forms`), and
 * their asynchronous forms (`cover_async_stream_cipher`).
 *
 * @tparam Cipher `basic_chacha20<Family, Backend>`: ChaCha20.
 * @param family The family's name, as the public alias spells it.
 * @param backend The backend's name.
 */
template <class Cipher>
void cover_stream_cipher(std::string const& family, std::string const& backend) {
    std::string const on = " on " + backend;
    auto const key = coverage_key<Cipher::key_size>();
    covered(family + "::from_key" + on, "ciphers::basic_chacha20::from_key",
            [&key] { BOOST_TEST(Cipher::from_key(key).has_value()); });
    covered(family + "::from_key with a short key" + on, "ciphers::basic_chacha20::from_key",
            [&key] {
                BOOST_TEST(Cipher::from_key(std::span(key).first(Cipher::key_size - 1)).error() ==
                           webcpp::crypto::error::invalid_key_size);
            });
    auto made = Cipher::from_key(key);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    std::array<std::uint8_t, Cipher::nonce_size> const nonce{};
    std::array<std::uint8_t, 2 * Cipher::block_size> data{};
    auto const last = std::numeric_limits<typename Cipher::counter_type>::max();
    covered(family + "::apply_keystream" + on, "ciphers::basic_chacha20::apply_keystream",
            [&] { BOOST_TEST(made->apply_keystream(nonce, data, 1).has_value()); });
    covered(family + "::apply_keystream with a short nonce" + on,
            "ciphers::basic_chacha20::apply_keystream", [&] {
                BOOST_TEST(
                    made->apply_keystream(std::span(nonce).first(Cipher::nonce_size - 1), data, 1)
                        .error() == webcpp::crypto::error::invalid_nonce_size);
            });
    covered(family + "::apply_keystream past the counter's end" + on,
            "ciphers::basic_chacha20::apply_keystream", [&] {
                BOOST_TEST(made->apply_keystream(nonce, data, last).error() ==
                           webcpp::crypto::error::counter_overflow);
            });
    cover_stream_cipher_free_forms<Cipher>(family, on);
    cover_async_stream_cipher<Cipher>(family, on);
}

/**
 * A single-use key authenticator's asynchronous functions, the static `async_authenticate`, a key
 * of the wrong size included, and the static `async_verify`, with a matching and a mismatching tag
 * and a tag of the wrong size; then the free forms
 * `single_use_key_authentication::async_authenticate` and `async_verify` that call them, the same
 * calls; an `io_context` run after each call so that its completion is delivered. The first guard
 * each enters is its own.
 *
 * @tparam Authenticator `authenticators::poly1305<Backend>`.
 * @param family The family's name, as the public alias spells it.
 * @param on ` on <backend>`, which ends each name.
 */
template <class Authenticator>
void cover_async_single_use_key_authenticator(std::string const& family, std::string const& on) {
    namespace single_use_key_authentication = webcpp::crypto::single_use_key_authentication;
    webcpp::asio::io_context context;
    auto const executor = context.get_executor();
    auto const key = coverage_key<Authenticator::key_size>();
    auto const short_key = std::span(key).first(Authenticator::key_size - 1);
    std::array<std::uint8_t, 100> message{};
    message.fill(0x2d);
    auto const made = Authenticator::authenticate(key, message);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    auto const tag = *made;
    auto mismatching = tag;
    mismatching.data()[0] ^= 1U;
    auto const short_tag = std::span(tag.data(), Authenticator::tag_size - 1);
    int completions = 0;
    async_completion_counter<> const counted{.completions = &completions};
    auto const deliver = [&context] {
        context.restart();
        context.run();  // lint-run: the test's event loop
    };
    std::string const member = "authenticators::" + family;
    covered(family + "::async_authenticate" + on, member + "::async_authenticate", [&] {
        Authenticator::async_authenticate(executor, key, message, counted);
        deliver();
    });
    covered(family + "::async_authenticate with a short key" + on, member + "::async_authenticate",
            [&] {
                Authenticator::async_authenticate(executor, short_key, message, counted);
                deliver();
            });
    covered(family + "::async_verify with a matching tag" + on, member + "::async_verify", [&] {
        Authenticator::async_verify(executor, key, message, tag, counted);
        deliver();
    });
    covered(family + "::async_verify with a mismatching tag" + on, member + "::async_verify", [&] {
        Authenticator::async_verify(executor, key, message, mismatching, counted);
        deliver();
    });
    covered(family + "::async_verify with a short tag" + on, member + "::async_verify", [&] {
        Authenticator::async_verify(executor, key, message, short_tag, counted);
        deliver();
    });
    std::string const free = "single_use_key_authentication::";
    covered(family + " " + free + "async_authenticate" + on, free + "async_authenticate", [&] {
        single_use_key_authentication::async_authenticate<Authenticator>(executor, key, message,
                                                                         counted);
        deliver();
    });
    covered(family + " " + free + "async_authenticate with a short key" + on,
            free + "async_authenticate", [&] {
                single_use_key_authentication::async_authenticate<Authenticator>(
                    executor, short_key, message, counted);
                deliver();
            });
    covered(family + " " + free + "async_verify with a matching tag" + on, free + "async_verify",
            [&] {
                single_use_key_authentication::async_verify<Authenticator>(executor, key, message,
                                                                           tag, counted);
                deliver();
            });
    covered(family + " " + free + "async_verify with a mismatching tag" + on, free + "async_verify",
            [&] {
                single_use_key_authentication::async_verify<Authenticator>(executor, key, message,
                                                                           mismatching, counted);
                deliver();
            });
    covered(family + " " + free + "async_verify with a short tag" + on, free + "async_verify", [&] {
        single_use_key_authentication::async_verify<Authenticator>(executor, key, message,
                                                                   short_tag, counted);
        deliver();
    });
    BOOST_TEST_EQ(completions, 10);
}

/**
 * Every function of a single-use key authenticator (design D16): the static `authenticate`, a key
 * of the wrong size included, and the static `verify`, with a matching and a mismatching tag and a
 * tag of the wrong size; then the free forms `single_use_key_authentication::authenticate` and
 * `verify` that call them, the same calls; then their asynchronous forms
 * (`cover_async_single_use_key_authenticator`). The first guard each enters is its own.
 *
 * @tparam Authenticator `authenticators::poly1305<Backend>`.
 * @param family The family's name, as the public alias spells it.
 * @param backend The backend's name.
 */
template <class Authenticator>
void cover_single_use_key_authenticator(std::string const& family, std::string const& backend) {
    namespace single_use_key_authentication = webcpp::crypto::single_use_key_authentication;
    std::string const on = " on " + backend;
    auto const key = coverage_key<Authenticator::key_size>();
    auto const short_key = std::span(key).first(Authenticator::key_size - 1);
    std::array<std::uint8_t, 100> message{};
    message.fill(0x2d);
    auto const made = Authenticator::authenticate(key, message);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    auto const tag = *made;
    auto mismatching = tag;
    mismatching.data()[0] ^= 1U;
    auto const short_tag = std::span(tag.data(), Authenticator::tag_size - 1);
    std::string const member = "authenticators::" + family;
    covered(family + "::authenticate" + on, member + "::authenticate",
            [&] { BOOST_TEST(Authenticator::authenticate(key, message).has_value()); });
    covered(family + "::authenticate with a short key" + on, member + "::authenticate", [&] {
        BOOST_TEST(Authenticator::authenticate(short_key, message).error() ==
                   webcpp::crypto::error::invalid_key_size);
    });
    covered(family + "::verify with a matching tag" + on, member + "::verify",
            [&] { BOOST_TEST(Authenticator::verify(key, message, tag).has_value()); });
    covered(family + "::verify with a mismatching tag" + on, member + "::verify", [&] {
        BOOST_TEST(Authenticator::verify(key, message, mismatching).error() ==
                   webcpp::crypto::error::authentication_failed);
    });
    covered(family + "::verify with a short tag" + on, member + "::verify", [&] {
        BOOST_TEST(Authenticator::verify(key, message, short_tag).error() ==
                   webcpp::crypto::error::invalid_tag_size);
    });
    covered(family + " single_use_key_authentication::authenticate" + on,
            "single_use_key_authentication::authenticate", [&] {
                BOOST_TEST(single_use_key_authentication::authenticate<Authenticator>(key, message)
                               .has_value());
            });
    covered(family + " single_use_key_authentication::authenticate with a short key" + on,
            "single_use_key_authentication::authenticate", [&] {
                BOOST_TEST(
                    single_use_key_authentication::authenticate<Authenticator>(short_key, message)
                        .error() == webcpp::crypto::error::invalid_key_size);
            });
    covered(family + " single_use_key_authentication::verify with a matching tag" + on,
            "single_use_key_authentication::verify", [&] {
                BOOST_TEST(single_use_key_authentication::verify<Authenticator>(key, message, tag)
                               .has_value());
            });
    covered(family + " single_use_key_authentication::verify with a mismatching tag" + on,
            "single_use_key_authentication::verify", [&] {
                BOOST_TEST(
                    single_use_key_authentication::verify<Authenticator>(key, message, mismatching)
                        .error() == webcpp::crypto::error::authentication_failed);
            });
    covered(
        family + " single_use_key_authentication::verify with a short tag" + on,
        "single_use_key_authentication::verify", [&] {
            BOOST_TEST(single_use_key_authentication::verify<Authenticator>(key, message, short_tag)
                           .error() == webcpp::crypto::error::invalid_tag_size);
        });
    cover_async_single_use_key_authenticator<Authenticator>(family, on);
}

}  // namespace webcpp::test

#endif  // WEBCPP_TEST_CRYPTO_SUPPORT_TIMING_COVERAGE_HPP
