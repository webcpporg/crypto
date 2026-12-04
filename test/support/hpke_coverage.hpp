// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The timing coverage of HPKE's public functions on a suite's backends (design D10, B6): each
// enters its own webcpp::secure::timing_guard first and leaves the thread's DIT as it found it,
// with valid input and with input refused before the backend: the suite's begin_sending and
// begin_receiving in every mode, seal and open in every mode, derive_from_seed (the suite's and
// the key encapsulation's), the contexts' seal, open and both export_secret forms, the free forms
// of hpke, and the asynchronous forms, member and free. A program that includes it includes
// support/timing_seam.hpp before any webcpp header, then support/timing_coverage.hpp.

#ifndef WEBCPP_TEST_CRYPTO_SUPPORT_HPKE_COVERAGE_HPP
#define WEBCPP_TEST_CRYPTO_SUPPORT_HPKE_COVERAGE_HPP

#include "timing_coverage.hpp"

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>

#include <webcpp/asio/io_context.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace webcpp::test {

/**
 * A completion handler that counts its calls: a class, never a lambda, whose name in a function's
 * template arguments would hide the function from `names_function`.
 */
struct hpke_completion_counter {
    /** The count, incremented by each completion. */
    int* completions = nullptr;

    /** Counts a completion, whatever its arguments. */
    template <class... Arguments>
    void operator()(Arguments&&... /*arguments*/) const {
        ++*completions;
    }
};

/**
 * The inputs and buffers every HPKE check of a suite shares.
 *
 * @tparam Suite The suite.
 */
template <class Suite>
struct hpke_coverage_data {
    /** The recipient's seed. */
    std::array<std::uint8_t, 32> recipient_seed{1};
    /** The sender's seed. */
    std::array<std::uint8_t, 32> sender_seed{2};
    /** A seed one byte short. */
    std::span<std::uint8_t const> short_seed = std::span(recipient_seed).first(31);
    /** The application info. */
    std::vector<std::uint8_t> info{'i', 'n', 'f', 'o'};
    /** The pre-shared key. */
    std::vector<std::uint8_t> psk_key = std::vector<std::uint8_t>(32, 0x42);
    /** Its id. */
    std::vector<std::uint8_t> psk_id{'i', 'd'};
    /** Both. */
    webcpp::crypto::public_key_encryption::hpke::pre_shared_key pre_shared_key{
        .key = psk_key,
        .id = psk_id,
    };
    /** A key one byte short. */
    webcpp::crypto::public_key_encryption::hpke::pre_shared_key short_psk{
        .key = std::span(psk_key).first(31),
        .id = psk_id,
    };
    /** The message. */
    std::vector<std::uint8_t> plaintext{'p', 't'};
    /** Its ciphertext. */
    std::vector<std::uint8_t> ciphertext =
        std::vector<std::uint8_t>(plaintext.size() + Suite::tag_size);
    /** The message opened. */
    std::vector<std::uint8_t> opened = std::vector<std::uint8_t>(plaintext.size());
    /** An export. */
    std::array<std::uint8_t, 32> exported{};
};

/**
 * `derive_from_seed`: the suite's, the key encapsulation's and the free form.
 *
 * @tparam Suite The suite.
 * @param data The shared inputs and buffers.
 * @param on ` on <backend>`, which ends each name.
 */
template <class Suite>
void cover_hpke_keys(hpke_coverage_data<Suite>& data, std::string const& on) {
    namespace hpke = webcpp::crypto::public_key_encryption::hpke;
    using kem = Suite::key_encapsulation_type;
    covered("hpke derive_from_seed" + on, "suite::derive_from_seed",
            [&] { BOOST_TEST(Suite::derive_from_seed(data.recipient_seed).has_value()); });
    covered("hpke derive_from_seed of a short seed" + on, "suite::derive_from_seed", [&] {
        BOOST_TEST(Suite::derive_from_seed(data.short_seed).error() ==
                   webcpp::crypto::error::invalid_input_size);
    });
    std::string const kem_name = kem::id == 0x0020 ? "x25519_hkdf_sha256" : "p256_hkdf_sha256";
    covered("hpke key encapsulation's derive_from_seed" + on, kem_name + "::derive_from_seed", [&] {
        BOOST_TEST(
            kem::template derive_from_seed<typename Suite::recipient_keypair_type::backend_type>(
                data.recipient_seed)
                .has_value());
    });
    covered("hpke::derive_from_seed" + on, "hpke::derive_from_seed",
            [&] { BOOST_TEST(hpke::derive_from_seed<Suite>(data.recipient_seed).has_value()); });
}

/**
 * `begin_receiving` in every mode, and its free form.
 *
 * @tparam Suite The suite.
 * @param data The shared inputs and buffers.
 * @param recipient The recipient's key pair.
 * @param sender_keypair The sender's key pair.
 * @param sender_public_key The sender's public key.
 * @param on ` on <backend>`, which ends each name.
 */
template <class Suite>
void cover_hpke_receiving(hpke_coverage_data<Suite>& data,
                          typename Suite::recipient_keypair_type const& recipient,
                          typename Suite::sender_keypair_type const& sender_keypair,
                          typename Suite::public_key_type const& sender_public_key,
                          std::string const& on) {
    namespace hpke = webcpp::crypto::public_key_encryption::hpke;
    auto const recipient_public_key = recipient.public_key();
    if (!BOOST_TEST(recipient_public_key.has_value())) {
        return;
    }
    auto const sender =
        Suite::begin_sending(*recipient_public_key, data.info, data.pre_shared_key, sender_keypair);
    if (!BOOST_TEST(sender.has_value())) {
        return;
    }
    auto const encapsulated_key = sender->encapsulated_key();
    covered("hpke begin_receiving, base" + on, "suite::begin_receiving", [&] {
        BOOST_TEST(Suite::begin_receiving(encapsulated_key, recipient, data.info).has_value());
    });
    covered("hpke begin_receiving, psk" + on, "suite::begin_receiving", [&] {
        BOOST_TEST(
            Suite::begin_receiving(encapsulated_key, recipient, data.info, data.pre_shared_key)
                .has_value());
    });
    covered("hpke begin_receiving, auth" + on, "suite::begin_receiving", [&] {
        BOOST_TEST(Suite::begin_receiving(encapsulated_key, recipient, data.info, sender_public_key)
                       .has_value());
    });
    covered("hpke begin_receiving, auth_psk" + on, "suite::begin_receiving", [&] {
        BOOST_TEST(Suite::begin_receiving(encapsulated_key, recipient, data.info,
                                          data.pre_shared_key, sender_public_key)
                       .has_value());
    });
    covered("hpke begin_receiving with a short pre-shared key" + on, "suite::begin_receiving", [&] {
        BOOST_TEST(Suite::begin_receiving(encapsulated_key, recipient, data.info, data.short_psk)
                       .error() == webcpp::crypto::error::invalid_key_size);
    });
    covered("hpke::begin_receiving" + on, "hpke::begin_receiving", [&] {
        BOOST_TEST(
            hpke::begin_receiving<Suite>(encapsulated_key, recipient, data.info).has_value());
    });
}

/**
 * `begin_sending` in every mode and its free form, then `begin_receiving`'s.
 *
 * @tparam Suite The suite.
 * @param data The shared inputs and buffers.
 * @param recipient The recipient's key pair.
 * @param sender_keypair The sender's key pair.
 * @param recipient_public_key Its public key.
 * @param sender_public_key The sender's public key.
 * @param on ` on <backend>`, which ends each name.
 */
template <class Suite>
void cover_hpke_setups(hpke_coverage_data<Suite>& data,
                       typename Suite::recipient_keypair_type const& recipient,
                       typename Suite::sender_keypair_type const& sender_keypair,
                       typename Suite::public_key_type const& recipient_public_key,
                       typename Suite::public_key_type const& sender_public_key,
                       std::string const& on) {
    namespace hpke = webcpp::crypto::public_key_encryption::hpke;
    covered("hpke begin_sending, base" + on, "suite::begin_sending",
            [&] { BOOST_TEST(Suite::begin_sending(recipient_public_key, data.info).has_value()); });
    covered("hpke begin_sending, psk" + on, "suite::begin_sending", [&] {
        BOOST_TEST(
            Suite::begin_sending(recipient_public_key, data.info, data.pre_shared_key).has_value());
    });
    covered("hpke begin_sending, auth" + on, "suite::begin_sending", [&] {
        BOOST_TEST(
            Suite::begin_sending(recipient_public_key, data.info, sender_keypair).has_value());
    });
    covered("hpke begin_sending, auth_psk" + on, "suite::begin_sending", [&] {
        BOOST_TEST(Suite::begin_sending(recipient_public_key, data.info, data.pre_shared_key,
                                        sender_keypair)
                       .has_value());
    });
    covered("hpke begin_sending with a short pre-shared key" + on, "suite::begin_sending", [&] {
        BOOST_TEST(Suite::begin_sending(recipient_public_key, data.info, data.short_psk).error() ==
                   webcpp::crypto::error::invalid_key_size);
    });
    covered("hpke::begin_sending" + on, "hpke::begin_sending", [&] {
        BOOST_TEST(hpke::begin_sending<Suite>(recipient_public_key, data.info).has_value());
    });
    cover_hpke_receiving<Suite>(data, recipient, sender_keypair, sender_public_key, on);
}

/**
 * The contexts' `seal`, `open` and `export_secret`, and their free forms.
 *
 * @tparam Suite The suite.
 * @param data The shared inputs and buffers.
 * @param sender A sender's context.
 * @param receiver Its recipient's context.
 * @param on ` on <backend>`, which ends each name.
 */
template <class Suite>
void cover_hpke_contexts(hpke_coverage_data<Suite>& data,
                         typename Suite::sender_context_type& sender,
                         typename Suite::recipient_context_type& receiver, std::string const& on) {
    namespace hpke = webcpp::crypto::public_key_encryption::hpke;
    covered("hpke sender_context::seal" + on, "sender_context::seal", [&] {
        BOOST_TEST(sender.seal(data.info, data.plaintext, data.ciphertext).has_value());
    });
    covered("hpke recipient_context::open" + on, "recipient_context::open", [&] {
        BOOST_TEST(receiver.open(data.info, data.ciphertext, data.opened).has_value());
    });
    covered("hpke sender_context::seal into a short output" + on, "sender_context::seal", [&] {
        BOOST_TEST(
            sender.seal(data.info, data.plaintext, std::span(data.ciphertext).first(1)).error() ==
            webcpp::crypto::error::invalid_input_size);
    });
    covered(
        "hpke recipient_context::open of a short data.ciphertext" + on, "recipient_context::open",
        [&] {
            BOOST_TEST(receiver.open(data.info, std::span(data.ciphertext).first(1), data.opened)
                           .error() == webcpp::crypto::error::invalid_input_size);
        });
    covered("hpke::seal of a context" + on, "hpke::seal", [&] {
        BOOST_TEST(hpke::seal(sender, data.info, data.plaintext, data.ciphertext).has_value());
    });
    covered("hpke::open of a context" + on, "hpke::open", [&] {
        BOOST_TEST(hpke::open(receiver, data.info, data.ciphertext, data.opened).has_value());
    });
    covered("hpke sender_context::export_secret<32>" + on, "sender_context::export_secret",
            [&] { BOOST_TEST(sender.template export_secret<32>(data.info).has_value()); });
    covered("hpke recipient_context::export_secret<32>" + on, "recipient_context::export_secret",
            [&] { BOOST_TEST(receiver.template export_secret<32>(data.info).has_value()); });
    covered("hpke sender_context::export_secret into a span" + on, "sender_context::export_secret",
            [&] { BOOST_TEST(sender.export_secret(data.info, data.exported).has_value()); });
    covered("hpke recipient_context::export_secret into an empty span" + on,
            "recipient_context::export_secret", [&] {
                BOOST_TEST(receiver.export_secret(data.info, std::span<std::uint8_t>{}).error() ==
                           webcpp::crypto::error::invalid_input_size);
            });
    covered("hpke::export_secret<32>" + on, "hpke::export_secret",
            [&] { BOOST_TEST(hpke::export_secret<32>(sender, data.info).has_value()); });
    covered("hpke::export_secret into a span" + on, "hpke::export_secret", [&] {
        BOOST_TEST(hpke::export_secret(receiver, data.info, data.exported).has_value());
    });
}

/**
 * The single-shot `seal` and `open` in every mode, and their free forms.
 *
 * @tparam Suite The suite.
 * @param data The shared inputs and buffers.
 * @param recipient The recipient's key pair.
 * @param sender_keypair The sender's key pair.
 * @param recipient_public_key Its public key.
 * @param sender_public_key The sender's public key.
 * @param encapsulated_key An auth_psk sender's encapsulated key.
 * @param on ` on <backend>`, which ends each name.
 */
template <class Suite>
void cover_hpke_single_shot(hpke_coverage_data<Suite>& data,
                            typename Suite::recipient_keypair_type const& recipient,
                            typename Suite::sender_keypair_type const& sender_keypair,
                            typename Suite::public_key_type const& recipient_public_key,
                            typename Suite::public_key_type const& sender_public_key,
                            typename Suite::encapsulated_key_type const& encapsulated_key,
                            std::string const& on) {
    namespace hpke = webcpp::crypto::public_key_encryption::hpke;
    auto sealed_key = encapsulated_key;
    covered("hpke seal, base" + on, "suite::seal", [&] {
        auto const sealed = Suite::seal(recipient_public_key, data.info, data.info, data.plaintext,
                                        data.ciphertext);
        if (BOOST_TEST(sealed.has_value())) {
            sealed_key = *sealed;
        }
    });
    covered("hpke open, base" + on, "suite::open", [&] {
        BOOST_TEST(
            Suite::open(sealed_key, recipient, data.info, data.info, data.ciphertext, data.opened)
                .has_value());
    });
    covered("hpke seal, psk" + on, "suite::seal", [&] {
        BOOST_TEST(Suite::seal(recipient_public_key, data.info, data.info, data.plaintext,
                               data.ciphertext, data.pre_shared_key)
                       .has_value());
    });
    covered("hpke seal, auth" + on, "suite::seal", [&] {
        BOOST_TEST(Suite::seal(recipient_public_key, data.info, data.info, data.plaintext,
                               data.ciphertext, sender_keypair)
                       .has_value());
    });
    covered("hpke seal, auth_psk" + on, "suite::seal", [&] {
        BOOST_TEST(Suite::seal(recipient_public_key, data.info, data.info, data.plaintext,
                               data.ciphertext, data.pre_shared_key, sender_keypair)
                       .has_value());
    });
    covered("hpke open, auth_psk" + on, "suite::open", [&] {
        BOOST_TEST(Suite::open(encapsulated_key, recipient, data.info, data.info, data.ciphertext,
                               data.opened, data.pre_shared_key, sender_public_key)
                       .error() == webcpp::crypto::error::authentication_failed);
    });
    covered("hpke open, psk, short pre-shared key" + on, "suite::open", [&] {
        BOOST_TEST(Suite::open(encapsulated_key, recipient, data.info, data.info, data.ciphertext,
                               data.opened, data.short_psk)
                       .error() == webcpp::crypto::error::invalid_key_size);
    });
    covered("hpke open, auth" + on, "suite::open", [&] {
        BOOST_TEST(Suite::open(encapsulated_key, recipient, data.info, data.info, data.ciphertext,
                               data.opened, sender_public_key)
                       .error() == webcpp::crypto::error::authentication_failed);
    });
    covered("hpke::seal" + on, "hpke::seal", [&] {
        BOOST_TEST(hpke::seal<Suite>(recipient_public_key, data.info, data.info, data.plaintext,
                                     data.ciphertext)
                       .has_value());
    });
    covered("hpke::open" + on, "hpke::open", [&] {
        BOOST_TEST(hpke::open<Suite>(encapsulated_key, recipient, data.info, data.info,
                                     data.ciphertext, data.opened)
                       .error() == webcpp::crypto::error::authentication_failed);
    });
}

/**
 * The asynchronous forms, member and free.
 *
 * @tparam Suite The suite.
 * @param data The shared inputs and buffers.
 * @param recipient The recipient's key pair.
 * @param sender_keypair The sender's key pair.
 * @param recipient_public_key Its public key.
 * @param sender_public_key The sender's public key.
 * @param encapsulated_key An auth_psk sender's encapsulated key.
 * @param sender A sender's context.
 * @param receiver Its recipient's context.
 * @param on ` on <backend>`, which ends each name.
 */
template <class Suite>
void cover_hpke_asynchronous(hpke_coverage_data<Suite>& data,
                             typename Suite::recipient_keypair_type const& recipient,
                             typename Suite::sender_keypair_type const& sender_keypair,
                             typename Suite::public_key_type const& recipient_public_key,
                             typename Suite::public_key_type const& sender_public_key,
                             typename Suite::encapsulated_key_type const& encapsulated_key,
                             typename Suite::sender_context_type& sender,
                             typename Suite::recipient_context_type& receiver,
                             std::string const& on) {
    namespace hpke = webcpp::crypto::public_key_encryption::hpke;
    webcpp::asio::io_context context;
    auto const executor = context.get_executor();
    int completions = 0;
    auto const deliver = [&context] {
        context.restart();
        context.run();  // lint-run: the test's event loop
    };
    hpke_completion_counter const counted{.completions = &completions};
    covered("hpke async_begin_sending" + on, "suite::async_begin_sending", [&] {
        Suite::async_begin_sending(executor, recipient_public_key, data.info, counted);
        deliver();
    });
    covered("hpke::async_begin_sending" + on, "hpke::async_begin_sending", [&] {
        hpke::async_begin_sending<Suite>(executor, recipient_public_key, data.info, data.short_psk,
                                         counted);
        deliver();
    });
    covered("hpke async_begin_receiving" + on, "suite::async_begin_receiving", [&] {
        Suite::async_begin_receiving(executor, encapsulated_key, recipient, data.info, counted);
        deliver();
    });
    covered("hpke::async_begin_receiving" + on, "hpke::async_begin_receiving", [&] {
        hpke::async_begin_receiving<Suite>(executor, encapsulated_key, recipient, data.info,
                                           data.pre_shared_key, sender_public_key, counted);
        deliver();
    });
    covered("hpke async_seal" + on, "suite::async_seal", [&] {
        Suite::async_seal(executor, recipient_public_key, data.info, data.info, data.plaintext,
                          data.ciphertext, counted);
        deliver();
    });
    covered("hpke::async_seal" + on, "hpke::async_seal", [&] {
        hpke::async_seal<Suite>(executor, recipient_public_key, data.info, data.info,
                                data.plaintext, data.ciphertext, sender_keypair, counted);
        deliver();
    });
    covered("hpke async_open" + on, "suite::async_open", [&] {
        Suite::async_open(executor, encapsulated_key, recipient, data.info, data.info,
                          data.ciphertext, data.opened, counted);
        deliver();
    });
    covered("hpke::async_open" + on, "hpke::async_open", [&] {
        hpke::async_open<Suite>(executor, encapsulated_key, recipient, data.info, data.info,
                                data.ciphertext, data.opened, data.pre_shared_key, counted);
        deliver();
    });
    covered("hpke async_derive_from_seed" + on, "suite::async_derive_from_seed", [&] {
        Suite::async_derive_from_seed(executor, data.recipient_seed, counted);
        deliver();
    });
    covered("hpke::async_derive_from_seed" + on, "hpke::async_derive_from_seed", [&] {
        hpke::async_derive_from_seed<Suite>(executor, data.short_seed, counted);
        deliver();
    });
    covered("hpke sender_context::async_seal" + on, "sender_context::async_seal", [&] {
        sender.async_seal(executor, data.info, data.plaintext, data.ciphertext, counted);
        deliver();
    });
    covered("hpke::async_seal of a context" + on, "hpke::async_seal", [&] {
        hpke::async_seal(executor, sender, data.info, data.plaintext, data.ciphertext, counted);
        deliver();
    });
    covered("hpke recipient_context::async_open" + on, "recipient_context::async_open", [&] {
        receiver.async_open(executor, data.info, data.ciphertext, data.opened, counted);
        deliver();
    });
    covered("hpke::async_open of a context" + on, "hpke::async_open", [&] {
        hpke::async_open(executor, receiver, data.info, data.ciphertext, data.opened, counted);
        deliver();
    });
    BOOST_TEST_EQ(completions, 14);
}

/**
 * Every HPKE function of `Suite`, covered.
 *
 * @tparam Suite An `hpke::suite` that seals, on the backend under test.
 * @param on ` on <backend>`, which ends each name.
 */
template <class Suite>
void cover_hpke(std::string const& on) {
    hpke_coverage_data<Suite> data;
    cover_hpke_keys<Suite>(data, on);
    auto const recipient = Suite::derive_from_seed(data.recipient_seed);
    auto const sender_keypair = Suite::derive_from_seed(data.sender_seed);
    if (!BOOST_TEST(recipient.has_value() && sender_keypair.has_value())) {
        return;
    }
    auto const recipient_public_key = recipient->public_key();
    auto const sender_public_key = sender_keypair->public_key();
    if (!BOOST_TEST(recipient_public_key.has_value() && sender_public_key.has_value())) {
        return;
    }
    cover_hpke_setups<Suite>(data, *recipient, *sender_keypair, *recipient_public_key,
                             *sender_public_key, on);
    auto sender = Suite::begin_sending(*recipient_public_key, data.info, data.pre_shared_key,
                                       *sender_keypair);
    if (!BOOST_TEST(sender.has_value())) {
        return;
    }
    auto receiver = Suite::begin_receiving(sender->encapsulated_key(), *recipient, data.info,
                                           data.pre_shared_key, *sender_public_key);
    if (!BOOST_TEST(receiver.has_value())) {
        return;
    }
    cover_hpke_contexts<Suite>(data, *sender, *receiver, on);
    cover_hpke_single_shot<Suite>(data, *recipient, *sender_keypair, *recipient_public_key,
                                  *sender_public_key, sender->encapsulated_key(), on);
    cover_hpke_asynchronous<Suite>(data, *recipient, *sender_keypair, *recipient_public_key,
                                   *sender_public_key, sender->encapsulated_key(), *sender,
                                   *receiver, on);
}

}  // namespace webcpp::test

#endif  // WEBCPP_TEST_CRYPTO_SUPPORT_HPKE_COVERAGE_HPP
