// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// HPKE (RFC 9180) on backends::browser (design D11; tasks.md 3): the key pairs on WebCrypto, the
// AEAD on WebCrypto's AES-GCM, or on libsodium for ChaCha20-Poly1305, which WebCrypto lacks
// (hpke::backends<backends::browser, backends::sodium>):
// - vectors: every entry of the CFRG file of crypto's suites, synchronously (waiting by suspension
//   on main's stack): the key pairs derived from ikmR and ikmS give pkRm and pkSm, the sender set
//   up through the test seam with ikmE gives enc and seals every encryption's ciphertext, the
//   recipient opens it, and both export every exported value; then the seam's asynchronous form,
//   a composed operation over the browser's steps, gives the same enc and first ciphertext, which
//   the asynchronous receiving setup and open take back; and async_derive_from_seed, member and
//   free, gives pkRm from ikmR, a short seed invalid_input_size.
// - cancelled: an asynchronous sending setup cancelled at once, while its first step (the
//   ephemeral key's generation) is in flight, WebCrypto's settlements held back until the
//   completion ran, completes once with operation_aborted, before the settlement, with an empty
//   context, for each cancellation type, and drops every key it made.
// - static_initializer: a single-shot seal in a static initializer, before main, is cannot_suspend
//   with its ciphertext untouched.

#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/backends/sodium.hpp>

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>
#include <webcpp/test/exit_status.hpp>

#include <webcpp/asio/bind_cancellation_slot.hpp>
#include <webcpp/asio/cancellation_signal.hpp>
#include <webcpp/asio/cancellation_type.hpp>
#include <webcpp/asio/error.hpp>
#include <webcpp/asio/io_context.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/json.hpp>
#include <boost/system/error_code.hpp>

#include "support/browser.hpp"
#include "support/browser_completion.hpp"
#include "support/browser_faults.hpp"
#include "support/hpke_vectors.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

namespace asio = webcpp::asio;
namespace crypto = webcpp::crypto;
namespace hpke = crypto::public_key_encryption::hpke;
namespace vectors = webcpp::test::hpke_vectors;
namespace browser = webcpp::test::crypto_browser;

/** The browser's backends for a cipher: libsodium's ChaCha20-Poly1305 beside the browser's keys. */
template <class Cipher>
using browser_backends =
    std::conditional_t<std::is_same_v<Cipher, hpke::cipher::chacha20_poly1305>,
                       hpke::backends<crypto::backends::browser, crypto::backends::sodium>,
                       crypto::backends::browser>;

/** A suite on the browser. */
template <class KeyEncapsulation, class KeyDerivation, class Cipher>
using browser_suite =
    hpke::suite<KeyEncapsulation, KeyDerivation, Cipher, browser_backends<Cipher>>;

/** One entry through the browser's paths: the synchronous ones, then the seam's composed one. */
template <class Suite>
struct browser_checker {
    /** The mode's setup of the recipient, asynchronously, then its open of `ciphertext`. */
    static void received_asynchronously(boost::json::object const& entry, std::uint8_t mode,
                                        Suite::encapsulated_key_type const& encapsulated,
                                        Suite::recipient_keypair_type const& recipient,
                                        hpke::pre_shared_key const& pre_shared_key,
                                        Suite::public_key_type const& sender_public_key) {
        asio::io_context context;
        auto const info = vectors::field(entry, "info");
        std::optional<typename Suite::recipient_context_type> made;
        auto const keep = [&made](boost::system::error_code code,
                                  Suite::recipient_context_type context_made) {
            BOOST_TEST(!code);
            made.emplace(std::move(context_made));
        };
        auto const executor = context.get_executor();
        switch (mode) {
            case 1:
                Suite::async_begin_receiving(executor, encapsulated, recipient, info,
                                             pre_shared_key, keep);
                break;
            case 2:
                Suite::async_begin_receiving(executor, encapsulated, recipient, info,
                                             sender_public_key, keep);
                break;
            case 3:
                Suite::async_begin_receiving(executor, encapsulated, recipient, info,
                                             pre_shared_key, sender_public_key, keep);
                break;
            default: Suite::async_begin_receiving(executor, encapsulated, recipient, info, keep);
        }
        browser::run_until(context, [&made] { return made.has_value(); });
        if (!BOOST_TEST(made.has_value())) {
            return;
        }
        if constexpr (hpke::sealing_cipher<typename Suite::cipher_type>) {
            auto const& encryptions = entry.at("encryptions").as_array();
            auto const& first = encryptions.front().as_object();
            auto const ciphertext = vectors::field(first, "ct");
            std::vector<std::uint8_t> opened(ciphertext.size() - Suite::tag_size);
            bool done = false;
            made->async_open(executor, vectors::field(first, "aad"), ciphertext, opened,
                             [&done](boost::system::error_code code) {
                                 BOOST_TEST(!code);
                                 done = true;
                             });
            browser::run_until(context, [&done] { return done; });
            BOOST_TEST(done && vectors::same_bytes(opened, vectors::field(first, "pt")));
        }
    }

    /** The seam's asynchronous form: enc and the first ciphertext of the synchronous setup. */
    static void sent_asynchronously(boost::json::object const& entry, std::uint8_t mode,
                                    Suite::public_key_type const& recipient_public_key,
                                    Suite::recipient_keypair_type const& recipient,
                                    Suite::recipient_keypair_type const* sender_keypair,
                                    Suite::public_key_type const& sender_public_key) {
        using access = crypto::detail::hpke_access;
        asio::io_context context;
        auto const psk = vectors::field(entry, "psk");
        auto const psk_id = vectors::field(entry, "psk_id");
        hpke::pre_shared_key const pre_shared_key{.key = psk, .id = psk_id};
        auto const ephemeral_seed = vectors::field(entry, "ikmE");
        auto const info = vectors::field(entry, "info");
        std::optional<typename Suite::sender_context_type> sender;
        access::async_begin_sending_with_ephemeral_seed<Suite>(
            context.get_executor(), ephemeral_seed, recipient_public_key, info,
            (mode & 1U) != 0 ? &pre_shared_key : nullptr, sender_keypair,
            [&sender](boost::system::error_code code, Suite::sender_context_type made) {
                BOOST_TEST(!code);
                sender.emplace(std::move(made));
            });
        browser::run_until(context, [&sender] { return sender.has_value(); });
        if (!BOOST_TEST(sender.has_value())) {
            return;
        }
        BOOST_TEST(
            vectors::same_bytes(sender->encapsulated_key().bytes(), vectors::field(entry, "enc")));
        if constexpr (hpke::sealing_cipher<typename Suite::cipher_type>) {
            auto const& encryptions = entry.at("encryptions").as_array();
            auto const& first = encryptions.front().as_object();
            auto const plaintext = vectors::field(first, "pt");
            std::vector<std::uint8_t> sealed(plaintext.size() + Suite::tag_size);
            bool done = false;
            sender->async_seal(context.get_executor(), vectors::field(first, "aad"), plaintext,
                               sealed, [&done](boost::system::error_code code) {
                                   BOOST_TEST(!code);
                                   done = true;
                               });
            browser::run_until(context, [&done] { return done; });
            BOOST_TEST(done && vectors::same_bytes(sealed, vectors::field(first, "ct")));
        }
        received_asynchronously(entry, mode, sender->encapsulated_key(), recipient, pre_shared_key,
                                sender_public_key);
    }

    /**
     * `async_derive_from_seed`, member and free, a composed operation on the browser: the key pair
     * of ikmR, its public key pkRm; a seed shorter than a secret key, invalid_input_size and an
     * empty key pair.
     */
    static void derived_asynchronously(boost::json::object const& entry) {
        asio::io_context context;
        auto const seed = vectors::field(entry, "ikmR");
        auto const expected = vectors::field(entry, "pkRm");
        int done = 0;
        auto const check = [&done, &expected](boost::system::error_code code,
                                              typename Suite::recipient_keypair_type made) {
            BOOST_TEST(!code);
            BOOST_TEST(vectors::same_bytes(vectors::public_bytes(made), expected));
            ++done;
        };
        Suite::async_derive_from_seed(context.get_executor(), seed, check);
        hpke::async_derive_from_seed<Suite>(context.get_executor(), seed, check);
        hpke::async_derive_from_seed<Suite>(
            context.get_executor(), std::span<std::uint8_t const>(seed).first(16),
            [&done](boost::system::error_code code, typename Suite::recipient_keypair_type made) {
                BOOST_TEST(code == crypto::error::invalid_input_size);
                BOOST_TEST(!made.public_key().has_value());
                ++done;
            });
        browser::run_until(context, [&done] { return done == 3; });
        BOOST_TEST_EQ(done, 3);
    }

    /** A key pair derived from a seed of the entry, its public key the entry's. */
    static std::optional<typename Suite::recipient_keypair_type> derived(
        boost::json::object const& entry, std::string_view seed_name,
        std::string_view public_name) {
        auto key_pair = Suite::derive_from_seed(vectors::field(entry, seed_name));
        if (!BOOST_TEST(key_pair.has_value())) {
            return std::nullopt;
        }
        BOOST_TEST(vectors::same_bytes(vectors::public_bytes(*key_pair),
                                       vectors::field(entry, public_name)));
        return std::move(key_pair).value();
    }

    /** Checks one entry. */
    static void check(boost::json::object const& entry, vectors::counts& counted) {
        using access = crypto::detail::hpke_access;
        auto const mode = static_cast<std::uint8_t>(entry.at("mode").as_int64());
        bool const with_key = (mode & 1U) != 0;
        bool const with_sender = (mode & 2U) != 0;
        auto const recipient_keypair = derived(entry, "ikmR", "pkRm");
        auto const sender_keypair =
            with_sender ? derived(entry, "ikmS", "pkSm") : derived(entry, "ikmR", "pkRm");
        if (!recipient_keypair || !sender_keypair) {
            return;
        }
        auto const recipient_public_key = recipient_keypair->public_key();
        auto const sender_public_key = sender_keypair->public_key();
        if (!BOOST_TEST(recipient_public_key.has_value() && sender_public_key.has_value())) {
            return;
        }
        auto const psk = vectors::field(entry, "psk");
        auto const psk_id = vectors::field(entry, "psk_id");
        hpke::pre_shared_key const pre_shared_key{.key = psk, .id = psk_id};
        auto sender = access::begin_sending_with_ephemeral_seed<Suite>(
            vectors::field(entry, "ikmE"), *recipient_public_key, vectors::field(entry, "info"),
            with_key ? &pre_shared_key : nullptr, with_sender ? &*sender_keypair : nullptr);
        auto recipient = vectors::received<Suite>(entry, mode, *recipient_keypair, pre_shared_key,
                                                  *sender_public_key);
        if (!BOOST_TEST(sender.has_value() && recipient.has_value())) {
            return;
        }
        BOOST_TEST(
            vectors::same_bytes(sender->encapsulated_key().bytes(), vectors::field(entry, "enc")));
        if constexpr (hpke::sealing_cipher<typename Suite::cipher_type>) {
            vectors::check_encryptions<Suite>(entry, *sender, *recipient, counted);
        } else {
            auto const& encryptions = entry.at("encryptions").as_array();
            BOOST_TEST(encryptions.empty());
            ++counted.export_only;
        }
        vectors::check_exports<Suite>(entry, *sender, *recipient, counted);
        derived_asynchronously(entry);
        sent_asynchronously(entry, mode, *recipient_public_key, *recipient_keypair,
                            with_sender ? &*sender_keypair : nullptr, *sender_public_key);
        ++counted.entries;
        ++counted.modes[mode];
    }
};

/** X25519 with AES-128-GCM, wholly on the browser. */
using x25519_suite = browser_suite<hpke::key_encapsulation::x25519_hkdf_sha256,
                                   hpke::key_derivation::hkdf_sha256, hpke::cipher::aes128_gcm>;

/**
 An asynchronous sending setup cancelled at once, while its first step (the ephemeral key's
 generation) is in flight: WebCrypto's settlements are held back until the cancelled completion
 ran, which saw the promise in flight, then released until nothing is in flight.
*/
void cancelled() {
    auto const recipient = x25519_suite::derive_from_seed(std::array<std::uint8_t, 32>{});
    if (!BOOST_TEST(recipient.has_value())) {
        return;
    }
    auto const recipient_public_key = recipient->public_key();
    if (!BOOST_TEST(recipient_public_key.has_value())) {
        return;
    }
    int const keys_before = browser::held(browser::table::keys);
    for (auto const type : {
             asio::cancellation_type::terminal,
             asio::cancellation_type::partial,
             asio::cancellation_type::total,
         }) {
        asio::io_context context;
        asio::cancellation_signal signal;
        int calls = 0;
        boost::system::error_code seen;
        bool empty = false;
        bool in_flight_at_completion = false;
        browser::hold_settlements();
        hpke::async_begin_sending<x25519_suite>(
            context.get_executor(), *recipient_public_key, std::span<std::uint8_t const>{},
            asio::bind_cancellation_slot(
                signal.slot(),
                [&](boost::system::error_code code, x25519_suite::sender_context_type made) {
                    ++calls;
                    seen = code;
                    in_flight_at_completion = !browser::nothing_in_flight();
                    std::array<std::uint8_t, 1 + x25519_suite::tag_size> output{};
                    empty = made.seal({}, std::span<std::uint8_t const>(output).first(1), output)
                                .error() == crypto::error::invalid_state;
                }));
        signal.emit(type);
        browser::run_until(context, [&calls] { return calls == 1; });
        browser::release_settlements();
        browser::run_until(context, [] { return browser::nothing_in_flight(); });
        browser::clear_fault();
        BOOST_TEST(in_flight_at_completion);
        BOOST_TEST_EQ(calls, 1);
        BOOST_TEST(seen == asio::error::operation_aborted);
        BOOST_TEST(empty);
        BOOST_TEST_EQ(browser::held(browser::table::keys), keys_before);
    }
}

/** What the static initializer's seal gave: its error, and whether its ciphertext was untouched. */
struct early_result {
    boost::system::error_code code;
    bool untouched = false;
};

/** A single-shot seal, as a static initializer runs it before main. */
early_result seal_early() noexcept {
    early_result result;
    std::array<std::uint8_t, 32> const recipient_bytes{9};
    auto const recipient_public_key = x25519_suite::public_key_type::from_bytes(recipient_bytes);
    if (!recipient_public_key) {
        return result;
    }
    std::array<std::uint8_t, 1> const plaintext{1};
    std::array<std::uint8_t, 1 + x25519_suite::tag_size> ciphertext{};
    ciphertext.fill(0x5a);
    auto const sealed =
        x25519_suite::seal(recipient_public_key.unsafe_value(), std::span<std::uint8_t const>{},
                           std::span<std::uint8_t const>{}, plaintext, ciphertext);
    result.code = sealed ? boost::system::error_code{} : sealed.error();
    result.untouched =
        std::ranges::all_of(ciphertext, [](std::uint8_t byte) { return byte == 0x5a; });
    return result;
}

/** The seal a static initializer ran, before main. */
early_result const static_seal = seal_early();

}  // namespace

int main() {
    BOOST_TEST(static_seal.code == crypto::error::cannot_suspend);
    BOOST_TEST(static_seal.untouched);
    vectors::check_counts(vectors::check_file<browser_suite, browser_checker>());
    cancelled();
    return webcpp::test::exit_status(boost::report_errors());
}
