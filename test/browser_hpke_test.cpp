// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// HPKE (RFC 9180) on backends::browser (design D11; tasks.md 3), one program per key encapsulation
// and key derivation (WEBCPP_TEST_HPKE_KEM_ID, WEBCPP_TEST_HPKE_KDF_ID: one program of every
// suite would exceed WebAssembly's 1 GiB module in a debug build): the key pairs on WebCrypto, the
// AEAD on WebCrypto's AES-GCM, or on libsodium for ChaCha20-Poly1305, which WebCrypto lacks
// (hpke::backends<backends::browser, backends::sodium>):
// - vectors: every entry of the CFRG file of crypto's suites, synchronously (waiting by suspension
//   on main's stack): the key pairs derived from ikmR and ikmS give pkRm and pkSm, the sender set
//   up through the test seam with ikmE gives enc and seals every encryption's ciphertext, the
//   recipient opens it, and both export every exported value; then the seam's asynchronous form,
//   a composed operation over the browser's steps, gives the same enc, its state freed before
//   its handler runs and holding none of the entry's secrets (skEm, key, base_nonce,
//   exporter_secret, secret) when freed, and neither the shared secret nor the schedule's secret
//   alive on the stack below the handler; with the asynchronous receiving setup's context,
//   every ciphertext (the first through the contexts' asynchronous messages) and every export,
//   the export-only entries' included, is the file's; the composed single-shot open gives the
//   first plaintext and the composed single-shot seal opens again to it; and
//   async_derive_from_seed, member and free, gives pkRm from ikmR, a short seed
//   invalid_input_size.
// - cancelled_at_each_turn: the seam's setup on the ChaCha20-Poly1305 suite (the AEAD on
//   libsodium, whose async_from_key ignores a cancellation) cancelled after each turn of the
//   event loop, and failing on a peer of low order, its state and the stack below its handler
//   scanned for the entry's secrets, the DH half and the AEAD's key. The stack scan reads the
//   WebAssembly stack in linear memory: it proves nothing about a value an optimized build keeps
//   in WebAssembly locals, so its checks are made in the test's unoptimized builds alone (not, for
//   example, in a release build).
// - cancelled: an asynchronous sending setup cancelled at once, while its first step (the
//   ephemeral key's generation) is in flight, WebCrypto's settlements held back until the
//   completion ran, completes once with operation_aborted, before the settlement, with an empty
//   context, for each cancellation type, and drops every key it made.
// - static_initializer: a single-shot seal in a static initializer, before main, is cannot_suspend
//   with its ciphertext untouched.

#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/x25519.hpp>

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>
#include <webcpp/test/exit_status.hpp>

#include <webcpp/asio/bind_allocator.hpp>
#include <webcpp/asio/bind_cancellation_slot.hpp>
#include <webcpp/asio/cancellation_signal.hpp>
#include <webcpp/asio/cancellation_type.hpp>
#include <webcpp/asio/error.hpp>
#include <webcpp/asio/io_context.hpp>

#include <emscripten/stack.h>
#include <boost/core/lightweight_test.hpp>
#include <boost/json.hpp>
#include <boost/system/error_code.hpp>

#include "support/browser.hpp"
#include "support/browser_completion.hpp"
#include "support/browser_faults.hpp"
#include "support/hpke_vectors.hpp"
#include "support/test_data.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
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

/** What the scanning allocator saw: live allocations, frees, and secrets found in a freed node. */
struct scan_count {
    std::size_t live = 0;
    std::size_t freed = 0;
    std::size_t found = 0;
};

/** The scanning allocator's counts. */
inline scan_count& scan_counts() {
    static scan_count counts;
    return counts;
}

/** The secrets the scanning allocator looks for in every node it frees. */
inline std::vector<std::vector<std::uint8_t>>& scanned_secrets() {
    static std::vector<std::vector<std::uint8_t>> secrets;
    return secrets;
}

/**
 * An allocator that counts its live allocations and, when it frees a node, looks for each of
 * `scanned_secrets()` in its bytes: the composed operation's state must be wiped before it is
 * freed, and freed before the handler runs.
 */
template <class T>
struct scanning_allocator {
    using value_type = T;
    scanning_allocator() noexcept = default;

    template <class U>
    // NOLINTNEXTLINE(google-explicit-constructor,misc-explicit-constructor): an allocator converts
    scanning_allocator(scanning_allocator<U> const& /*other*/) noexcept {}

    T* allocate(std::size_t count) {
        ++scan_counts().live;
        return std::allocator<T>{}.allocate(count);
    }

    void deallocate(T* pointer, std::size_t count) noexcept {
        auto const node = std::span<std::uint8_t const>(
            reinterpret_cast<std::uint8_t const*>(pointer), count * sizeof(T));
        for (auto const& secret : scanned_secrets()) {
            if (!secret.empty() && !std::ranges::search(node, secret).empty()) {
                ++scan_counts().found;
            }
        }
        --scan_counts().live;
        ++scan_counts().freed;
        std::allocator<T>{}.deallocate(pointer, count);
    }

    template <class U>
    bool operator==(scanning_allocator<U> const& /*other*/) const noexcept {
        return true;
    }
};

/**
 * Whether `bytes` are anywhere on the WebAssembly stack between the current frame and the stack's
 * base: the frames of the calls the current one runs in. Unused in an optimized build of a program
 * whose every scan stack_scan_holds discards, ChaCha20-Poly1305's seam aside.
 */
[[maybe_unused]] inline bool on_stack(std::vector<std::uint8_t> const& bytes) {
    // This frame's own byte marks where the region begins; the stack grows down to it.
    std::uint8_t const marker = 0;
    auto const* const low = &marker;
    auto const size = emscripten_stack_get_base() - reinterpret_cast<std::uintptr_t>(low);
    auto const region = std::span<std::uint8_t const>(low, size);
    return !bytes.empty() && !std::ranges::search(region, bytes).empty();
}

/**
 * Whether the stack scan proves anything: in an unoptimized build, where the frames keep their
 * values in linear memory. An optimized build keeps them in WebAssembly locals, which no scan
 * reads, so there the scan's checks, the positive control's included, are not made.
 */
#ifdef __OPTIMIZE__
inline constexpr bool stack_scan_holds = false;
#else
inline constexpr bool stack_scan_holds = true;
#endif

/** The entries of the file another program of this test checks (another suite's). */
inline std::size_t& other_programs_entries() {
    static std::size_t entries = 0;
    return entries;
}

/**
 * A DH half of the KEM, the Diffie-Hellman agreement of a secret key with a public key, on the
 * native default backend of the curve of `Suite` (the test links both); empty where it fails.
 */
template <class Suite>
std::vector<std::uint8_t> diffie_hellman(std::vector<std::uint8_t> const& secret_key,
                                         std::vector<std::uint8_t> const& public_key) {
    auto const agree = [&]<class Keypair, class PublicKey>() -> std::vector<std::uint8_t> {
        auto const key_pair = Keypair::from_secret(secret_key);
        auto const peer = PublicKey::from_bytes(public_key);
        if (!key_pair || !peer) {
            return {};
        }
        auto const shared = key_pair->agree(*peer);
        if (!shared) {
            return {};
        }
        auto const bytes = shared->bytes();
        return {bytes.begin(), bytes.end()};
    };
    if constexpr (Suite::key_encapsulation_type::id == 0x0020) {
        return agree.template
        operator()<crypto::curves::x25519::keypair, crypto::curves::x25519::public_key>();
    } else {
        return agree
            .template operator()<crypto::curves::p256::keypair, crypto::curves::p256::public_key>();
    }
}

/** One entry through the browser's paths: the synchronous ones, then the seam's composed one. */
template <class Suite>
struct browser_checker {
    /** The mode's receiving setup, asynchronously: the recipient's context. */
    static std::optional<typename Suite::recipient_context_type> received_asynchronously(
        boost::json::object const& entry, std::uint8_t mode,
        Suite::encapsulated_key_type const& encapsulated,
        Suite::recipient_keypair_type const& recipient, hpke::pre_shared_key const& pre_shared_key,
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
        BOOST_TEST(made.has_value());
        return made;
    }

    /**
     * Every encryption of the entry through the composed contexts: the first by their
     * asynchronous messages, the others by their synchronous ones, each ciphertext the file's.
     */
    static void encrypted_asynchronously(boost::json::object const& entry,
                                         Suite::sender_context_type& sender,
                                         Suite::recipient_context_type& recipient) {
        asio::io_context context;
        auto const& encryptions = entry.at("encryptions").as_array();
        bool first = true;
        for (auto const& encryption_value : encryptions) {
            auto const& encryption = encryption_value.as_object();
            auto const associated_data = vectors::field(encryption, "aad");
            auto const plaintext = vectors::field(encryption, "pt");
            auto const ciphertext = vectors::field(encryption, "ct");
            std::vector<std::uint8_t> sealed(plaintext.size() + Suite::tag_size);
            std::vector<std::uint8_t> opened(plaintext.size());
            if (first) {
                int done = 0;
                auto const count = [&done](boost::system::error_code code) {
                    BOOST_TEST(!code);
                    ++done;
                };
                sender.async_seal(context.get_executor(), associated_data, plaintext, sealed,
                                  count);
                recipient.async_open(context.get_executor(), associated_data, ciphertext, opened,
                                     count);
                browser::run_until(context, [&done] { return done == 2; });
                first = false;
            } else {
                BOOST_TEST(sender.seal(associated_data, plaintext, sealed).has_value());
                BOOST_TEST(recipient.open(associated_data, ciphertext, opened).has_value());
            }
            BOOST_TEST(vectors::same_bytes(sealed, ciphertext));
            BOOST_TEST(vectors::same_bytes(opened, plaintext));
        }
    }

    /**
     * The composed single-shot calls on the browser's AEAD: `async_open` of the entry's first
     * ciphertext gives its plaintext; `async_seal` of it, under a fresh ephemeral key, opens
     * again to it by the synchronous single-shot `open`.
     */
    static void single_shot_asynchronously(boost::json::object const& entry, std::uint8_t mode,
                                           Suite::recipient_keypair_type const& recipient,
                                           Suite::public_key_type const& recipient_public_key,
                                           Suite::recipient_keypair_type const* sender_keypair,
                                           hpke::pre_shared_key const& pre_shared_key,
                                           Suite::public_key_type const& sender_public_key) {
        asio::io_context context;
        auto const executor = context.get_executor();
        auto const info = vectors::field(entry, "info");
        auto const& encryptions = entry.at("encryptions").as_array();
        auto const& first = encryptions.front().as_object();
        auto const associated_data = vectors::field(first, "aad");
        auto const plaintext = vectors::field(first, "pt");
        auto const ciphertext = vectors::field(first, "ct");
        auto const encapsulated =
            Suite::encapsulated_key_type::from_bytes(vectors::field(entry, "enc"));
        if (!BOOST_TEST(encapsulated.has_value())) {
            return;
        }
        std::vector<std::uint8_t> opened(plaintext.size());
        int done = 0;
        auto const count = [&done](boost::system::error_code code) {
            BOOST_TEST(!code);
            ++done;
        };
        switch (mode) {
            case 1:
                Suite::async_open(executor, *encapsulated, recipient, info, associated_data,
                                  ciphertext, opened, pre_shared_key, count);
                break;
            case 2:
                Suite::async_open(executor, *encapsulated, recipient, info, associated_data,
                                  ciphertext, opened, sender_public_key, count);
                break;
            case 3:
                Suite::async_open(executor, *encapsulated, recipient, info, associated_data,
                                  ciphertext, opened, pre_shared_key, sender_public_key, count);
                break;
            default:
                Suite::async_open(executor, *encapsulated, recipient, info, associated_data,
                                  ciphertext, opened, count);
        }
        browser::run_until(context, [&done] { return done == 1; });
        BOOST_TEST(vectors::same_bytes(opened, plaintext));

        std::vector<std::uint8_t> sealed(plaintext.size() + Suite::tag_size);
        std::optional<typename Suite::encapsulated_key_type> sealed_key;
        auto const keep = [&sealed_key](boost::system::error_code code,
                                        Suite::encapsulated_key_type key) {
            BOOST_TEST(!code);
            sealed_key.emplace(key);
        };
        switch (mode) {
            case 1:
                Suite::async_seal(executor, recipient_public_key, info, associated_data, plaintext,
                                  sealed, pre_shared_key, keep);
                break;
            case 2:
                Suite::async_seal(executor, recipient_public_key, info, associated_data, plaintext,
                                  sealed, *sender_keypair, keep);
                break;
            case 3:
                Suite::async_seal(executor, recipient_public_key, info, associated_data, plaintext,
                                  sealed, pre_shared_key, *sender_keypair, keep);
                break;
            default:
                Suite::async_seal(executor, recipient_public_key, info, associated_data, plaintext,
                                  sealed, keep);
        }
        browser::run_until(context, [&sealed_key] { return sealed_key.has_value(); });
        if (!BOOST_TEST(sealed_key.has_value())) {
            return;
        }
        std::ranges::fill(opened, std::uint8_t{0});
        boost::system::result<void> reopened;
        switch (mode) {
            case 1:
                reopened = Suite::open(*sealed_key, recipient, info, associated_data, sealed,
                                       opened, pre_shared_key);
                break;
            case 2:
                reopened = Suite::open(*sealed_key, recipient, info, associated_data, sealed,
                                       opened, sender_public_key);
                break;
            case 3:
                reopened = Suite::open(*sealed_key, recipient, info, associated_data, sealed,
                                       opened, pre_shared_key, sender_public_key);
                break;
            default:
                reopened =
                    Suite::open(*sealed_key, recipient, info, associated_data, sealed, opened);
        }
        BOOST_TEST(reopened.has_value());
        BOOST_TEST(vectors::same_bytes(opened, plaintext));
    }

    /**
     * The seam's asynchronous form, the composed operation, its state's allocation scanned when
     * freed for the entry's secrets (skEm, key, base_nonce, exporter_secret, secret), none of which
     * may remain, and the stack below its handler for the shared secret and the schedule's secret:
     * enc, every encryption and every export of the composed contexts are the file's, and the
     * composed single-shot calls round trip.
     */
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
        scanned_secrets() = {
            vectors::field(entry, "skEm"),       vectors::field(entry, "key"),
            vectors::field(entry, "base_nonce"), vectors::field(entry, "exporter_secret"),
            vectors::field(entry, "secret"),
        };
        auto const shared_secret = vectors::field(entry, "shared_secret");
        auto const schedule_secret = vectors::field(entry, "secret");
        // The DH halves: DH(skE, pkR), and in the auth modes DH(skS, pkR).
        auto const ephemeral_half =
            diffie_hellman<Suite>(vectors::field(entry, "skEm"), vectors::field(entry, "pkRm"));
        auto const sender_half = (mode & 2U) != 0
                                     ? diffie_hellman<Suite>(vectors::field(entry, "skSm"),
                                                             vectors::field(entry, "pkRm"))
                                     : std::vector<std::uint8_t>{};
        BOOST_TEST(!ephemeral_half.empty());
        scanned_secrets().push_back(ephemeral_half);
        scanned_secrets().push_back(sender_half);
        scan_counts() = {};
        std::optional<typename Suite::sender_context_type> sender;
        access::async_begin_sending_with_ephemeral_seed<Suite>(
            context.get_executor(), ephemeral_seed, recipient_public_key, info,
            (mode & 1U) != 0 ? &pre_shared_key : nullptr, sender_keypair,
            asio::bind_allocator(scanning_allocator<void>{}, [&](boost::system::error_code code,
                                                                 Suite::sender_context_type made) {
                BOOST_TEST(!code);
                BOOST_TEST_EQ(scan_counts().live, 0U);
                // Nothing of the key schedule but the context's own is alive on the stack
                // below the handler: the KEM's shared secret and the schedule's secret.
                if constexpr (stack_scan_holds) {
                    BOOST_TEST(!on_stack(shared_secret));
                    BOOST_TEST(!on_stack(schedule_secret));
                    BOOST_TEST(!on_stack(ephemeral_half));
                    BOOST_TEST(!on_stack(sender_half));
                }
                sender.emplace(std::move(made));
            }));
        browser::run_until(context, [&sender] { return sender.has_value(); });
        BOOST_TEST_GE(scan_counts().freed, 1U);
        BOOST_TEST_EQ(scan_counts().found, 0U);
        if (!BOOST_TEST(sender.has_value())) {
            return;
        }
        BOOST_TEST(
            vectors::same_bytes(sender->encapsulated_key().bytes(), vectors::field(entry, "enc")));
        auto receiver = received_asynchronously(entry, mode, sender->encapsulated_key(), recipient,
                                                pre_shared_key, sender_public_key);
        if (!receiver) {
            return;
        }
        if constexpr (hpke::sealing_cipher<typename Suite::cipher_type>) {
            encrypted_asynchronously(entry, *sender, *receiver);
            single_shot_asynchronously(entry, mode, recipient, recipient_public_key, sender_keypair,
                                       pre_shared_key, sender_public_key);
        }
        vectors::counts exported;
        vectors::check_exports<Suite>(entry, *sender, *receiver, exported);
        BOOST_TEST_GE(exported.exports, 1U);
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
                                              Suite::recipient_keypair_type made) {
            BOOST_TEST(!code);
            BOOST_TEST(vectors::same_bytes(vectors::public_bytes(made), expected));
            ++done;
        };
        Suite::async_derive_from_seed(context.get_executor(), seed, check);
        hpke::async_derive_from_seed<Suite>(context.get_executor(), seed, check);
        hpke::async_derive_from_seed<Suite>(
            context.get_executor(), std::span<std::uint8_t const>(seed).first(16),
            [&done](boost::system::error_code code, Suite::recipient_keypair_type made) {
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
    /**
     * Checks one entry of this program's key encapsulation and key derivation
     * (`WEBCPP_TEST_HPKE_KEM_ID`, `WEBCPP_TEST_HPKE_KDF_ID`); counts the others as another
     * program's.
     */
    static void check(boost::json::object const& entry, vectors::counts& counted) {
        if constexpr (Suite::key_encapsulation_type::id == WEBCPP_TEST_HPKE_KEM_ID &&
                      Suite::key_derivation_type::id == WEBCPP_TEST_HPKE_KDF_ID) {
            check_selected(entry, counted);
        } else {
            ++other_programs_entries();
        }
    }

    /** Checks one entry. */
    static void check_selected(boost::json::object const& entry, vectors::counts& counted) {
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

// The cases of one suite, run by one program alone.
#if WEBCPP_TEST_HPKE_KEM_ID == 0x0020 && WEBCPP_TEST_HPKE_KDF_ID == 0x0001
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

/** X25519 with ChaCha20-Poly1305: the keys on the browser, the AEAD on libsodium (design D11). */
using chacha_suite =
    hpke::suite<hpke::key_encapsulation::x25519_hkdf_sha256, hpke::key_derivation::hkdf_sha256,
                hpke::cipher::chacha20_poly1305,
                hpke::backends<crypto::backends::browser, crypto::backends::sodium>>;

/** The file's base-mode entry of X25519, HKDF-SHA256 and ChaCha20-Poly1305. */
boost::json::object chacha_entry() {
    auto const text = webcpp::test::read_file(std::string(WEBCPP_TEST_HPKE) + "/test-vectors.json");
    auto const document = boost::json::parse(text);
    for (auto const& entry_value : document.as_array()) {
        auto const& entry = entry_value.as_object();
        if (entry.at("kem_id").as_int64() == 0x0020 && entry.at("kdf_id").as_int64() == 0x0001 &&
            entry.at("aead_id").as_int64() == 0x0003 && entry.at("mode").as_int64() == 0) {
            return entry;
        }
    }
    return {};
}

/** What one seam setup's handler saw. */
struct turn_completion {
    int calls = 0;
    boost::system::error_code code;
    std::size_t live = 0;
    bool stack_clean = false;
    std::size_t on_stack_found = 0;
    bool encapsulated_key_matches = false;
    bool first_ciphertext_matches = false;
};

/** A handler bound to the scanning allocator. */
inline constexpr auto allocated_by_scanner = [](auto handler) {
    return asio::bind_allocator(scanning_allocator<void>{}, std::move(handler));
};

/**
 * Starts the seam's composed setup on `chacha_suite` for `entry` toward `peer`, its handler
 * `bind(handler)`, recording into `seen`; the freed-state scan set to the entry's secrets and its
 * DH half, and the stack scan in the handler to `on_stack_secrets`.
 */
template <class Bind>
void start_seam(asio::io_context& context, boost::json::object const& entry,
                chacha_suite::public_key_type const& peer, Bind bind, turn_completion& seen,
                std::vector<std::vector<std::uint8_t>> const& on_stack_secrets) {
    // ikmE, the caller's until the completion: kept as long as the program runs.
    static std::vector<std::uint8_t> ephemeral_seed;
    static std::vector<std::uint8_t> info;
    ephemeral_seed = vectors::field(entry, "ikmE");
    info = vectors::field(entry, "info");
    using access = crypto::detail::hpke_access;
    scanned_secrets() = {
        vectors::field(entry, "skEm"),       vectors::field(entry, "key"),
        vectors::field(entry, "base_nonce"), vectors::field(entry, "exporter_secret"),
        vectors::field(entry, "secret"),     on_stack_secrets.back(),
    };
    scan_counts() = {};
    access::async_begin_sending_with_ephemeral_seed<chacha_suite>(
        context.get_executor(), ephemeral_seed, peer, info, nullptr, nullptr,
        bind([&seen, &on_stack_secrets, &entry](boost::system::error_code code,
                                                chacha_suite::sender_context_type made) {
            seen.encapsulated_key_matches =
                vectors::same_bytes(made.encapsulated_key().bytes(), vectors::field(entry, "enc"));
            ++seen.calls;
            seen.code = code;
            seen.live = scan_counts().live;
            seen.on_stack_found = static_cast<std::size_t>(std::ranges::count_if(
                on_stack_secrets, [](auto const& secret) { return on_stack(secret); }));
            seen.stack_clean = seen.on_stack_found == 0;
            if (!code) {
                // The context is the file's: its first ciphertext, which depends on the whole
                // key schedule (info included), as enc does not.
                auto const& encryptions = entry.at("encryptions").as_array();
                auto const& first = encryptions.front().as_object();
                auto const plaintext = vectors::field(first, "pt");
                std::vector<std::uint8_t> sealed(plaintext.size() + chacha_suite::tag_size);
                seen.first_ciphertext_matches =
                    made.seal(vectors::field(first, "aad"), plaintext, sealed).has_value() &&
                    vectors::same_bytes(sealed, vectors::field(first, "ct"));
            }
        }));
}

/** The turns of the event loop of an uncancelled seam setup; its handler's checks. */
std::size_t uncancelled_turns(boost::json::object const& entry,
                              chacha_suite::public_key_type const& recipient_public_key,
                              std::vector<std::vector<std::uint8_t>> const& on_stack_secrets) {
    std::size_t turns = 0;
    asio::io_context context;
    turn_completion seen;
    start_seam(context, entry, recipient_public_key, allocated_by_scanner, seen, on_stack_secrets);
    context.restart();
    while (seen.calls == 0 && turns < 100000) {
        if (context.run_one() == 0) {  // lint-run: one turn of the setup at a time, counted
            break;
        }
        ++turns;
    }
    BOOST_TEST_EQ(seen.calls, 1);
    BOOST_TEST(!seen.code);
    BOOST_TEST(seen.encapsulated_key_matches);
    BOOST_TEST(seen.first_ciphertext_matches);
    // The positive control: of the probes, the AEAD's key alone is on the stack below the
    // handler, in the context the handler holds; the state was freed, holding none of them.
    if constexpr (stack_scan_holds) {
        BOOST_TEST_EQ(seen.on_stack_found, 1U);
    }
    BOOST_TEST_EQ(seen.live, 0U);
    BOOST_TEST_EQ(scan_counts().found, 0U);
    BOOST_TEST_GE(scan_counts().freed, 1U);
    BOOST_TEST_GE(turns, 2U);
    return turns;
}

/** A seam setup cancelled after `after` of its `turns` turns: aborted, nothing left behind. */
void cancelled_after(boost::json::object const& entry,
                     chacha_suite::public_key_type const& recipient_public_key,
                     std::vector<std::vector<std::uint8_t>> const& on_stack_secrets,
                     std::size_t after, std::size_t turns) {
    asio::io_context context;
    asio::cancellation_signal signal;
    turn_completion seen;
    start_seam(
        context, entry, recipient_public_key,
        [&signal](auto handler) {
            return asio::bind_cancellation_slot(signal.slot(),
                                                allocated_by_scanner(std::move(handler)));
        },
        seen, on_stack_secrets);
    context.restart();
    for (std::size_t turn = 0; turn < after && seen.calls == 0; ++turn) {
        context.run_one();  // lint-run: one turn of the setup
    }
    signal.emit(asio::cancellation_type::terminal);
    browser::run_until(context,
                       [&seen] { return seen.calls == 1 && browser::nothing_in_flight(); });
    BOOST_TEST_EQ(seen.calls, 1);
    bool const right =
        seen.code == asio::error::operation_aborted && (!stack_scan_holds || seen.stack_clean);
    if (!BOOST_TEST(right)) {
        BOOST_LIGHTWEIGHT_TEST_OSTREAM << "  cancelled after " << after << " of " << turns
                                       << " turns: " << seen.code.message() << ", stack clean "
                                       << seen.stack_clean << "\n";
    }
    BOOST_TEST_EQ(seen.live, 0U);
    BOOST_TEST_EQ(scan_counts().found, 0U);
}

/**
 * A seam setup on a peer of low order, which the agreement refuses: it fails before any DH half
 * and any key schedule exists, so of the probes only the ephemeral secret key (skEm), derived and
 * imported before the agreement, is meaningfully looked for; the others cannot be there.
 */
void failed_on_low_order(boost::json::object const& entry,
                         std::vector<std::vector<std::uint8_t>> const& on_stack_secrets) {
    auto const low_order =
        chacha_suite::public_key_type::from_bytes(std::array<std::uint8_t, 32>{});
    if (!BOOST_TEST(low_order.has_value())) {
        return;
    }
    asio::io_context context;
    turn_completion seen;
    start_seam(context, entry, *low_order, allocated_by_scanner, seen, on_stack_secrets);
    browser::run_until(context, [&seen] { return seen.calls == 1; });
    BOOST_TEST(seen.code);
    if constexpr (stack_scan_holds) {
        BOOST_TEST(seen.stack_clean);
    }
    BOOST_TEST_EQ(seen.live, 0U);
    BOOST_TEST_EQ(scan_counts().found, 0U);
}

/**
 * The seam's composed setup on the ChaCha20-Poly1305 suite of the file's base-mode entry,
 * cancelled after each of its turns of the event loop (libsodium's `async_from_key` ignores the
 * cancellation: the operation's own check ends it), and failing on a peer of low order: each
 * completes once with an error, its state freed before the handler and holding none of the
 * entry's secrets, and nothing of the key schedule, the DH half or the AEAD's key on the stack
 * below the handler.
 */
void cancelled_at_each_turn() {
    auto const entry = chacha_entry();
    if (!BOOST_TEST(!entry.empty())) {
        return;
    }
    auto const recipient = chacha_suite::derive_from_seed(vectors::field(entry, "ikmR"));
    if (!BOOST_TEST(recipient.has_value())) {
        return;
    }
    auto const recipient_public_key = recipient->public_key();
    if (!BOOST_TEST(recipient_public_key.has_value())) {
        return;
    }
    std::vector<std::vector<std::uint8_t>> const on_stack_secrets{
        vectors::field(entry, "shared_secret"),
        vectors::field(entry, "secret"),
        vectors::field(entry, "key"),
        diffie_hellman<chacha_suite>(vectors::field(entry, "skEm"), vectors::field(entry, "pkRm")),
    };
    std::size_t const turns = uncancelled_turns(entry, *recipient_public_key, on_stack_secrets);
    for (std::size_t after = 0; after < turns; ++after) {
        cancelled_after(entry, *recipient_public_key, on_stack_secrets, after, turns);
    }
    failed_on_low_order(entry, on_stack_secrets);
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
#endif

}  // namespace

int main() {
    // The file's 64 entries of crypto's suites, this program's in every mode.
    auto const counted = vectors::check_file<browser_suite, browser_checker>();
    BOOST_TEST_EQ(counted.entries + other_programs_entries(), 64U);
    // Each key encapsulation and key derivation has 16 of them, 4 per mode, 4 export-only, 12
    // with 257 encryptions each, and 3 exports per entry, from both contexts.
    BOOST_TEST_EQ(counted.entries, 16U);
    for (std::size_t const per_mode : counted.modes) {
        BOOST_TEST_EQ(per_mode, 4U);
    }
    BOOST_TEST_EQ(counted.export_only, 4U);
    BOOST_TEST_EQ(counted.encryptions, 12U * 257U);
    BOOST_TEST_EQ(counted.exports, 16U * 3U * 2U);
#if WEBCPP_TEST_HPKE_KEM_ID == 0x0020 && WEBCPP_TEST_HPKE_KDF_ID == 0x0001
    BOOST_TEST(static_seal.code == crypto::error::cannot_suspend);
    BOOST_TEST(static_seal.untouched);
    cancelled();
    cancelled_at_each_turn();
#endif
    return webcpp::test::exit_status(boost::report_errors());
}
