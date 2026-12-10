// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// RFC 9180's test vectors (cfrg/draft-irtf-cfrg-hpke at 5f503c5, test-vectors.json, read at run
// time from third_party/libs/hpke), the 64 entries of the suites crypto has: KEM 0x0010 or 0x0020,
// KDF 0x0001 or 0x0003, any AEAD, the four modes. A program that includes this header is built
// with WEBCPP_TEST_HPKE, the submodule's directory, and links Boost.JSON.
//
// Each entry is checked through every path (design D11):
// - derive_from_seed(ikmR), and ikmS and ikmE, give pkRm, pkSm and pkEm, and their secret()
//   gives skRm, skSm and skEm byte for byte (X25519's unclamped, ruling R7; their clamped forms
//   are equal too, and from_secret(secret()) gives the same key pair);
// - the key encapsulation with the ephemeral key pair gives shared_secret and enc, and the
//   decapsulation the same shared secret;
// - the key schedule gives key_schedule_context, secret, key, base_nonce and exporter_secret;
// - the sender set up through the test seam with ikmE gives enc, and seals the entry's
//   encryptions in order on one context, each giving its ct; the recipient set up through the
//   public begin_receiving opens them in order, each giving its pt;
// - the three exports give exported_value from both contexts, by both forms of export_secret.

#ifndef WEBCPP_TEST_CRYPTO_SUPPORT_HPKE_VECTORS_HPP
#define WEBCPP_TEST_CRYPTO_SUPPORT_HPKE_VECTORS_HPP

#include <webcpp/crypto/public_key_encryption/hpke.hpp>

#include "hex.hpp"
#include "test_data.hpp"

#include <boost/core/lightweight_test.hpp>
#include <boost/json.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace webcpp::test::hpke_vectors {

namespace hpke = webcpp::crypto::public_key_encryption::hpke;

/** What the checks counted, which the program compares with the file's known numbers. */
struct counts {
    /** Entries checked. */
    std::size_t entries = 0;
    /** Entries per mode, 0 to 3. */
    std::array<std::size_t, 4> modes{};
    /** Encryptions sealed and opened. */
    std::size_t encryptions = 0;
    /** Exports checked, on both contexts. */
    std::size_t exports = 0;
    /** Export-only entries. */
    std::size_t export_only = 0;
};

/** The bytes of a hex field of an entry; an absent field is empty. */
inline std::vector<std::uint8_t> field(boost::json::object const& entry, std::string_view name) {
    auto const* value = entry.if_contains(name);
    if (value == nullptr) {
        return {};
    }
    return from_hex(std::string_view(value->as_string()));
}

/** Whether two byte ranges are equal. */
template <class First, class Second>
bool same_bytes(First const& first, Second const& second) {
    return std::ranges::equal(std::span<std::uint8_t const>(first),
                              std::span<std::uint8_t const>(second));
}

/** RFC 7748's clamping of an X25519 secret key. */
inline std::vector<std::uint8_t> clamped(std::span<std::uint8_t const> secret_key) {
    std::vector<std::uint8_t> clamped_key(secret_key.begin(), secret_key.end());
    clamped_key[0] = static_cast<std::uint8_t>(clamped_key[0] & 248U);
    clamped_key[31] = static_cast<std::uint8_t>((clamped_key[31] & 127U) | 64U);
    return clamped_key;
}

/** The serialized public key of a key pair. */
template <class Keypair>
std::vector<std::uint8_t> public_bytes(Keypair const& key_pair) {
    auto const public_key = key_pair.public_key();
    if (!BOOST_TEST(public_key.has_value())) {
        return {};
    }
    auto const serialized = webcpp::crypto::detail::hpke_serialized(*public_key);
    return {serialized.begin(), serialized.end()};
}

/**
 * A key pair derived from an entry's seed, checked against its public and secret keys; empty when
 * it fails, the failure counted.
 */
template <class Suite>
boost::system::result<typename Suite::recipient_keypair_type> derived(
    boost::json::object const& entry, std::string_view seed_name, std::string_view public_name,
    std::string_view secret_name) {
    using key_encapsulation = Suite::key_encapsulation_type;
    auto const seed = field(entry, seed_name);
    auto key_pair = Suite::derive_from_seed(seed);
    if (!BOOST_TEST(key_pair.has_value())) {
        return key_pair;
    }
    BOOST_TEST(same_bytes(public_bytes(*key_pair), field(entry, public_name)));
    auto const secret_key = key_pair->secret();
    if (!BOOST_TEST(secret_key.has_value())) {
        return key_pair;
    }
    auto const expected_secret = field(entry, secret_name);
    BOOST_TEST(same_bytes(secret_key->bytes(), expected_secret));
    if constexpr (key_encapsulation::id == 0x0020) {
        BOOST_TEST(same_bytes(clamped(secret_key->bytes()), clamped(expected_secret)));
    }
    // from_secret(secret()) gives the same key pair (ruling R7).
    auto const again = Suite::recipient_keypair_type::from_secret(secret_key->bytes());
    if (BOOST_TEST(again.has_value())) {
        BOOST_TEST(same_bytes(public_bytes(*again), field(entry, public_name)));
    }
    return key_pair;
}

/** The key schedule's values, computed again from the shared secret, against the entry's. */
template <class Suite>
void check_schedule(boost::json::object const& entry, std::uint8_t mode,
                    std::span<std::uint8_t const> shared_secret) {
    auto const info = field(entry, "info");
    auto const psk = field(entry, "psk");
    auto const psk_id = field(entry, "psk_id");
    auto const schedule =
        webcpp::crypto::detail::hpke_key_schedule<Suite>(mode, shared_secret, info, psk, psk_id);
    if (!BOOST_TEST(schedule.has_value())) {
        return;
    }
    BOOST_TEST(same_bytes(schedule->key_schedule_context, field(entry, "key_schedule_context")));
    BOOST_TEST(same_bytes(schedule->secret.bytes(), field(entry, "secret")));
    BOOST_TEST(same_bytes(schedule->exporter_secret.bytes(), field(entry, "exporter_secret")));
    if constexpr (hpke::sealing_cipher<typename Suite::cipher_type>) {
        BOOST_TEST(same_bytes(schedule->aead_material.key.bytes(), field(entry, "key")));
        BOOST_TEST(same_bytes(schedule->aead_material.base_nonce, field(entry, "base_nonce")));
    } else {
        BOOST_TEST(field(entry, "key").empty());
        BOOST_TEST(field(entry, "base_nonce").empty());
    }
}

/** The entry's encryptions, sealed and opened in order on one context each. */
template <class Suite>
void check_encryptions(boost::json::object const& entry,
                       typename Suite::sender_context_type& sender,
                       typename Suite::recipient_context_type& recipient, counts& counted) {
    for (auto const& encryption_value : entry.at("encryptions").as_array()) {
        auto const& encryption = encryption_value.as_object();
        auto const associated_data = field(encryption, "aad");
        auto const plaintext = field(encryption, "pt");
        auto const ciphertext = field(encryption, "ct");
        std::vector<std::uint8_t> sealed(plaintext.size() + Suite::tag_size);
        BOOST_TEST(sender.seal(associated_data, plaintext, sealed).has_value());
        BOOST_TEST(same_bytes(sealed, ciphertext));
        std::vector<std::uint8_t> opened(ciphertext.size() - Suite::tag_size);
        BOOST_TEST(recipient.open(associated_data, ciphertext, opened).has_value());
        BOOST_TEST(same_bytes(opened, plaintext));
        ++counted.encryptions;
    }
}

/** The entry's exports, from both contexts, by both forms. */
template <class Suite>
void check_exports(boost::json::object const& entry,
                   typename Suite::sender_context_type const& sender,
                   typename Suite::recipient_context_type const& recipient, counts& counted) {
    for (auto const& export_value : entry.at("exports").as_array()) {
        auto const& exported = export_value.as_object();
        auto const purpose = field(exported, "exporter_context");
        auto const expected = field(exported, "exported_value");
        auto const length = static_cast<std::size_t>(exported.at("L").as_int64());
        for (int side = 0; side < 2; ++side) {
            std::vector<std::uint8_t> output(length);
            auto const done = side == 0 ? sender.export_secret(purpose, output)
                                        : recipient.export_secret(purpose, output);
            BOOST_TEST(done.has_value());
            BOOST_TEST(same_bytes(output, expected));
            ++counted.exports;
        }
        if (length == 32) {
            auto const fixed = hpke::export_secret<32>(recipient, purpose);
            if (BOOST_TEST(fixed.has_value())) {
                BOOST_TEST(same_bytes(fixed->bytes(), expected));
            }
        }
    }
}

/** The key encapsulation of an entry, both ways: its shared secret and its encapsulated key. */
template <class Suite>
void check_encapsulation(boost::json::object const& entry,
                         typename Suite::recipient_keypair_type const& recipient_keypair,
                         typename Suite::recipient_keypair_type const& ephemeral_keypair,
                         typename Suite::sender_keypair_type const* sender_keypair,
                         typename Suite::public_key_type const& recipient_public_key,
                         typename Suite::public_key_type const* sender_public_key) {
    using dhkem = webcpp::crypto::detail::hpke_setup<Suite>::dhkem;
    auto const encapsulated =
        dhkem::encapsulate(recipient_public_key, ephemeral_keypair, sender_keypair);
    if (!BOOST_TEST(encapsulated.has_value())) {
        return;
    }
    auto const shared_secret = field(entry, "shared_secret");
    BOOST_TEST(same_bytes(encapsulated->shared_secret.bytes(), shared_secret));
    BOOST_TEST(same_bytes(encapsulated->encapsulated_key.bytes(), field(entry, "enc")));
    auto const decapsulated =
        dhkem::decapsulate(encapsulated->encapsulated_key, recipient_keypair, sender_public_key);
    if (BOOST_TEST(decapsulated.has_value())) {
        BOOST_TEST(same_bytes(decapsulated->bytes(), shared_secret));
    }
}

/** The recipient's context of an entry, set up through the public call of its mode. */
template <class Suite>
boost::system::result<typename Suite::recipient_context_type> received(
    boost::json::object const& entry, std::uint8_t mode,
    typename Suite::recipient_keypair_type const& recipient_keypair,
    hpke::pre_shared_key const& pre_shared_key,
    typename Suite::public_key_type const& sender_public_key) {
    auto const info = field(entry, "info");
    auto const encapsulated_key = Suite::encapsulated_key_type::from_bytes(field(entry, "enc"));
    if (!BOOST_TEST(encapsulated_key.has_value())) {
        return encapsulated_key.error();
    }
    switch (mode) {
        case 1:
            return Suite::begin_receiving(*encapsulated_key, recipient_keypair, info,
                                          pre_shared_key);
        case 2:
            return Suite::begin_receiving(*encapsulated_key, recipient_keypair, info,
                                          sender_public_key);
        case 3:
            return Suite::begin_receiving(*encapsulated_key, recipient_keypair, info,
                                          pre_shared_key, sender_public_key);
        default: return Suite::begin_receiving(*encapsulated_key, recipient_keypair, info);
    }
}

/** One entry of a suite, through every path. */
template <class Suite>
void check_entry(boost::json::object const& entry, counts& counted) {
    using access = webcpp::crypto::detail::hpke_access;
    auto const mode = static_cast<std::uint8_t>(entry.at("mode").as_int64());
    bool const with_key = (mode & 1U) != 0;
    bool const with_sender = (mode & 2U) != 0;
    auto const recipient_keypair = derived<Suite>(entry, "ikmR", "pkRm", "skRm");
    auto const ephemeral_keypair = derived<Suite>(entry, "ikmE", "pkEm", "skEm");
    auto const sender_keypair = with_sender ? derived<Suite>(entry, "ikmS", "pkSm", "skSm")
                                            : Suite::derive_from_seed(field(entry, "ikmR"));
    if (!recipient_keypair || !ephemeral_keypair || !sender_keypair) {
        return;
    }
    auto const recipient_public_key = recipient_keypair->public_key();
    auto const sender_public_key = sender_keypair->public_key();
    if (!BOOST_TEST(recipient_public_key.has_value() && sender_public_key.has_value())) {
        return;
    }
    check_encapsulation<Suite>(entry, *recipient_keypair, *ephemeral_keypair,
                               with_sender ? &*sender_keypair : nullptr, *recipient_public_key,
                               with_sender ? &*sender_public_key : nullptr);
    check_schedule<Suite>(entry, mode, field(entry, "shared_secret"));
    // The contexts: the sender through the seam, the recipient through the public call.
    auto const psk = field(entry, "psk");
    auto const psk_id = field(entry, "psk_id");
    hpke::pre_shared_key const pre_shared_key{.key = psk, .id = psk_id};
    auto sender = access::begin_sending_with_ephemeral_seed<Suite>(
        field(entry, "ikmE"), *recipient_public_key, field(entry, "info"),
        with_key ? &pre_shared_key : nullptr, with_sender ? &*sender_keypair : nullptr);
    auto recipient =
        received<Suite>(entry, mode, *recipient_keypair, pre_shared_key, *sender_public_key);
    if (!BOOST_TEST(sender.has_value() && recipient.has_value())) {
        return;
    }
    BOOST_TEST(same_bytes(sender->encapsulated_key().bytes(), field(entry, "enc")));
    if constexpr (hpke::sealing_cipher<typename Suite::cipher_type>) {
        check_encryptions<Suite>(entry, *sender, *recipient, counted);
    } else {
        auto const& encryptions = entry.at("encryptions").as_array();
        BOOST_TEST(encryptions.empty());
        ++counted.export_only;
    }
    check_exports<Suite>(entry, *sender, *recipient, counted);
    ++counted.entries;
    ++counted.modes[mode];
}

/** The checker of an entry through every path of a native backend: `check_entry`. */
template <class Suite>
struct entry_checker {
    /** Checks one entry. */
    static void check(boost::json::object const& entry, counts& counted) {
        check_entry<Suite>(entry, counted);
    }
};

/**
 * The suite of an entry's identifiers, by the program's choice of backends: `SuiteOf<K, D, C>`,
 * checked by `Checker<Suite>::check`.
 */
template <template <class, class, class> class SuiteOf, template <class> class Checker,
          class KeyEncapsulation, class KeyDerivation>
void by_cipher(boost::json::object const& entry, counts& counted) {
    switch (entry.at("aead_id").as_int64()) {
        case 0x0001:
            Checker<SuiteOf<KeyEncapsulation, KeyDerivation, hpke::cipher::aes128_gcm>>::check(
                entry, counted);
            break;
        case 0x0002:
            Checker<SuiteOf<KeyEncapsulation, KeyDerivation, hpke::cipher::aes256_gcm>>::check(
                entry, counted);
            break;
        case 0x0003:
            Checker<SuiteOf<KeyEncapsulation, KeyDerivation,
                            hpke::cipher::chacha20_poly1305>>::check(entry, counted);
            break;
        case 0xFFFF:
            Checker<SuiteOf<KeyEncapsulation, KeyDerivation, hpke::cipher::export_only>>::check(
                entry, counted);
            break;
        default: BOOST_ERROR("an AEAD RFC 9180 does not define"); break;
    }
}

/** The key derivation of an entry. */
template <template <class, class, class> class SuiteOf, template <class> class Checker,
          class KeyEncapsulation>
void by_key_derivation(boost::json::object const& entry, counts& counted) {
    if (entry.at("kdf_id").as_int64() == 0x0001) {
        by_cipher<SuiteOf, Checker, KeyEncapsulation, hpke::key_derivation::hkdf_sha256>(entry,
                                                                                         counted);
    } else {
        by_cipher<SuiteOf, Checker, KeyEncapsulation, hpke::key_derivation::hkdf_sha512>(entry,
                                                                                         counted);
    }
}

/**
 * Every entry of the file whose key encapsulation is 0x0010 or 0x0020 and key derivation 0x0001
 * or 0x0003, checked by `Checker` (by default `check_entry`) on the suites `SuiteOf` names; the
 * others are skipped by declaration (crypto has no P-521 or X448).
 */
template <template <class, class, class> class SuiteOf,
          template <class> class Checker = entry_checker>
counts check_file() {
    counts counted;
    auto const text = read_file(std::string(WEBCPP_TEST_HPKE) + "/test-vectors.json");
    boost::system::error_code parse_error;
    auto const document = boost::json::parse(text, parse_error);
    if (!BOOST_TEST(!parse_error)) {
        return counted;
    }
    for (auto const& entry_value : document.as_array()) {
        auto const& entry = entry_value.as_object();
        auto const kem_id = entry.at("kem_id").as_int64();
        auto const kdf_id = entry.at("kdf_id").as_int64();
        if (kdf_id != 0x0001 && kdf_id != 0x0003) {
            continue;
        }
        if (kem_id == 0x0020) {
            by_key_derivation<SuiteOf, Checker, hpke::key_encapsulation::x25519_hkdf_sha256>(
                entry, counted);
        } else if (kem_id == 0x0010) {
            by_key_derivation<SuiteOf, Checker, hpke::key_encapsulation::p256_hkdf_sha256>(entry,
                                                                                           counted);
        }
    }
    return counted;
}

/** The numbers of the file's 64 entries of crypto's suites. */
inline void check_counts(counts const& counted) {
    BOOST_TEST_EQ(counted.entries, 64U);
    for (std::size_t const per_mode : counted.modes) {
        BOOST_TEST_EQ(per_mode, 16U);
    }
    BOOST_TEST_EQ(counted.export_only, 16U);
    BOOST_TEST_EQ(counted.encryptions, 48U * 257U);
    BOOST_TEST_EQ(counted.exports, 64U * 3U * 2U);
}

}  // namespace webcpp::test::hpke_vectors

#endif  // WEBCPP_TEST_CRYPTO_SUPPORT_HPKE_VECTORS_HPP
