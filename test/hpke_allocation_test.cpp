// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// HPKE allocates nothing (design D10) and caps no input (owner decision 6, design D4), on the
// backends that allocate nothing: X25519 on libsodium with each AEAD on BearSSL
// (hpke::backends<sodium, bearssl>) and ChaCha20-Poly1305 on libsodium, and P-256 wholly on
// BearSSL. OpenSSL's AES-GCM, natively AES-GCM's default, allocates its own context on the C heap,
// as its page says, and is left out.
// - For every suite of the 32 (two key encapsulations by two key derivations by four ciphers):
//   derive_from_seed, both setups in base and auth_psk mode, a seal, an open, a refused open and
//   both exports make no call of operator new, nor of the C library's allocator where the target
//   lets a program count it; a control proves the counter moves.
// - Long inputs: an application_info of 4 KiB, 64 KiB and 1 MiB, an associated data, a
//   pre-shared key id and an export purpose of 64 KiB round-trip with no allocation, and the key
//   schedule's values and the exported secret equal a second computation that joins each labeled
//   input on the heap and calls webcpp::hash's single-buffer hkdf_extract and hkdf_expand (its
//   pieces form on the one joined piece, for an expand info beyond the single-buffer form's cap),
//   which pins the labels and their order.

#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>
#include <webcpp/hash/hkdf.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/counting.hpp"

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <type_traits>
#include <vector>

namespace {

namespace crypto = webcpp::crypto;
namespace hpke = crypto::public_key_encryption::hpke;
using access = crypto::detail::hpke_access;

/** P-256 wholly on BearSSL; X25519 on libsodium beside BearSSL's AEADs. */
template <class KeyEncapsulation, class Cipher>
using counted_backends = std::conditional_t<
    std::is_same_v<KeyEncapsulation, hpke::key_encapsulation::p256_hkdf_sha256>,
    crypto::backends::bearssl,
    std::conditional_t<std::is_same_v<Cipher, hpke::cipher::chacha20_poly1305>,
                       crypto::backends::sodium,
                       hpke::backends<crypto::backends::sodium, crypto::backends::bearssl>>>;

template <class KeyEncapsulation, class KeyDerivation, class Cipher>
using counted_suite = hpke::suite<KeyEncapsulation, KeyDerivation, Cipher,
                                  counted_backends<KeyEncapsulation, Cipher>>;

/** The plaintext's size. */
constexpr std::size_t plaintext_size = 1000;

/** The inputs of one round trip, allocated before the counted window. */
struct inputs {
    std::vector<std::uint8_t> info;
    std::vector<std::uint8_t> associated_data;
    std::vector<std::uint8_t> psk_key = std::vector<std::uint8_t>(32, 0x42);
    std::vector<std::uint8_t> psk_id = std::vector<std::uint8_t>(7, 0x49);
    std::vector<std::uint8_t> purpose;
    std::vector<std::uint8_t> plaintext = std::vector<std::uint8_t>(plaintext_size, 0x50);
};

/** Bytes of a length, each its index's low byte. */
std::vector<std::uint8_t> counting_bytes(std::size_t length) {
    std::vector<std::uint8_t> made(length);
    for (std::size_t index = 0; index < length; ++index) {
        made[index] = static_cast<std::uint8_t>(index);
    }
    return made;
}

/**
 * Both setups, base or auth_psk, a seal, an open, a refused open and both exports, which the
 * caller counts.
 */
template <class Suite>
void round_trip(inputs const& in, bool authenticated,
                typename Suite::recipient_keypair_type const& recipient,
                typename Suite::sender_keypair_type const& sender_keypair) {
    auto const recipient_public_key = recipient.public_key();
    auto const sender_public_key = sender_keypair.public_key();
    if (!BOOST_TEST(recipient_public_key.has_value() && sender_public_key.has_value())) {
        return;
    }
    hpke::pre_shared_key const pre_shared_key{.key = in.psk_key, .id = in.psk_id};
    auto sender = authenticated ? Suite::begin_sending(*recipient_public_key, in.info,
                                                       pre_shared_key, sender_keypair)
                                : Suite::begin_sending(*recipient_public_key, in.info);
    if (!BOOST_TEST(sender.has_value())) {
        return;
    }
    auto receiver = authenticated
                        ? Suite::begin_receiving(sender->encapsulated_key(), recipient, in.info,
                                                 pre_shared_key, *sender_public_key)
                        : Suite::begin_receiving(sender->encapsulated_key(), recipient, in.info);
    if (!BOOST_TEST(receiver.has_value())) {
        return;
    }
    if constexpr (hpke::sealing_cipher<typename Suite::cipher_type>) {
        // On the stack: the window counts every allocation.
        std::array<std::uint8_t, plaintext_size + Suite::tag_size> ciphertext{};
        std::array<std::uint8_t, plaintext_size> opened{};
        BOOST_TEST(sender->seal(in.associated_data, in.plaintext, ciphertext).has_value());
        BOOST_TEST(receiver->open(in.associated_data, ciphertext, opened).has_value());
        BOOST_TEST(std::ranges::equal(opened, in.plaintext));
        BOOST_TEST(receiver->open(in.associated_data, ciphertext, opened).error() ==
                   crypto::error::authentication_failed);
    }
    auto const sent = sender->template export_secret<64>(in.purpose);
    std::array<std::uint8_t, 64> received{};
    BOOST_TEST(receiver->export_secret(in.purpose, received).has_value());
    BOOST_TEST(sent.has_value() && std::ranges::equal(sent->bytes(), received));
    auto const moved = std::move(*receiver);
    BOOST_TEST(moved.export_secret(in.purpose, received).has_value());
}

/**
 * A round trip with no allocation: derived key pairs, both setups in base and auth_psk mode, a
 * seal, an open, a refused open and both exports.
 */
template <class Suite>
void expect_no_allocation(inputs const& in) {
    std::array<std::uint8_t, 32> const recipient_seed{1};
    std::array<std::uint8_t, 32> const sender_seed{2};
    std::size_t const before = webcpp::test::allocations();
    {
        auto const recipient = Suite::derive_from_seed(recipient_seed);
        auto const sender_keypair = Suite::derive_from_seed(sender_seed);
        if (!BOOST_TEST(recipient.has_value() && sender_keypair.has_value())) {
            return;
        }
        for (bool const authenticated : {false, true}) {
            round_trip<Suite>(in, authenticated, *recipient, *sender_keypair);
        }
    }
    BOOST_TEST_EQ(webcpp::test::allocations(), before);
}

/** The joined labeled input of RFC 9180's LabeledExtract, on the heap. */
template <class Suite>
std::vector<std::uint8_t> joined_extract_input(std::string_view label,
                                               std::span<std::uint8_t const> input) {
    auto const& suite_identifier = crypto::detail::hpke_suite_identifier<Suite>;
    std::vector<std::uint8_t> joined{'H', 'P', 'K', 'E', '-', 'v', '1'};
    joined.insert(joined.end(), suite_identifier.begin(), suite_identifier.end());
    joined.insert(joined.end(), label.begin(), label.end());
    joined.insert(joined.end(), input.begin(), input.end());
    return joined;
}

/** The joined labeled info of RFC 9180's LabeledExpand, on the heap. */
template <class Suite>
std::vector<std::uint8_t> joined_expand_info(std::size_t length, std::string_view label,
                                             std::span<std::uint8_t const> info) {
    std::vector<std::uint8_t> joined{
        static_cast<std::uint8_t>(length >> 8U),
        static_cast<std::uint8_t>(length & 0xffU),
    };
    auto const rest = joined_extract_input<Suite>(label, info);
    joined.insert(joined.end(), rest.begin(), rest.end());
    return joined;
}

/** HKDF-Extract on the joined input, by the single-buffer form. */
template <class Suite>
std::vector<std::uint8_t> joined_extract(std::span<std::uint8_t const> salt, std::string_view label,
                                         std::span<std::uint8_t const> input) {
    using hmac = Suite::key_derivation_type::hmac_type;
    auto const joined = joined_extract_input<Suite>(label, input);
    auto const extracted =
        webcpp::hash::hkdf_extract<hmac>(salt, std::span<std::uint8_t const>(joined));
    if (!BOOST_TEST(extracted.has_value())) {
        return {};
    }
    return {extracted->begin(), extracted->end()};
}

/**
 * HKDF-Expand on the joined info: the single-buffer form within its cap, the pieces form on the
 * one joined piece beyond it.
 */
template <class Suite>
std::vector<std::uint8_t> joined_expand(std::span<std::uint8_t const> pseudorandom_key,
                                        std::string_view label, std::span<std::uint8_t const> info,
                                        std::size_t length) {
    using hmac = Suite::key_derivation_type::hmac_type;
    auto const joined = joined_expand_info<Suite>(length, label, info);
    std::vector<std::uint8_t> output(length);
    if (joined.size() <= webcpp::hash::hkdf_max_application_info_size) {
        BOOST_TEST(webcpp::hash::hkdf_expand<hmac>(output, pseudorandom_key,
                                                   std::span<std::uint8_t const>(joined))
                       .has_value());
    } else {
        BOOST_TEST(webcpp::hash::hkdf_expand<hmac>(output, pseudorandom_key,
                                                   webcpp::hash::byte_pieces{joined})
                       .has_value());
    }
    return output;
}

/** The key schedule and an export of long inputs, against the joined computation. */
template <class Suite>
void check_long_inputs(inputs const& in) {
    constexpr std::size_t hash_size = Suite::key_derivation_type::hash_size;
    std::array<std::uint8_t, 32> const recipient_seed{3};
    std::array<std::uint8_t, 32> const ephemeral_seed{4};
    auto const recipient = Suite::derive_from_seed(recipient_seed);
    if (!BOOST_TEST(recipient.has_value())) {
        return;
    }
    hpke::pre_shared_key const pre_shared_key{.key = in.psk_key, .id = in.psk_id};
    auto sender = access::begin_sending_with_ephemeral_seed<Suite>(
        ephemeral_seed, *recipient->public_key(), in.info, &pre_shared_key, nullptr);
    if (!BOOST_TEST(sender.has_value())) {
        return;
    }
    auto const shared_secret = crypto::detail::hpke_setup<Suite>::dhkem::decapsulate(
        sender->encapsulated_key(), *recipient, nullptr);
    if (!BOOST_TEST(shared_secret.has_value())) {
        return;
    }
    auto const schedule = crypto::detail::hpke_key_schedule<Suite>(0x01, shared_secret->bytes(),
                                                                   in.info, in.psk_key, in.psk_id);
    if (!BOOST_TEST(schedule.has_value())) {
        return;
    }
    std::vector<std::uint8_t> context{0x01};
    auto const psk_id_hash = joined_extract<Suite>({}, "psk_id_hash", in.psk_id);
    auto const info_hash = joined_extract<Suite>({}, "info_hash", in.info);
    context.insert(context.end(), psk_id_hash.begin(), psk_id_hash.end());
    context.insert(context.end(), info_hash.begin(), info_hash.end());
    BOOST_TEST(std::ranges::equal(schedule->key_schedule_context, context));
    auto const secret = joined_extract<Suite>(shared_secret->bytes(), "secret", in.psk_key);
    BOOST_TEST(std::ranges::equal(schedule->secret.bytes(), secret));
    auto const exporter_secret = joined_expand<Suite>(secret, "exp", context, hash_size);
    BOOST_TEST(std::ranges::equal(schedule->exporter_secret.bytes(), exporter_secret));
    if constexpr (hpke::sealing_cipher<typename Suite::cipher_type>) {
        BOOST_TEST(std::ranges::equal(
            schedule->aead_material.key.bytes(),
            joined_expand<Suite>(secret, "key", context, Suite::cipher_type::key_size)));
        BOOST_TEST(std::ranges::equal(
            schedule->aead_material.base_nonce,
            joined_expand<Suite>(secret, "base_nonce", context, Suite::cipher_type::nonce_size)));
    }
    auto const exported = sender->template export_secret<48>(in.purpose);
    if (BOOST_TEST(exported.has_value())) {
        BOOST_TEST(std::ranges::equal(
            exported->bytes(), joined_expand<Suite>(exporter_secret, "sec", in.purpose, 48)));
    }
}

/** Every check of one suite, with short inputs and with long ones. */
template <class Suite>
void check_suite(std::vector<inputs> const& every_input) {
    for (inputs const& in : every_input) {
        expect_no_allocation<Suite>(in);
        check_long_inputs<Suite>(in);
    }
}

template <class KeyEncapsulation, class KeyDerivation>
void check_ciphers(std::vector<inputs> const& every_input) {
    check_suite<counted_suite<KeyEncapsulation, KeyDerivation, hpke::cipher::aes128_gcm>>(
        every_input);
    check_suite<counted_suite<KeyEncapsulation, KeyDerivation, hpke::cipher::aes256_gcm>>(
        every_input);
    check_suite<counted_suite<KeyEncapsulation, KeyDerivation, hpke::cipher::chacha20_poly1305>>(
        every_input);
    check_suite<counted_suite<KeyEncapsulation, KeyDerivation, hpke::cipher::export_only>>(
        every_input);
}

}  // namespace

int main() {
    namespace kem = hpke::key_encapsulation;
    namespace kdf = hpke::key_derivation;
    // The control: the counter moves.
    std::size_t const before = webcpp::test::allocations();
    {
        std::vector<std::uint8_t> const counted(1);
        BOOST_TEST_EQ(counted.size(), 1U);
    }
    BOOST_TEST_GT(webcpp::test::allocations(), before);

    constexpr std::size_t kibibyte = 1024;
    std::vector<inputs> every_input;
    every_input.push_back({
        .info = counting_bytes(20),
        .associated_data = counting_bytes(7),
        .purpose = counting_bytes(11),
    });
    for (std::size_t const info_size : {4 * kibibyte, 64 * kibibyte, 1024 * kibibyte}) {
        every_input.push_back({
            .info = counting_bytes(info_size),
            .associated_data = counting_bytes(64 * kibibyte),
            .psk_id = counting_bytes(64 * kibibyte),
            .purpose = counting_bytes(64 * kibibyte),
        });
    }
    check_ciphers<kem::x25519_hkdf_sha256, kdf::hkdf_sha256>(every_input);
    check_ciphers<kem::x25519_hkdf_sha256, kdf::hkdf_sha512>(every_input);
    check_ciphers<kem::p256_hkdf_sha256, kdf::hkdf_sha256>(every_input);
    check_ciphers<kem::p256_hkdf_sha256, kdf::hkdf_sha512>(every_input);
    return webcpp::test::exit_status(boost::report_errors());
}
