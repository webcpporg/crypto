// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// HPKE (RFC 9180) through its public calls, on the default backends, for every suite crypto has
// (two key encapsulations by two key derivations by four ciphers, design D11):
// - the four modes round-trip through begin_sending and begin_receiving, three messages in order
//   on one context each, in place too, an empty message's ciphertext the tag alone; through the
//   single-shot seal and open; through the free forms of hpke; both contexts export the same
//   secrets by both forms of export_secret, the free forms too, for an empty purpose as for one;
// - the refusals: a wrong sender's public key, a wrong pre-shared key or id, a changed associated
//   data, a changed ciphertext and another encapsulated key each fail with
//   authentication_failed, the output zeroed and the sequence number unchanged, the unchanged
//   message opening afterwards; the sizes (invalid_input_size, the output untouched); a context
//   moved from (invalid_state, its encapsulated key zero); an export of no byte or longer than
//   255 * Nh;
// - an X25519 key of small order, as the recipient's key or as the encapsulated key, is
//   weak_public_key; a P-256 encapsulated key off the curve is invalid_public_key;
// - the minimum lengths (ruling R6): a pre-shared key of 31 bytes is invalid_key_size, an empty id
//   invalid_input_size, a seed of 31 bytes invalid_input_size; an encapsulated key of another size
//   invalid_input_size;
// - the sequence number through the test seam: a sender at 2^64 - 2 seals once, then refuses with
//   message_limit_reached, its output untouched; a recipient there opens once, then refuses;
// - an export-only suite sets up and exports in every mode;
// - Marmot's recovery key (marmot-protocol/marmot @ 36757fe, features/account-sync.md, "Recovery
//   key"): its two vectors, the entropy through HKDF-SHA256 with its salt and info, then
//   derive_from_seed, give the document's ikm, sk and pk (ruling B4).

#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>
#include <webcpp/hash/hkdf.hpp>
#include <webcpp/hash/hmac.hpp>
#include <webcpp/secure/constant_time_equal.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/hex.hpp"

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace {

namespace crypto = webcpp::crypto;
namespace hpke = crypto::public_key_encryption::hpke;
using crypto::error;
using access = crypto::detail::hpke_access;

/** The bytes of a text. */
std::vector<std::uint8_t> bytes_of(std::string_view text) {
    return {text.begin(), text.end()};
}

/** Whether every byte is zero. */
bool all_zero(std::span<std::uint8_t const> checked_bytes) {
    return std::ranges::all_of(checked_bytes, [](std::uint8_t byte) { return byte == 0; });
}

/** The four modes. */
enum class mode { base, psk, auth, auth_psk };

constexpr std::array<mode, 4> every_mode{mode::base, mode::psk, mode::auth, mode::auth_psk};

/** Whether a mode takes the pre-shared key. */
constexpr bool keyed(mode checked_mode) {
    return checked_mode == mode::psk || checked_mode == mode::auth_psk;
}

/** Whether a mode authenticates the sender. */
constexpr bool authenticated(mode checked_mode) {
    return checked_mode == mode::auth || checked_mode == mode::auth_psk;
}

/** The parties and inputs of a suite's checks. */
template <class Suite>
struct parties {
    Suite::recipient_keypair_type recipient;
    Suite::sender_keypair_type sender;
    Suite::public_key_type recipient_public_key;
    Suite::public_key_type sender_public_key;
    std::vector<std::uint8_t> info = bytes_of("an HPKE test of webcpp::crypto");
    std::vector<std::uint8_t> psk_key = std::vector<std::uint8_t>(32, 0x42);
    std::vector<std::uint8_t> psk_id = bytes_of("the pre-shared key's id");
};

/** Two fresh key pairs of a suite and their public keys. */
template <class Suite>
std::optional<parties<Suite>> made_parties() {
    auto recipient = Suite::recipient_keypair_type::generate();
    auto sender = Suite::sender_keypair_type::generate();
    if (!BOOST_TEST(recipient.has_value() && sender.has_value())) {
        return std::nullopt;
    }
    auto recipient_public_key = recipient->public_key();
    auto sender_public_key = sender->public_key();
    if (!BOOST_TEST(recipient_public_key.has_value() && sender_public_key.has_value())) {
        return std::nullopt;
    }
    return parties<Suite>{
        std::move(*recipient),
        std::move(*sender),
        *recipient_public_key,
        *sender_public_key,
    };
}

/** A sender set up in a mode. */
template <class Suite>
boost::system::result<typename Suite::sender_context_type> sending(
    mode setup_mode, parties<Suite> const& party, hpke::pre_shared_key const& pre_shared_key) {
    switch (setup_mode) {
        case mode::base: return Suite::begin_sending(party.recipient_public_key, party.info);
        case mode::psk:
            return Suite::begin_sending(party.recipient_public_key, party.info, pre_shared_key);
        case mode::auth:
            return Suite::begin_sending(party.recipient_public_key, party.info, party.sender);
        case mode::auth_psk:
            return Suite::begin_sending(party.recipient_public_key, party.info, pre_shared_key,
                                        party.sender);
    }
    return error::invalid_state;
}

/** A recipient set up in a mode, with the sender's public key given. */
template <class Suite>
boost::system::result<typename Suite::recipient_context_type> receiving(
    mode setup_mode, parties<Suite> const& party,
    typename Suite::encapsulated_key_type const& encapsulated_key,
    hpke::pre_shared_key const& pre_shared_key,
    typename Suite::public_key_type const& sender_public_key) {
    switch (setup_mode) {
        case mode::base:
            return Suite::begin_receiving(encapsulated_key, party.recipient, party.info);
        case mode::psk:
            return Suite::begin_receiving(encapsulated_key, party.recipient, party.info,
                                          pre_shared_key);
        case mode::auth:
            return Suite::begin_receiving(encapsulated_key, party.recipient, party.info,
                                          sender_public_key);
        case mode::auth_psk:
            return Suite::begin_receiving(encapsulated_key, party.recipient, party.info,
                                          pre_shared_key, sender_public_key);
    }
    return error::invalid_state;
}

/** Both contexts export the same secrets, by every form. */
template <class Suite>
void check_exports(typename Suite::sender_context_type const& sender,
                   typename Suite::recipient_context_type const& recipient) {
    for (auto const& purpose : {std::vector<std::uint8_t>{}, bytes_of("response key")}) {
        auto const sent = sender.template export_secret<32>(purpose);
        auto const received = recipient.template export_secret<32>(purpose);
        std::array<std::uint8_t, 32> sent_bytes{};
        std::array<std::uint8_t, 32> received_bytes{};
        BOOST_TEST(sender.export_secret(purpose, sent_bytes).has_value());
        BOOST_TEST(hpke::export_secret(recipient, purpose, received_bytes).has_value());
        auto const free_form = hpke::export_secret<32>(sender, purpose);
        if (!BOOST_TEST(sent.has_value() && received.has_value() && free_form.has_value())) {
            continue;
        }
        BOOST_TEST(webcpp::secure::constant_time_equal(sent->bytes(), received->bytes()));
        BOOST_TEST(std::ranges::equal(sent->bytes(), sent_bytes));
        BOOST_TEST(std::ranges::equal(sent->bytes(), received_bytes));
        BOOST_TEST(std::ranges::equal(sent->bytes(), free_form->bytes()));
    }
    // The longest export, and one byte more (refused, untouched), and none.
    std::vector<std::uint8_t> longest(Suite::max_export_size);
    BOOST_TEST(sender.export_secret({}, longest).has_value());
    std::vector<std::uint8_t> too_long(Suite::max_export_size + 1, 0x5a);
    BOOST_TEST(sender.export_secret({}, too_long).error() == error::invalid_input_size);
    BOOST_TEST(std::ranges::all_of(too_long, [](std::uint8_t byte) { return byte == 0x5a; }));
    BOOST_TEST(recipient.export_secret({}, std::span<std::uint8_t>{}).error() ==
               error::invalid_input_size);
}

/** Three messages, the first empty and the last sealed and opened in place, in order. */
template <class Suite>
void check_messages(typename Suite::sender_context_type& sender,
                    typename Suite::recipient_context_type& recipient) {
    auto const associated_data = bytes_of("Count-0");
    for (std::size_t const length : {std::size_t{0}, std::size_t{29}, std::size_t{100}}) {
        std::vector<std::uint8_t> plaintext(length);
        for (std::size_t index = 0; index < length; ++index) {
            plaintext[index] = static_cast<std::uint8_t>(index * 7U);
        }
        std::vector<std::uint8_t> ciphertext(length + Suite::tag_size);
        if (length == 100) {
            std::ranges::copy(plaintext, ciphertext.begin());
            BOOST_TEST(hpke::seal(sender, associated_data,
                                  std::span<std::uint8_t const>(ciphertext).first(length),
                                  ciphertext)
                           .has_value());
            BOOST_TEST(hpke::open(recipient, associated_data, ciphertext,
                                  std::span(ciphertext).first(length))
                           .has_value());
            BOOST_TEST(std::ranges::equal(std::span(ciphertext).first(length), plaintext));
            continue;
        }
        BOOST_TEST(sender.seal(associated_data, plaintext, ciphertext).has_value());
        std::vector<std::uint8_t> opened(length);
        BOOST_TEST(recipient.open(associated_data, ciphertext, opened).has_value());
        BOOST_TEST(opened == plaintext);
    }
    BOOST_TEST_EQ(access::sequence(sender), 3U);
    BOOST_TEST_EQ(access::sequence(recipient), 3U);
}

/** One mode's round trip, through the contexts and through the single-shot calls. */
template <class Suite>
void check_round_trip(mode setup_mode, parties<Suite> const& party) {
    hpke::pre_shared_key const pre_shared_key{.key = party.psk_key, .id = party.psk_id};
    auto sender = sending(setup_mode, party, pre_shared_key);
    if (!BOOST_TEST(sender.has_value())) {
        return;
    }
    auto recipient = receiving(setup_mode, party, sender->encapsulated_key(), pre_shared_key,
                               party.sender_public_key);
    if (!BOOST_TEST(recipient.has_value())) {
        return;
    }
    check_exports<Suite>(*sender, *recipient);
    if constexpr (hpke::sealing_cipher<typename Suite::cipher_type>) {
        check_messages<Suite>(*sender, *recipient);
        // The single-shot calls, by mode.
        auto const associated_data = bytes_of("single shot");
        auto const plaintext = bytes_of("one message to a public key");
        std::vector<std::uint8_t> ciphertext(plaintext.size() + Suite::tag_size);
        std::vector<std::uint8_t> opened(plaintext.size());
        auto const pkr = party.recipient_public_key;
        boost::system::result<typename Suite::encapsulated_key_type> sealed = error::invalid_state;
        boost::system::result<void> unsealed = error::invalid_state;
        switch (setup_mode) {
            case mode::base:
                sealed = hpke::seal<Suite>(pkr, party.info, associated_data, plaintext, ciphertext);
                if (sealed) {
                    unsealed = hpke::open<Suite>(*sealed, party.recipient, party.info,
                                                 associated_data, ciphertext, opened);
                }
                break;
            case mode::psk:
                sealed = Suite::seal(pkr, party.info, associated_data, plaintext, ciphertext,
                                     pre_shared_key);
                if (sealed) {
                    unsealed = Suite::open(*sealed, party.recipient, party.info, associated_data,
                                           ciphertext, opened, pre_shared_key);
                }
                break;
            case mode::auth:
                sealed = Suite::seal(pkr, party.info, associated_data, plaintext, ciphertext,
                                     party.sender);
                if (sealed) {
                    unsealed = Suite::open(*sealed, party.recipient, party.info, associated_data,
                                           ciphertext, opened, party.sender_public_key);
                }
                break;
            case mode::auth_psk:
                sealed = Suite::seal(pkr, party.info, associated_data, plaintext, ciphertext,
                                     pre_shared_key, party.sender);
                if (sealed) {
                    unsealed =
                        Suite::open(*sealed, party.recipient, party.info, associated_data,
                                    ciphertext, opened, pre_shared_key, party.sender_public_key);
                }
                break;
        }
        BOOST_TEST(sealed.has_value());
        BOOST_TEST(unsealed.has_value());
        BOOST_TEST(opened == plaintext);
    }
}

/**
 * A message that does not open: authentication_failed, the output zeroed, the sequence number
 * unchanged; then the unchanged message opens, when `then_opens`.
 */
template <class Suite>
void check_refused(typename Suite::recipient_context_type& recipient,
                   std::span<std::uint8_t const> associated_data,
                   std::span<std::uint8_t const> ciphertext, bool then_opens,
                   std::span<std::uint8_t const> good_associated_data,
                   std::span<std::uint8_t const> good_ciphertext) {
    auto const before = access::sequence(recipient);
    std::vector<std::uint8_t> opened(ciphertext.size() - Suite::tag_size, 0x5a);
    auto const refused = recipient.open(associated_data, ciphertext, opened);
    BOOST_TEST(!refused.has_value() && refused.error() == error::authentication_failed);
    BOOST_TEST(all_zero(opened));
    BOOST_TEST_EQ(access::sequence(recipient), before);
    if (then_opens) {
        BOOST_TEST(recipient.open(good_associated_data, good_ciphertext, opened).has_value());
        BOOST_TEST_EQ(access::sequence(recipient), before + 1);
    }
}

/** A recipient set up with one input other than the sender's: its open is refused. */
template <class Suite>
void check_wrong_setup(mode setup_mode, parties<Suite> const& party,
                       typename Suite::encapsulated_key_type const& encapsulated_key,
                       hpke::pre_shared_key const& pre_shared_key,
                       typename Suite::public_key_type const& sender_public_key,
                       std::span<std::uint8_t const> associated_data,
                       std::span<std::uint8_t const> ciphertext) {
    auto wrong = receiving(setup_mode, party, encapsulated_key, pre_shared_key, sender_public_key);
    if (BOOST_TEST(wrong.has_value())) {
        check_refused<Suite>(*wrong, associated_data, ciphertext, false, {}, {});
    }
}

/** The refusals of a sealing suite in one mode. */
template <class Suite>
void check_refusals_in(mode setup_mode, parties<Suite> const& party) {
    hpke::pre_shared_key const pre_shared_key{.key = party.psk_key, .id = party.psk_id};
    auto const associated_data = bytes_of("associated");
    auto const plaintext = bytes_of("a message");
    auto sender = sending(setup_mode, party, pre_shared_key);
    auto other_sender = sending(setup_mode, party, pre_shared_key);
    if (!BOOST_TEST(sender.has_value() && other_sender.has_value())) {
        return;
    }
    std::vector<std::uint8_t> ciphertext(plaintext.size() + Suite::tag_size);
    BOOST_TEST(sender->seal(associated_data, plaintext, ciphertext).has_value());
    auto recipient = receiving(setup_mode, party, sender->encapsulated_key(), pre_shared_key,
                               party.sender_public_key);
    if (!BOOST_TEST(recipient.has_value())) {
        return;
    }
    // A changed associated data, then a changed last byte, then the message itself.
    check_refused<Suite>(*recipient, bytes_of("associateD"), ciphertext, false, {}, {});
    auto changed = ciphertext;
    changed.back() ^= 0x01U;
    check_refused<Suite>(*recipient, associated_data, changed, true, associated_data, ciphertext);
    // Another encapsulated key: a context of another sender.
    check_wrong_setup<Suite>(setup_mode, party, other_sender->encapsulated_key(), pre_shared_key,
                             party.sender_public_key, associated_data, ciphertext);
    if (authenticated(setup_mode)) {
        // The recipient's own public key is not the sender's.
        check_wrong_setup<Suite>(setup_mode, party, sender->encapsulated_key(), pre_shared_key,
                                 party.recipient_public_key, associated_data, ciphertext);
    }
    if (keyed(setup_mode)) {
        auto other_key = party.psk_key;
        other_key[0] ^= 0x01U;
        auto other_id = party.psk_id;
        other_id.push_back(0);
        check_wrong_setup<Suite>(setup_mode, party, sender->encapsulated_key(),
                                 hpke::pre_shared_key{.key = other_key, .id = party.psk_id},
                                 party.sender_public_key, associated_data, ciphertext);
        check_wrong_setup<Suite>(setup_mode, party, sender->encapsulated_key(),
                                 hpke::pre_shared_key{.key = party.psk_key, .id = other_id},
                                 party.sender_public_key, associated_data, ciphertext);
    }
}

/** The refusals of a sealing suite, in the modes they apply to. */
template <class Suite>
void check_refusals(parties<Suite> const& party) {
    for (mode const setup_mode : every_mode) {
        check_refusals_in<Suite>(setup_mode, party);
    }
}

/** The size refusals of a context, which leave the output untouched. */
template <class Suite>
void check_sizes(parties<Suite> const& party) {
    auto sender = Suite::begin_sending(party.recipient_public_key, party.info);
    if (!BOOST_TEST(sender.has_value())) {
        return;
    }
    auto recipient =
        Suite::begin_receiving(sender->encapsulated_key(), party.recipient, party.info);
    if (!BOOST_TEST(recipient.has_value())) {
        return;
    }
    auto const plaintext = bytes_of("sized");
    for (std::size_t const wrong :
         {plaintext.size() + Suite::tag_size - 1, plaintext.size() + Suite::tag_size + 1}) {
        std::vector<std::uint8_t> ciphertext(wrong, 0x5a);
        BOOST_TEST(sender->seal({}, plaintext, ciphertext).error() == error::invalid_input_size);
        BOOST_TEST(std::ranges::all_of(ciphertext, [](std::uint8_t byte) { return byte == 0x5a; }));
    }
    BOOST_TEST_EQ(access::sequence(*sender), 0U);
    std::vector<std::uint8_t> short_ciphertext(Suite::tag_size - 1);
    std::vector<std::uint8_t> none;
    BOOST_TEST(recipient->open({}, short_ciphertext, none).error() == error::invalid_input_size);
    std::vector<std::uint8_t> ciphertext(plaintext.size() + Suite::tag_size);
    std::vector<std::uint8_t> wrong_plaintext(plaintext.size() + 1, 0x5a);
    BOOST_TEST(recipient->open({}, ciphertext, wrong_plaintext).error() ==
               error::invalid_input_size);
    BOOST_TEST(
        std::ranges::all_of(wrong_plaintext, [](std::uint8_t byte) { return byte == 0x5a; }));
}

/** The last message of a context, through the seam. */
template <class Suite>
void check_sequence_limit(parties<Suite> const& party) {
    constexpr std::uint64_t last = std::numeric_limits<std::uint64_t>::max() - 1;
    auto sender = Suite::begin_sending(party.recipient_public_key, party.info);
    if (!BOOST_TEST(sender.has_value())) {
        return;
    }
    auto recipient =
        Suite::begin_receiving(sender->encapsulated_key(), party.recipient, party.info);
    if (!BOOST_TEST(recipient.has_value())) {
        return;
    }
    access::set_sequence(*sender, last);
    access::set_sequence(*recipient, last);
    auto const plaintext = bytes_of("the last message");
    std::vector<std::uint8_t> ciphertext(plaintext.size() + Suite::tag_size);
    BOOST_TEST(sender->seal({}, plaintext, ciphertext).has_value());
    std::vector<std::uint8_t> untouched(plaintext.size() + Suite::tag_size, 0x5a);
    BOOST_TEST(sender->seal({}, plaintext, untouched).error() == error::message_limit_reached);
    BOOST_TEST(std::ranges::all_of(untouched, [](std::uint8_t byte) { return byte == 0x5a; }));
    std::vector<std::uint8_t> opened(plaintext.size());
    // A failed open does not advance: the message still opens after it.
    auto changed = ciphertext;
    changed.front() ^= 0x80U;
    BOOST_TEST(recipient->open({}, changed, opened).error() == error::authentication_failed);
    BOOST_TEST(recipient->open({}, ciphertext, opened).has_value());
    BOOST_TEST(opened == plaintext);
    BOOST_TEST(recipient->open({}, ciphertext, opened).error() == error::message_limit_reached);
    // Exports go on: they do not touch the sequence number.
    BOOST_TEST(sender->template export_secret<16>({}).has_value());
}

/** A context moved from refuses every call; its encapsulated key is zero. */
template <class Suite>
void check_moved(parties<Suite> const& party) {
    auto sender = Suite::begin_sending(party.recipient_public_key, party.info);
    if (!BOOST_TEST(sender.has_value())) {
        return;
    }
    auto const sent_key = sender->encapsulated_key();
    auto recipient = Suite::begin_receiving(sent_key, party.recipient, party.info);
    if (!BOOST_TEST(recipient.has_value())) {
        return;
    }
    auto moved_sender = std::move(*sender);
    auto moved_recipient = std::move(*recipient);
    BOOST_TEST(moved_sender.encapsulated_key() == sent_key);
    BOOST_TEST(sender->encapsulated_key() == typename Suite::encapsulated_key_type{});
    BOOST_TEST(sender->template export_secret<32>({}).error() == error::invalid_state);
    std::array<std::uint8_t, 8> output{};
    BOOST_TEST(recipient->export_secret({}, output).error() == error::invalid_state);
    if constexpr (hpke::sealing_cipher<typename Suite::cipher_type>) {
        std::vector<std::uint8_t> ciphertext(Suite::tag_size);
        BOOST_TEST(sender->seal({}, {}, ciphertext).error() == error::invalid_state);
        BOOST_TEST(recipient->open({}, ciphertext, std::span<std::uint8_t>{}).error() ==
                   error::invalid_state);
    }
    // Moved back by assignment, the contexts work again; the sources refuse.
    *sender = std::move(moved_sender);
    *recipient = std::move(moved_recipient);
    BOOST_TEST(sender->encapsulated_key() == sent_key);
    // NOLINTNEXTLINE(bugprone-use-after-move,clang-analyzer-cplusplus.Move): the empty context
    BOOST_TEST(moved_sender.template export_secret<32>({}).error() == error::invalid_state);
    BOOST_TEST(recipient->export_secret({}, output).has_value());
    if constexpr (hpke::sealing_cipher<typename Suite::cipher_type>) {
        std::vector<std::uint8_t> ciphertext(Suite::tag_size);
        BOOST_TEST(sender->seal({}, {}, ciphertext).has_value());
        BOOST_TEST(recipient->open({}, ciphertext, std::span<std::uint8_t>{}).has_value());
    }
}

/** The minimum lengths and the encapsulated key's size (ruling R6). */
template <class Suite>
void check_minimums(parties<Suite> const& party) {
    std::vector<std::uint8_t> const short_key(31, 0x42);
    std::vector<std::uint8_t> const empty_id;
    auto const short_psk =
        Suite::begin_sending(party.recipient_public_key, party.info,
                             hpke::pre_shared_key{.key = short_key, .id = party.psk_id});
    BOOST_TEST(short_psk.error() == error::invalid_key_size);
    auto const no_id = Suite::begin_sending(
        party.recipient_public_key, party.info,
        hpke::pre_shared_key{.key = party.psk_key, .id = empty_id}, party.sender);
    BOOST_TEST(no_id.error() == error::invalid_input_size);
    std::vector<std::uint8_t> const short_seed(31, 0x01);
    BOOST_TEST(Suite::derive_from_seed(short_seed).error() == error::invalid_input_size);
    BOOST_TEST(hpke::derive_from_seed<Suite>(std::vector<std::uint8_t>(32, 0x01)).has_value());
    // A seed has no upper bound.
    BOOST_TEST(Suite::derive_from_seed(std::vector<std::uint8_t>(4096, 0x02)).has_value());
    std::vector<std::uint8_t> const wrong_size(Suite::encapsulated_key_size + 1);
    BOOST_TEST(Suite::encapsulated_key_type::from_bytes(wrong_size).error() ==
               error::invalid_input_size);
    BOOST_TEST(crypto::from_bytes<typename Suite::encapsulated_key_type>(
                   std::vector<std::uint8_t>(Suite::encapsulated_key_size))
                   .has_value());
}

/** Every check of one suite. */
template <class Suite>
void check_suite() {
    auto party = made_parties<Suite>();
    if (!party) {
        return;
    }
    for (mode const setup_mode : every_mode) {
        check_round_trip<Suite>(setup_mode, *party);
    }
    check_moved<Suite>(*party);
    check_minimums<Suite>(*party);
    if constexpr (hpke::sealing_cipher<typename Suite::cipher_type>) {
        check_refusals<Suite>(*party);
        check_sizes<Suite>(*party);
        check_sequence_limit<Suite>(*party);
    }
}

/** The suites of a key encapsulation and a key derivation, every cipher. */
template <class KeyEncapsulation, class KeyDerivation>
void check_ciphers() {
    check_suite<hpke::suite<KeyEncapsulation, KeyDerivation, hpke::cipher::aes128_gcm>>();
    check_suite<hpke::suite<KeyEncapsulation, KeyDerivation, hpke::cipher::aes256_gcm>>();
    check_suite<hpke::suite<KeyEncapsulation, KeyDerivation, hpke::cipher::chacha20_poly1305>>();
    check_suite<hpke::suite<KeyEncapsulation, KeyDerivation, hpke::cipher::export_only>>();
}

/** X25519 keys of small order: refused as the recipient's key and as the encapsulated key. */
void check_x25519_small_order() {
    using suite = hpke::suite<hpke::key_encapsulation::x25519_hkdf_sha256,
                              hpke::key_derivation::hkdf_sha256, hpke::cipher::aes128_gcm>;
    std::array<std::uint8_t, 32> const zero_point{};
    auto const weak_key = suite::public_key_type::from_bytes(zero_point);
    if (!BOOST_TEST(weak_key.has_value())) {
        return;
    }
    auto const info = bytes_of("info");
    BOOST_TEST(suite::begin_sending(*weak_key, info).error() == crypto::error::weak_public_key);
    auto const recipient = suite::recipient_keypair_type::generate();
    auto const weak_encapsulated = suite::encapsulated_key_type::from_bytes(zero_point);
    if (!BOOST_TEST(recipient.has_value() && weak_encapsulated.has_value())) {
        return;
    }
    BOOST_TEST(suite::begin_receiving(*weak_encapsulated, *recipient, info).error() ==
               crypto::error::weak_public_key);
    // A sender's public key of small order, in auth mode.
    auto const good = suite::begin_sending(*recipient->public_key(), info);
    if (BOOST_TEST(good.has_value())) {
        BOOST_TEST(
            suite::begin_receiving(good->encapsulated_key(), *recipient, info, *weak_key).error() ==
            crypto::error::weak_public_key);
    }
}

/** A P-256 encapsulated key off the curve: invalid_public_key. */
void check_p256_off_curve() {
    using suite = hpke::suite<hpke::key_encapsulation::p256_hkdf_sha256,
                              hpke::key_derivation::hkdf_sha256, hpke::cipher::aes128_gcm>;
    std::array<std::uint8_t, 65> off_curve{0x04};
    off_curve[32] = 1;
    off_curve[64] = 1;
    auto const encapsulated_key = suite::encapsulated_key_type::from_bytes(off_curve);
    auto const recipient = suite::recipient_keypair_type::generate();
    if (!BOOST_TEST(encapsulated_key.has_value() && recipient.has_value())) {
        return;
    }
    BOOST_TEST(suite::begin_receiving(*encapsulated_key, *recipient, {}).error() ==
               crypto::error::invalid_public_key);
    // The zero value of a moved-from context is no point either.
    BOOST_TEST(suite::begin_receiving(suite::encapsulated_key_type{}, *recipient, {}).error() ==
               crypto::error::invalid_public_key);
}

/** Marmot's recovery key: entropy, HKDF-SHA256 to an ikm, then DeriveKeyPair. */
void check_marmot_recovery_key() {
    using kem = hpke::key_encapsulation::x25519_hkdf_sha256;

    struct vector {
        std::array<std::uint8_t, 16> entropy;
        std::array<std::uint8_t, 32> ikm;
        std::array<std::uint8_t, 32> secret_key;
        std::array<std::uint8_t, 32> public_key;
    };

    // marmot-protocol/marmot @ 36757fe, features/account-sync.md, "Recovery key", its two test
    // vectors.
    constexpr std::array<vector, 2> vectors{
        {
            {
                .entropy = webcpp::test::hex<16>("00000000000000000000000000000000"),
                .ikm = webcpp::test::hex<32>(
                    "f2b851179e27ff0fa2a197b538c8e525aac11fcf3d8570bc8afb3e5dd48aea28"),
                .secret_key = webcpp::test::hex<32>(
                    "f99da3bd75751479570bd7d7a807bebb49c8da68aed12e813862cccdff5a577d"),
                .public_key = webcpp::test::hex<32>(
                    "aed5608fc1960f7992decafb36786d19508dce48e02288785cf24e557d58a368"),
            },
            {
                .entropy = webcpp::test::hex<16>("7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f"),
                .ikm = webcpp::test::hex<32>(
                    "20d2dc269edddf61ef7859324c9459eb96ae0d34ffbace54b404d63862bba855"),
                .secret_key = webcpp::test::hex<32>(
                    "8570ead0cc10c1ae63c6357959fdb15996475dabe3b781c4ebecdacb2015ef83"),
                .public_key = webcpp::test::hex<32>(
                    "9076c238afd9311184e7dda595f7d42f5c73b48bff561e88482c4435d5cb5f10"),
            },
        },
    };
    auto const salt = bytes_of("marmot recovery key v1");
    auto const info = bytes_of("marmot recovery key pair");
    for (vector const& marmot : vectors) {
        std::array<std::uint8_t, 32> ikm{};
        BOOST_TEST(webcpp::hash::hkdf<webcpp::hash::hmac_sha2_256>(
                       ikm, salt, std::span<std::uint8_t const>(marmot.entropy),
                       std::span<std::uint8_t const>(info))
                       .has_value());
        BOOST_TEST(ikm == marmot.ikm);
        auto const key_pair = kem::derive_from_seed(ikm);
        if (!BOOST_TEST(key_pair.has_value())) {
            continue;
        }
        auto const secret_key = key_pair->secret();
        auto const public_key = key_pair->public_key();
        if (BOOST_TEST(secret_key.has_value() && public_key.has_value())) {
            BOOST_TEST(std::ranges::equal(secret_key->bytes(), marmot.secret_key));
            BOOST_TEST(public_key->bytes() == marmot.public_key);
        }
    }
}

}  // namespace

int main() {
    namespace kem = hpke::key_encapsulation;
    namespace kdf = hpke::key_derivation;
    check_ciphers<kem::x25519_hkdf_sha256, kdf::hkdf_sha256>();
    check_ciphers<kem::x25519_hkdf_sha256, kdf::hkdf_sha512>();
    check_ciphers<kem::p256_hkdf_sha256, kdf::hkdf_sha256>();
    check_ciphers<kem::p256_hkdf_sha256, kdf::hkdf_sha512>();
    check_x25519_small_order();
    check_p256_off_curve();
    check_marmot_recovery_key();
    return webcpp::test::exit_status(boost::report_errors());
}
