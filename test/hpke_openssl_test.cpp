// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// HPKE against OpenSSL's (OSSL_HPKE_*, OpenSSL 3.5) as a cross-check, within OpenSSL's limits
// (design D11): an application_info of at most 1024 bytes; a pre-shared key, its id and an
// export purpose of 32 to 66 bytes, the id with no zero byte; a plaintext of at least one byte
// (OSSL_HPKE_seal refuses an empty one, which RFC 9180 allows). crypto runs on libsodium and
// BearSSL (X25519 on libsodium beside BearSSL's AEADs, P-256 wholly on BearSSL), so that OpenSSL
// is the other side alone. For each of the 32 suites (two key encapsulations by two key
// derivations by four ciphers) and each mode, on inputs drawn at random:
// - derive_from_seed and OSSL_HPKE_keygen, given the same seed, give the same public key;
// - with the same ephemeral seed (OSSL_HPKE_CTX_set1_ikme and the test seam), both senders give
//   the same encapsulated key and the same ciphertexts, three in order, and the same exports;
// - crypto seals and OpenSSL opens, OpenSSL seals and crypto opens, three messages each;
// - both sides export the same secrets; an export-only suite exports only.
// The specification's case is among them: OpenSSL seals to a key pair crypto's derive_from_seed
// made, in auth_psk mode, with an info of 1024 bytes, and crypto opens it and exports the same
// secret.

#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/backends/openssl.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>
#include <webcpp/crypto/random_device.hpp>
#include <webcpp/test/exit_status.hpp>

#include <boost/core/lightweight_test.hpp>

#include <openssl/evp.h>
#include <openssl/hpke.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <type_traits>
#include <vector>

namespace {

namespace crypto = webcpp::crypto;
namespace hpke = crypto::public_key_encryption::hpke;
using access = crypto::detail::hpke_access;

/** P-256 wholly on BearSSL; X25519 on libsodium beside BearSSL's AEADs. */
template <class KeyEncapsulation>
using crypto_backends =
    std::conditional_t<std::is_same_v<KeyEncapsulation, hpke::key_encapsulation::p256_hkdf_sha256>,
                       crypto::backends::bearssl,
                       hpke::backends<crypto::backends::sodium, crypto::backends::bearssl>>;

/** An OpenSSL context, freed. */
struct context_deleter {
    void operator()(OSSL_HPKE_CTX* context) const noexcept { OSSL_HPKE_CTX_free(context); }
};

using openssl_context = std::unique_ptr<OSSL_HPKE_CTX, context_deleter>;

/** An OpenSSL key, freed. */
struct key_deleter {
    void operator()(EVP_PKEY* key) const noexcept { EVP_PKEY_free(key); }
};

using openssl_key = std::unique_ptr<EVP_PKEY, key_deleter>;

/** Random bytes of a length, none of them zero when `no_zero` (OpenSSL's id is a C string). */
std::vector<std::uint8_t> random_bytes(std::size_t length, bool no_zero = false) {
    std::vector<std::uint8_t> drawn(length);
    BOOST_TEST(crypto::random_device().fill(drawn).has_value());
    if (no_zero) {
        std::ranges::replace(drawn, std::uint8_t{0}, std::uint8_t{1});
    }
    return drawn;
}

/** A key pair OpenSSL derives from a seed, and its public key's bytes. */
struct openssl_keypair {
    openssl_key private_key;
    std::vector<std::uint8_t> public_bytes;
};

openssl_keypair openssl_derived(OSSL_HPKE_SUITE suite, std::span<std::uint8_t const> seed) {
    openssl_keypair made{.private_key = nullptr, .public_bytes = std::vector<std::uint8_t>(133)};
    std::size_t public_size = made.public_bytes.size();
    EVP_PKEY* private_key = nullptr;
    BOOST_TEST_EQ(OSSL_HPKE_keygen(suite, made.public_bytes.data(), &public_size, &private_key,
                                   seed.data(), seed.size(), nullptr, nullptr),
                  1);
    made.private_key.reset(private_key);
    made.public_bytes.resize(public_size);
    return made;
}

/** The inputs of one mode's cross-check, within OpenSSL's limits. */
struct inputs {
    int mode = OSSL_HPKE_MODE_BASE;
    std::vector<std::uint8_t> info = random_bytes(1024);
    std::vector<std::uint8_t> psk_key = random_bytes(66);
    std::vector<std::uint8_t> psk_id = random_bytes(48, true);
    std::vector<std::uint8_t> purpose = random_bytes(32);
    std::vector<std::uint8_t> ephemeral_seed = random_bytes(32);
    std::vector<std::uint8_t> recipient_seed = random_bytes(32);
    std::vector<std::uint8_t> sender_seed = random_bytes(64);
    std::array<std::vector<std::uint8_t>, 3> plaintexts{
        random_bytes(1),
        random_bytes(17),
        random_bytes(300),
    };
    std::vector<std::uint8_t> associated_data = random_bytes(40);
};

/** Whether a mode takes the pre-shared key, and whether it authenticates the sender. */
bool keyed(int mode) {
    return mode == OSSL_HPKE_MODE_PSK || mode == OSSL_HPKE_MODE_PSKAUTH;
}

bool authenticated(int mode) {
    return mode == OSSL_HPKE_MODE_AUTH || mode == OSSL_HPKE_MODE_PSKAUTH;
}

/** An OpenSSL context of a role, given the mode's inputs. */
openssl_context openssl_made(OSSL_HPKE_SUITE suite, inputs const& in, int role,
                             openssl_keypair const& sender) {
    openssl_context made(OSSL_HPKE_CTX_new(in.mode, suite, role, nullptr, nullptr));
    if (!BOOST_TEST(made != nullptr)) {
        return made;
    }
    if (keyed(in.mode)) {
        std::string const id(in.psk_id.begin(), in.psk_id.end());
        BOOST_TEST_EQ(
            OSSL_HPKE_CTX_set1_psk(made.get(), id.c_str(), in.psk_key.data(), in.psk_key.size()),
            1);
    }
    if (authenticated(in.mode)) {
        if (role == OSSL_HPKE_ROLE_SENDER) {
            BOOST_TEST_EQ(OSSL_HPKE_CTX_set1_authpriv(made.get(), sender.private_key.get()), 1);
        } else {
            BOOST_TEST_EQ(OSSL_HPKE_CTX_set1_authpub(made.get(), sender.public_bytes.data(),
                                                     sender.public_bytes.size()),
                          1);
        }
    }
    return made;
}

/** crypto's recipient of a mode, from the encapsulated key crypto's sender gave. */
template <class Suite>
boost::system::result<typename Suite::recipient_context_type> crypto_received(
    inputs const& in, typename Suite::encapsulated_key_type const& key,
    typename Suite::recipient_keypair_type const& recipient,
    hpke::pre_shared_key const& pre_shared_key,
    typename Suite::public_key_type const& sender_public_key) {
    if (keyed(in.mode) && authenticated(in.mode)) {
        return Suite::begin_receiving(key, recipient, in.info, pre_shared_key, sender_public_key);
    }
    if (keyed(in.mode)) {
        return Suite::begin_receiving(key, recipient, in.info, pre_shared_key);
    }
    if (authenticated(in.mode)) {
        return Suite::begin_receiving(key, recipient, in.info, sender_public_key);
    }
    return Suite::begin_receiving(key, recipient, in.info);
}

/** The messages: both senders give the same ciphertexts, and each recipient opens the other's. */
template <class Suite>
void check_messages(inputs const& in, typename Suite::sender_context_type& crypto_sender,
                    typename Suite::recipient_context_type& crypto_recipient,
                    OSSL_HPKE_CTX* openssl_sender, OSSL_HPKE_CTX* openssl_recipient) {
    for (auto const& plaintext : in.plaintexts) {
        std::vector<std::uint8_t> sealed(plaintext.size() + Suite::tag_size);
        BOOST_TEST(crypto_sender.seal(in.associated_data, plaintext, sealed).has_value());
        std::vector<std::uint8_t> openssl_sealed(plaintext.size() + Suite::tag_size);
        std::size_t sealed_size = openssl_sealed.size();
        BOOST_TEST_EQ(OSSL_HPKE_seal(openssl_sender, openssl_sealed.data(), &sealed_size,
                                     in.associated_data.data(), in.associated_data.size(),
                                     plaintext.data(), plaintext.size()),
                      1);
        BOOST_TEST(sealed == openssl_sealed);
        // OpenSSL opens crypto's; crypto opens OpenSSL's.
        std::vector<std::uint8_t> openssl_opened(plaintext.size() + 1);
        std::size_t opened_size = openssl_opened.size();
        BOOST_TEST_EQ(OSSL_HPKE_open(openssl_recipient, openssl_opened.data(), &opened_size,
                                     in.associated_data.data(), in.associated_data.size(),
                                     sealed.data(), sealed.size()),
                      1);
        openssl_opened.resize(opened_size);
        BOOST_TEST(openssl_opened == plaintext);
        std::vector<std::uint8_t> opened(plaintext.size());
        BOOST_TEST(crypto_recipient.open(in.associated_data, openssl_sealed, opened).has_value());
        BOOST_TEST(opened == plaintext);
    }
}

/** Every side exports the same secret. */
template <class Suite>
void check_exports(inputs const& in, typename Suite::sender_context_type const& crypto_sender,
                   typename Suite::recipient_context_type const& crypto_recipient,
                   OSSL_HPKE_CTX* openssl_sender, OSSL_HPKE_CTX* openssl_recipient) {
    std::array<std::uint8_t, 48> openssl_sent{};
    std::array<std::uint8_t, 48> openssl_received{};
    BOOST_TEST_EQ(OSSL_HPKE_export(openssl_sender, openssl_sent.data(), openssl_sent.size(),
                                   in.purpose.data(), in.purpose.size()),
                  1);
    BOOST_TEST_EQ(OSSL_HPKE_export(openssl_recipient, openssl_received.data(),
                                   openssl_received.size(), in.purpose.data(), in.purpose.size()),
                  1);
    auto const sent = crypto_sender.template export_secret<48>(in.purpose);
    auto const received = crypto_recipient.template export_secret<48>(in.purpose);
    if (BOOST_TEST(sent.has_value() && received.has_value())) {
        BOOST_TEST(std::ranges::equal(sent->bytes(), openssl_sent));
        BOOST_TEST(std::ranges::equal(received->bytes(), openssl_received));
    }
}

/** One mode of one suite, both directions. */
template <class Suite>
void check_mode(inputs const& in) {
    OSSL_HPKE_SUITE const suite{
        Suite::key_encapsulation_type::id,
        Suite::key_derivation_type::id,
        Suite::cipher_type::id,
    };
    // The key pairs, derived by both from the same seeds.
    auto const recipient = Suite::derive_from_seed(in.recipient_seed);
    auto const sender_keypair = Suite::derive_from_seed(in.sender_seed);
    if (!BOOST_TEST(recipient.has_value() && sender_keypair.has_value())) {
        return;
    }
    auto const recipient_public_key = *recipient->public_key();
    auto const sender_public_key = *sender_keypair->public_key();
    auto const openssl_recipient = openssl_derived(suite, in.recipient_seed);
    auto const openssl_sender = openssl_derived(suite, in.sender_seed);
    auto const recipient_bytes = crypto::detail::hpke_serialized(recipient_public_key);
    BOOST_TEST(std::ranges::equal(recipient_bytes, openssl_recipient.public_bytes));
    BOOST_TEST(std::ranges::equal(crypto::detail::hpke_serialized(sender_public_key),
                                  openssl_sender.public_bytes));

    hpke::pre_shared_key const pre_shared_key{.key = in.psk_key, .id = in.psk_id};
    auto const* key_given = keyed(in.mode) ? &pre_shared_key : nullptr;
    auto const* sender_given = authenticated(in.mode) ? &*sender_keypair : nullptr;

    // The same ephemeral seed on both senders: the same encapsulated key and ciphertexts.
    auto crypto_sender = access::begin_sending_with_ephemeral_seed<Suite>(
        in.ephemeral_seed, recipient_public_key, in.info, key_given, sender_given);
    auto const openssl_sender_context =
        openssl_made(suite, in, OSSL_HPKE_ROLE_SENDER, openssl_sender);
    if (!BOOST_TEST(crypto_sender.has_value() && openssl_sender_context != nullptr)) {
        return;
    }
    BOOST_TEST_EQ(OSSL_HPKE_CTX_set1_ikme(openssl_sender_context.get(), in.ephemeral_seed.data(),
                                          in.ephemeral_seed.size()),
                  1);
    std::array<std::uint8_t, 133> openssl_encapsulated{};
    std::size_t encapsulated_size = openssl_encapsulated.size();
    BOOST_TEST_EQ(OSSL_HPKE_encap(openssl_sender_context.get(), openssl_encapsulated.data(),
                                  &encapsulated_size, recipient_bytes.data(),
                                  recipient_bytes.size(), in.info.data(), in.info.size()),
                  1);
    BOOST_TEST(std::ranges::equal(crypto_sender->encapsulated_key().bytes(),
                                  std::span(openssl_encapsulated).first(encapsulated_size)));

    // Both recipients: OpenSSL's for crypto's messages, crypto's for OpenSSL's.
    auto const openssl_recipient_context =
        openssl_made(suite, in, OSSL_HPKE_ROLE_RECEIVER, openssl_sender);
    auto const& encapsulated = crypto_sender->encapsulated_key().bytes();
    if (!BOOST_TEST(openssl_recipient_context != nullptr)) {
        return;
    }
    BOOST_TEST_EQ(
        OSSL_HPKE_decap(openssl_recipient_context.get(), encapsulated.data(), encapsulated.size(),
                        openssl_recipient.private_key.get(), in.info.data(), in.info.size()),
        1);
    auto crypto_recipient = crypto_received<Suite>(in, crypto_sender->encapsulated_key(),
                                                   *recipient, pre_shared_key, sender_public_key);
    if (!BOOST_TEST(crypto_recipient.has_value())) {
        return;
    }
    if constexpr (hpke::sealing_cipher<typename Suite::cipher_type>) {
        check_messages<Suite>(in, *crypto_sender, *crypto_recipient, openssl_sender_context.get(),
                              openssl_recipient_context.get());
    }
    check_exports<Suite>(in, *crypto_sender, *crypto_recipient, openssl_sender_context.get(),
                         openssl_recipient_context.get());
}

template <class Suite>
void check_suite() {
    for (int const mode :
         {OSSL_HPKE_MODE_BASE, OSSL_HPKE_MODE_PSK, OSSL_HPKE_MODE_AUTH, OSSL_HPKE_MODE_PSKAUTH}) {
        inputs in;
        in.mode = mode;
        check_mode<Suite>(in);
        // The shortest of OpenSSL's limits too: 32-byte key, id and purpose, an empty info.
        in.info.clear();
        in.psk_key = random_bytes(32);
        in.psk_id = random_bytes(32, true);
        in.purpose = random_bytes(32);
        check_mode<Suite>(in);
    }
}

template <class KeyEncapsulation, class KeyDerivation>
void check_ciphers() {
    using backend = crypto_backends<KeyEncapsulation>;
    check_suite<hpke::suite<KeyEncapsulation, KeyDerivation, hpke::cipher::aes128_gcm, backend>>();
    check_suite<hpke::suite<KeyEncapsulation, KeyDerivation, hpke::cipher::aes256_gcm, backend>>();
    check_suite<
        hpke::suite<KeyEncapsulation, KeyDerivation, hpke::cipher::chacha20_poly1305, backend>>();
    check_suite<hpke::suite<KeyEncapsulation, KeyDerivation, hpke::cipher::export_only, backend>>();
}

}  // namespace

int main() {
    namespace kem = hpke::key_encapsulation;
    namespace kdf = hpke::key_derivation;
    check_ciphers<kem::x25519_hkdf_sha256, kdf::hkdf_sha256>();
    check_ciphers<kem::x25519_hkdf_sha256, kdf::hkdf_sha512>();
    check_ciphers<kem::p256_hkdf_sha256, kdf::hkdf_sha256>();
    check_ciphers<kem::p256_hkdf_sha256, kdf::hkdf_sha512>();
    return webcpp::test::exit_status(boost::report_errors());
}
