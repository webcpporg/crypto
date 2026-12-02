// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Every public function that runs libsecp256k1's code enters its own webcpp::secure::timing_guard
// and leaves the thread's DIT as it found it, on every target, also where DIT does not apply, each
// with valid input and, where it has one, with input refused before the backend
// (support/timing_coverage.hpp). One section per header. With exceptions, a memory resource that
// throws in basic_keypair::from_secret, the pkcs8 value codec's decode and the key pair's decode of
// pem(pkcs8) with a resource unwinds through the guard, which leaves DIT clear from clear and set
// from set during the unwinding; after the catch DIT is what the system
// leaves (Windows on ARM64 clears it on resuming after any catch). A check fails, naming itself,
// when its call enters no guard or when the first guard it enters is not the one of the function it
// names (support/timing_seam.hpp), so that a function that forgot its own guard fails although it
// calls another guarded function. The key pair's sign overloads share one name: the hedged one and
// the one with Schnorr's randomness given are named with a parameter word, sign(ecdsa_sha256_t and
// sign(schnorr_t, which clang and GCC print only for those overloads (the generic one prints its
// parameter as Scheme); MSVC prints the generic one's Scheme as the tag it was given, so there
// those words match the generic one too, and the check only proves that a guard of some sign was
// entered first.
//
// What it covers, by family; a family libsecp256k1 gains adds its line and its checks:
// - secp256k1, curves/secp256k1.hpp: public_key's from_bytes, compressed, uncompressed, xonly,
// operator== and operator<=>; xonly_public_key's from_bytes, bytes, operator== and operator<=>,
// verify, tweak_add and verify_tweak; basic_keypair: from_secret, public_key, xonly_public_key,
// xonly_parity, secret, sign with each scheme
// (ecdsa_sha256 of a message and of a digest, ecdsa_sha256_recoverable, ecdsa_keccak256_recoverable
// of a message and of a digest, schnorr with its auxiliary randomness drawn), sign hedged, sign
// with Schnorr's auxiliary randomness given, agree, agree_hashed, agree_point, tweak_xonly;
// public_key::verify of ecdsa_sha256 and of schnorr; the free recover of each recoverable scheme,
// of a message and of a digest, crypto::verify of ecdsa_sha256 and of schnorr (against the public
// key and against the x-only key), the ECDSA signatures' low_s and is_low_s;
// the free synchronous forms of the members, crypto::from_secret, crypto::generate,
// crypto::sign (with each scheme, Keccak-256's of a message and of a digest, Schnorr's randomness
// drawn and given, and hedged) and crypto::agree, which enter their own guard before the member's,
// and crypto::from_bytes of a public key, which holds none (the member's is its first). Not guarded
// (no libsecp256k1 call): ecdsa_signature's, recoverable_signature's and schnorr_signature's
// from_bytes, member and free, and bytes, and recoverable_signature's recovery_id. Its formats
// (curves/secp256k1/formats.hpp), the value codecs as codecs calls them: the public key's raw in
// each form, raw(xonly), spki in each form, the x-only key's raw, the key pair's raw and pkcs8,
// the ECDSA signature's der, each with an encoding and one refused, inside their own guards;
// basic_keypair::decode with a memory resource of raw, pkcs8 and pem(pkcs8), likewise;
// crypto::encode and crypto::decode of them, which enter a guard of crypto's; not guarded (no
// libsecp256k1 call): the three signatures' raw. Its tweaks: secret_key_tweak_add,
// secret_key_tweak_mul, secret_key_negate, public_key_tweak_add, public_key_tweak_mul,
// public_key_negate, public_key_combine.
// - ElligatorSwift: ellswift_encode, ellswift_decode, ellswift_create, ellswift_xdh.
// - MuSig2, a whole round of two signers: aggregate_key's xonly_public_key, full_public_key,
//   tweak_add, tweak_xonly_add; the free key_aggregate, generate_nonce, nonce_aggregate,
//   nonce_process, partial_sign, partial_signature_verify, partial_signature_aggregate, and the
//   parse and serialize of the public nonce, the aggregate nonce and the partial signature.
// - BIP 352 silent payments, a payment created and scanned: create_label,
//   create_labeled_spend_key, create_outputs, make_previous_outputs_summary, scan_outputs.

#include "support/timing_dit.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1/ellswift.hpp>
#include <webcpp/crypto/curves/secp256k1/formats.hpp>
#include <webcpp/crypto/curves/secp256k1/musig.hpp>
#include <webcpp/crypto/curves/secp256k1/silent_payments.hpp>
#include <webcpp/crypto/curves/secp256k1/tweak.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/crypto/keypair.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/secure/timing_guard.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/default_resource.hpp"
#include "support/timing_coverage.hpp"

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory_resource>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#ifndef WEBCPP_CRYPTO_NO_EXCEPTIONS
#include <new>
#endif

namespace {

namespace crypto = webcpp::crypto;
namespace secp = crypto::curves::secp256k1;
namespace musig = secp::musig;
namespace sp = secp::silent_payments;
using webcpp::test::covered;

/**
 * Runs `call` and reports an error when it entered no guard of crypto's: a verb that calls a value
 * codec, whose own guard is the first a value codec enters.
 */
template <class Call>
void enters_crypto(char const* name, Call&& call) {
    std::size_t const before = webcpp::test::timing_entries;
    std::forward<Call>(call)();
    if (!BOOST_TEST(webcpp::test::timing_entries > before)) {
        static_cast<void>(std::fprintf(stderr, "%s entered no guard of crypto's\n", name));
    }
}

/** 32 bytes. */
using bytes32 = std::array<std::uint8_t, 32>;

/** A secret key of 32 bytes `fill`, below the group order for any `fill` but 0xff. */
bytes32 secret_bytes(std::uint8_t fill) {
    bytes32 secret_key{};
    secret_key.fill(fill);
    return secret_key;
}

/** The key pair of the secret key of 32 bytes `fill`, made outside a check. */
secp::keypair keypair_of(std::uint8_t fill) {
    auto made = secp::keypair::from_secret(secret_bytes(fill));
    if (!BOOST_TEST(made.has_value())) {
        std::exit(boost::report_errors());
    }
    return std::move(*made);
}

/** A key pair's public key, taken outside a check. */
secp::public_key public_of(secp::keypair const& key_pair) {
    auto const public_key = key_pair.public_key();
    if (!BOOST_TEST(public_key.has_value())) {
        std::exit(boost::report_errors());
    }
    return *public_key;
}

/**
 * A key pair moved from, whose every function refuses with `invalid_state`.
 *
 * @return The key pair, whose key went to an object destroyed since.
 */
secp::keypair moved_from() {
    auto source = keypair_of(0x0e);
    auto emptied = keypair_of(0x0f);
    emptied = std::move(source);
    // NOLINTNEXTLINE(bugprone-use-after-move): the moved-from key pair is the point
    return source;
}

/** A workspace of `size` bytes, on the heap. */
std::vector<std::byte> lent(std::size_t size) {
    return std::vector<std::byte>(size);
}

// ---------------------------------------------------------------------------------------------
// curves/secp256k1.hpp.
// ---------------------------------------------------------------------------------------------

/**
 * basic_keypair::from_secret, a secret of the wrong size included, generate, and public_key's two
 * operators.
 */
void cover_make_and_compare() {
    auto const secret_key = secret_bytes(0x11);
    covered("secp256k1::basic_keypair::from_secret on secp256k1",
            [&] { BOOST_TEST(secp::keypair::from_secret(secret_key).has_value()); });
    covered("secp256k1::basic_keypair::from_secret with a short secret on secp256k1", [&] {
        BOOST_TEST(secp::keypair::from_secret(std::span(secret_key).first(31)).error() ==
                   crypto::error::invalid_key_size);
    });
    // The system's source answers here; the refused draws are secp256k1_generate's, the program
    // built with the test seam.
    covered("secp256k1::basic_keypair::generate on secp256k1", "basic_keypair::generate",
            [&] { BOOST_TEST(secp::keypair::generate().has_value()); });
    auto const alice = public_of(keypair_of(0x11));
    auto const bob = public_of(keypair_of(0x12));
    covered("secp256k1::public_key::operator== on secp256k1",
            "secp256k1::operator==", [&] { BOOST_TEST(!(alice == bob)); });
    covered("secp256k1::public_key::operator<=> on secp256k1", "secp256k1::operator<=>",
            [&] { BOOST_TEST((alice <=> bob) != std::strong_ordering::equal); });
}

/** The key pair's public key, its secret key and its signatures. */
void cover_keypair_signing() {
    auto const made = keypair_of(0x21);
    bytes32 const hash = secret_bytes(0x5a);
    bytes32 const randomness = secret_bytes(0x5b);
    covered("secp256k1::basic_keypair::public_key on secp256k1",
            [&] { BOOST_TEST(made.public_key().has_value()); });
    covered("secp256k1::basic_keypair::secret on secp256k1",
            [&] { BOOST_TEST(made.secret().has_value()); });
    crypto::signing_schemes::prehashed const digest{hash};
    covered("secp256k1::basic_keypair::sign with ecdsa_sha256 of a message on secp256k1", [&] {
        BOOST_TEST(made.sign(crypto::signing_schemes::ecdsa_sha256, hash).has_value());
    });
    covered("secp256k1::basic_keypair::sign with ecdsa_sha256 of a digest on secp256k1", [&] {
        BOOST_TEST(made.sign(crypto::signing_schemes::ecdsa_sha256, digest).has_value());
    });
    covered("secp256k1::basic_keypair::sign with ecdsa_sha256_recoverable on secp256k1", [&] {
        BOOST_TEST(
            made.sign(crypto::signing_schemes::ecdsa_sha256_recoverable, digest).has_value());
    });
    covered(
        "secp256k1::basic_keypair::sign with ecdsa_keccak256_recoverable of a message on secp256k1",
        "secp256k1::basic_keypair::sign", [&] {
            BOOST_TEST(
                made.sign(crypto::signing_schemes::ecdsa_keccak256_recoverable, hash).has_value());
        });
    covered(
        "secp256k1::basic_keypair::sign with ecdsa_keccak256_recoverable of a digest on secp256k1",
        "secp256k1::basic_keypair::sign", [&] {
            BOOST_TEST(made.sign(crypto::signing_schemes::ecdsa_keccak256_recoverable, digest)
                           .has_value());
        });
    covered("secp256k1::basic_keypair::sign with schnorr, its randomness drawn, on secp256k1",
            [&] { BOOST_TEST(made.sign(crypto::signing_schemes::schnorr, hash).has_value()); });
    covered(
        "secp256k1::basic_keypair::sign hedged on secp256k1",
        "secp256k1::basic_keypair::sign(ecdsa_sha256_t", [&] {
            BOOST_TEST(
                made.sign(crypto::signing_schemes::ecdsa_sha256, digest, randomness).has_value());
        });
    covered(
        "secp256k1::basic_keypair::sign with schnorr's randomness given on secp256k1",
        "secp256k1::basic_keypair::sign(schnorr_t", [&] {
            BOOST_TEST(made.sign(crypto::signing_schemes::schnorr, hash, randomness).has_value());
        });
}

/**
 * The key pair's public key, secret key and signatures of a moved-from key pair, refused before
 * the backend.
 */
void cover_keypair_signing_moved_from() {
    auto const empty = moved_from();
    bytes32 const hash = secret_bytes(0x5a);
    bytes32 const randomness = secret_bytes(0x5b);
    covered("secp256k1::basic_keypair::public_key moved from on secp256k1",
            [&] { BOOST_TEST(empty.public_key().error() == crypto::error::invalid_state); });
    covered("secp256k1::basic_keypair::secret moved from on secp256k1",
            [&] { BOOST_TEST(empty.secret().error() == crypto::error::invalid_state); });
    crypto::signing_schemes::prehashed const digest{hash};
    covered("secp256k1::basic_keypair::sign with ecdsa_sha256 moved from on secp256k1", [&] {
        BOOST_TEST(empty.sign(crypto::signing_schemes::ecdsa_sha256, hash).error() ==
                   crypto::error::invalid_state);
    });
    covered(
        "secp256k1::basic_keypair::sign with ecdsa_sha256_recoverable moved from on "
        "secp256k1",
        "secp256k1::basic_keypair::sign", [&] {
            BOOST_TEST(
                empty.sign(crypto::signing_schemes::ecdsa_sha256_recoverable, digest).error() ==
                crypto::error::invalid_state);
        });
    covered(
        "secp256k1::basic_keypair::sign with ecdsa_keccak256_recoverable moved from on "
        "secp256k1",
        "secp256k1::basic_keypair::sign", [&] {
            BOOST_TEST(
                empty.sign(crypto::signing_schemes::ecdsa_keccak256_recoverable, hash).error() ==
                crypto::error::invalid_state);
        });
    covered("secp256k1::basic_keypair::sign with schnorr moved from on secp256k1", [&] {
        BOOST_TEST(empty.sign(crypto::signing_schemes::schnorr, hash).error() ==
                   crypto::error::invalid_state);
    });
    covered("secp256k1::basic_keypair::sign hedged moved from on secp256k1",
            "secp256k1::basic_keypair::sign(ecdsa_sha256_t", [&] {
                BOOST_TEST(
                    empty.sign(crypto::signing_schemes::ecdsa_sha256, digest, randomness).error() ==
                    crypto::error::invalid_state);
            });
    covered(
        "secp256k1::basic_keypair::sign with schnorr's randomness given moved from on "
        "secp256k1",
        "secp256k1::basic_keypair::sign(schnorr_t", [&] {
            BOOST_TEST(empty.sign(crypto::signing_schemes::schnorr, hash, randomness).error() ==
                       crypto::error::invalid_state);
        });
}

/** The key pair's three agreements and its tweak, each of a moved-from key pair too. */
void cover_keypair_agreement() {
    auto const made = keypair_of(0x31);
    auto tweaked = keypair_of(0x32);
    auto empty = moved_from();
    auto const peer = keypair_of(0x33).public_key();
    bytes32 const tweak = secret_bytes(0x07);
    covered("secp256k1::basic_keypair::agree on secp256k1",
            [&] { BOOST_TEST(made.agree(*peer).has_value()); });
    covered("secp256k1::basic_keypair::agree_hashed on secp256k1",
            [&] { BOOST_TEST(made.agree_hashed(*peer).has_value()); });
    covered("secp256k1::basic_keypair::agree_point on secp256k1",
            [&] { BOOST_TEST(made.agree_point(*peer).has_value()); });
    covered("secp256k1::basic_keypair::tweak_xonly on secp256k1",
            [&] { BOOST_TEST(tweaked.tweak_xonly(tweak).has_value()); });
    covered("secp256k1::basic_keypair::agree moved from on secp256k1",
            [&] { BOOST_TEST(empty.agree(*peer).error() == crypto::error::invalid_state); });
    covered("secp256k1::basic_keypair::agree_hashed moved from on secp256k1",
            [&] { BOOST_TEST(empty.agree_hashed(*peer).error() == crypto::error::invalid_state); });
    covered("secp256k1::basic_keypair::agree_point moved from on secp256k1",
            [&] { BOOST_TEST(empty.agree_point(*peer).error() == crypto::error::invalid_state); });
    covered("secp256k1::basic_keypair::tweak_xonly moved from on secp256k1",
            [&] { BOOST_TEST(empty.tweak_xonly(tweak).error() == crypto::error::invalid_state); });
}

/** public_key::from_bytes, a key of the wrong size included, and the key's three byte forms. */
void cover_public_keys() {
    auto const parsed = public_of(keypair_of(0x41));
    auto const encoded = parsed.compressed();
    covered("secp256k1::public_key::from_bytes on secp256k1",
            [&] { BOOST_TEST(secp::public_key::from_bytes(encoded).has_value()); });
    covered("secp256k1::public_key::from_bytes of a short key on secp256k1", [&] {
        BOOST_TEST(secp::public_key::from_bytes(std::span(encoded).first(32)).error() ==
                   crypto::error::invalid_public_key);
    });
    covered("secp256k1::public_key::compressed on secp256k1",
            [&] { BOOST_TEST(parsed.compressed() == encoded); });
    covered("secp256k1::public_key::uncompressed on secp256k1",
            [&] { BOOST_TEST(parsed.uncompressed()[0] == 0x04); });
    covered("secp256k1::public_key::xonly on secp256k1", [&] {
        BOOST_TEST(std::ranges::equal(parsed.xonly().bytes(), std::span(encoded).subspan<1>()));
    });
}

/** An x-only key, the x-only key of the key pair of 32 bytes `fill`, made outside a check. */
secp::xonly_public_key xonly_of(std::uint8_t fill) {
    return public_of(keypair_of(fill)).xonly();
}

/**
 * xonly_public_key's from_bytes, each refusal before and after libsecp256k1's parse, bytes,
 * operator== and operator<=>.
 */
void cover_xonly_keys() {
    auto const key_bytes = xonly_of(0x45).bytes();
    auto const other = xonly_of(0x46);
    covered("secp256k1::xonly_public_key::from_bytes on secp256k1",
            [&] { BOOST_TEST(secp::xonly_public_key::from_bytes(key_bytes).has_value()); });
    covered("secp256k1::xonly_public_key::from_bytes of a short key on secp256k1", [&] {
        BOOST_TEST(secp::xonly_public_key::from_bytes(std::span(key_bytes).first(31)).error() ==
                   crypto::error::invalid_public_key);
    });
    covered("secp256k1::xonly_public_key::from_bytes of no point's x on secp256k1", [&] {
        BOOST_TEST(secp::xonly_public_key::from_bytes(secret_bytes(0xff)).error() ==
                   crypto::error::invalid_public_key);
    });
    auto const parsed = xonly_of(0x45);
    covered("secp256k1::xonly_public_key::bytes on secp256k1",
            [&] { BOOST_TEST(parsed.bytes() == key_bytes); });
    covered("secp256k1::xonly_public_key::operator== on secp256k1",
            "secp256k1::operator==", [&] { BOOST_TEST(!(parsed == other)); });
    covered("secp256k1::xonly_public_key::operator<=> on secp256k1", "secp256k1::operator<=>",
            [&] { BOOST_TEST((parsed <=> other) != std::strong_ordering::equal); });
}

/** xonly_public_key's verify, tweak_add and verify_tweak, a refusal of each. */
void cover_xonly_verify_and_tweak() {
    auto const made = keypair_of(0x45);
    auto const parsed = xonly_of(0x45);
    auto const other = xonly_of(0x46);
    bytes32 const hash = secret_bytes(0x5f);
    auto const schnorr = made.sign(crypto::signing_schemes::schnorr, hash, secret_bytes(0x02));
    bytes32 const tweak = secret_bytes(0x09);
    auto const tweaked = parsed.tweak_add(tweak);
    if (!BOOST_TEST(schnorr.has_value()) || !BOOST_TEST(tweaked.has_value())) {
        return;
    }
    covered("secp256k1::xonly_public_key::verify on secp256k1", [&] {
        BOOST_TEST(parsed
                       .verify(crypto::signing_schemes::schnorr,
                               crypto::verification_policies::canonical, *schnorr, hash)
                       .has_value());
    });
    covered("secp256k1::xonly_public_key::verify of another key's signature on secp256k1",
            "secp256k1::xonly_public_key::verify", [&] {
                BOOST_TEST(other
                               .verify(crypto::signing_schemes::schnorr,
                                       crypto::verification_policies::canonical, *schnorr, hash)
                               .error() == crypto::error::invalid_signature);
            });
    covered("secp256k1::xonly_public_key::tweak_add on secp256k1",
            [&] { BOOST_TEST(parsed.tweak_add(tweak).has_value()); });
    covered("secp256k1::xonly_public_key::tweak_add of a tweak not below the order on secp256k1",
            "secp256k1::xonly_public_key::tweak_add", [&] {
                BOOST_TEST(parsed.tweak_add(secret_bytes(0xff)).error() ==
                           crypto::error::invalid_secret_key);
            });
    covered("secp256k1::xonly_public_key::verify_tweak on secp256k1",
            [&] { BOOST_TEST(parsed.verify_tweak(tweak, *tweaked).has_value()); });
    covered("secp256k1::xonly_public_key::verify_tweak of another key on secp256k1",
            "secp256k1::xonly_public_key::verify_tweak", [&] {
                BOOST_TEST(other.verify_tweak(tweak, *tweaked).error() ==
                           crypto::error::invalid_public_key);
            });
}

/** The key pair's xonly_public_key and xonly_parity, moved from too. */
void cover_keypair_xonly() {
    auto const made = keypair_of(0x45);
    auto const empty = moved_from();
    auto const expected = xonly_of(0x45);
    covered("secp256k1::basic_keypair::xonly_public_key on secp256k1",
            [&] { BOOST_TEST(made.xonly_public_key().value() == expected); });
    covered("secp256k1::basic_keypair::xonly_parity on secp256k1",
            [&] { BOOST_TEST(made.xonly_parity().has_value()); });
    covered("secp256k1::basic_keypair::xonly_public_key moved from on secp256k1",
            [&] { BOOST_TEST(empty.xonly_public_key().error() == crypto::error::invalid_state); });
    covered("secp256k1::basic_keypair::xonly_parity moved from on secp256k1",
            [&] { BOOST_TEST(empty.xonly_parity().error() == crypto::error::invalid_state); });
}

/** recover and both verifications, each with input refused before the backend's work too. */
void cover_verification() {
    auto const signer = keypair_of(0x51);
    bytes32 const hash = secret_bytes(0x5c);
    auto const hashed = crypto::detail::sha256_of(hash);
    crypto::signing_schemes::prehashed const digest{hashed};
    auto const public_key = signer.public_key();
    auto const schnorr = signer.sign(crypto::signing_schemes::schnorr, hash, secret_bytes(0x01));
    auto const ecdsa = signer.sign(crypto::signing_schemes::ecdsa_sha256, hash);
    auto recoverable = signer.sign(crypto::signing_schemes::ecdsa_sha256_recoverable, hash);
    if (!BOOST_TEST(public_key.has_value()) || !BOOST_TEST(schnorr.has_value()) ||
        !BOOST_TEST(ecdsa.has_value()) || !BOOST_TEST(recoverable.has_value())) {
        return;
    }
    auto const xonly_key = public_key->xonly();
    covered("secp256k1::recover of a message on secp256k1", [&] {
        BOOST_TEST(secp::recover(crypto::signing_schemes::ecdsa_sha256_recoverable,
                                 crypto::verification_policies::low_s_only, *recoverable, hash)
                       .has_value());
    });
    covered("secp256k1::recover of a digest on secp256k1", [&] {
        BOOST_TEST(secp::recover(crypto::signing_schemes::ecdsa_sha256_recoverable,
                                 crypto::verification_policies::low_s_only, *recoverable, digest)
                       .has_value());
    });
    covered("secp256k1 crypto::verify of schnorr on secp256k1", "crypto::verify(schnorr_t", [&] {
        BOOST_TEST(crypto::verify(crypto::signing_schemes::schnorr,
                                  crypto::verification_policies::canonical, *schnorr, hash,
                                  xonly_key)
                       .has_value());
    });
    covered("secp256k1 crypto::verify of schnorr with the typed key on secp256k1",
            "crypto::verify(schnorr_t", [&] {
                BOOST_TEST(crypto::verify(crypto::signing_schemes::schnorr,
                                          crypto::verification_policies::canonical, *schnorr, hash,
                                          *public_key)
                               .has_value());
            });
    covered("secp256k1 crypto::verify of ecdsa_sha256 of a message on secp256k1",
            "crypto::verify(ecdsa_sha256_t", [&] {
                BOOST_TEST(crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                                          crypto::verification_policies::low_s_only, *ecdsa, hash,
                                          *public_key)
                               .has_value());
            });
    covered("secp256k1 crypto::verify of ecdsa_sha256 of a digest on secp256k1",
            "crypto::verify(ecdsa_sha256_t", [&] {
                BOOST_TEST(crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                                          crypto::verification_policies::low_s_only, *ecdsa, digest,
                                          *public_key)
                               .has_value());
            });
    covered("secp256k1 crypto::verify of schnorr with another message on secp256k1",
            "crypto::verify(schnorr_t", [&] {
                BOOST_TEST(crypto::verify(crypto::signing_schemes::schnorr,
                                          crypto::verification_policies::canonical, *schnorr,
                                          secret_bytes(0x5d), xonly_key)
                               .error() == crypto::error::invalid_signature);
            });
    auto id_of_four = recoverable->bytes();
    id_of_four[64] = 4;
    auto const bad_id = secp::recoverable_signature::from_bytes(id_of_four);
    if (!BOOST_TEST(bad_id.has_value())) {
        return;
    }
    covered("secp256k1::recover with a recovery id of 4 on secp256k1", [&] {
        BOOST_TEST(secp::recover(crypto::signing_schemes::ecdsa_sha256_recoverable,
                                 crypto::verification_policies::low_s_only, *bad_id, hash)
                       .error() == crypto::error::invalid_signature);
    });
}

/** recover of Ethereum's scheme, of a message and of a digest, and with a recovery id of 4. */
void cover_ethereum_recovery() {
    auto const signer = keypair_of(0x53);
    bytes32 const hash = secret_bytes(0x5c);
    crypto::signing_schemes::prehashed const digest{hash};
    auto const keccak = signer.sign(crypto::signing_schemes::ecdsa_keccak256_recoverable, hash);
    if (!BOOST_TEST(keccak.has_value())) {
        return;
    }
    auto id_of_four = keccak->bytes();
    id_of_four[64] = 4;
    auto const bad_id = secp::recoverable_signature::from_bytes(id_of_four);
    if (!BOOST_TEST(bad_id.has_value())) {
        return;
    }
    covered("secp256k1::recover with ecdsa_keccak256_recoverable of a message on secp256k1",
            "secp256k1::recover(ecdsa_keccak256_recoverable_t", [&] {
                BOOST_TEST(secp::recover(crypto::signing_schemes::ecdsa_keccak256_recoverable,
                                         crypto::verification_policies::low_s_only, *keccak, hash)
                               .has_value());
            });
    covered("secp256k1::recover with ecdsa_keccak256_recoverable of a digest on secp256k1",
            "secp256k1::recover(ecdsa_keccak256_recoverable_t", [&] {
                BOOST_TEST(secp::recover(crypto::signing_schemes::ecdsa_keccak256_recoverable,
                                         crypto::verification_policies::low_s_only, *keccak, digest)
                               .has_value());
            });
    covered(
        "secp256k1::recover with ecdsa_keccak256_recoverable and a recovery id of 4 on "
        "secp256k1",
        "secp256k1::recover(ecdsa_keccak256_recoverable_t", [&] {
            BOOST_TEST(secp::recover(crypto::signing_schemes::ecdsa_keccak256_recoverable,
                                     crypto::verification_policies::low_s_only, *bad_id, hash)
                           .error() == crypto::error::invalid_signature);
        });
}

/** public_key::verify of both its schemes, each of a signature that does not verify too. */
void cover_public_key_verify() {
    auto const signer = keypair_of(0x52);
    bytes32 const hash = secret_bytes(0x5d);
    auto const public_key = signer.public_key();
    auto const schnorr = signer.sign(crypto::signing_schemes::schnorr, hash, secret_bytes(0x01));
    auto const ecdsa = signer.sign(crypto::signing_schemes::ecdsa_sha256, hash);
    if (!BOOST_TEST(public_key.has_value()) || !BOOST_TEST(schnorr.has_value()) ||
        !BOOST_TEST(ecdsa.has_value())) {
        return;
    }
    // The other scheme's signature, its bytes made into this scheme's type: it does not verify.
    auto const schnorr_as_ecdsa = secp::ecdsa_signature::from_bytes(schnorr->bytes());
    auto const ecdsa_as_schnorr = secp::schnorr_signature::from_bytes(ecdsa->bytes());
    if (!BOOST_TEST(schnorr_as_ecdsa.has_value()) || !BOOST_TEST(ecdsa_as_schnorr.has_value())) {
        return;
    }
    covered("secp256k1::public_key::verify of ecdsa_sha256 on secp256k1", [&] {
        BOOST_TEST(public_key
                       ->verify(crypto::signing_schemes::ecdsa_sha256,
                                crypto::verification_policies::low_s_only, *ecdsa, hash)
                       .has_value());
    });
    covered("secp256k1::public_key::verify of schnorr on secp256k1", [&] {
        BOOST_TEST(public_key
                       ->verify(crypto::signing_schemes::schnorr,
                                crypto::verification_policies::canonical, *schnorr, hash)
                       .has_value());
    });
    covered("secp256k1::public_key::verify of ecdsa_sha256 of another signature on secp256k1", [&] {
        BOOST_TEST(public_key
                       ->verify(crypto::signing_schemes::ecdsa_sha256,
                                crypto::verification_policies::low_s_only, *schnorr_as_ecdsa, hash)
                       .error() == crypto::error::invalid_signature);
    });
    covered("secp256k1::public_key::verify of schnorr of another signature on secp256k1", [&] {
        BOOST_TEST(public_key
                       ->verify(crypto::signing_schemes::schnorr,
                                crypto::verification_policies::canonical, *ecdsa_as_schnorr, hash)
                       .error() == crypto::error::invalid_signature);
    });
}

/**
 * The free crypto::from_secret and crypto::generate, each entering its own guard before the
 * member's, and crypto::from_bytes of a public key, which holds none, so that the member's is the
 * first it enters; each refused once before the backend (a short secret, a short key).
 */
void cover_free_factories() {
    auto const secret_key = secret_bytes(0x61);
    covered("secp256k1 crypto::from_secret on secp256k1", "crypto::from_secret",
            [&] { BOOST_TEST(crypto::from_secret<secp::keypair>(secret_key).has_value()); });
    covered("secp256k1 crypto::from_secret with a short secret on secp256k1", "crypto::from_secret",
            [&] {
                BOOST_TEST(
                    crypto::from_secret<secp::keypair>(std::span(secret_key).first(31)).error() ==
                    crypto::error::invalid_key_size);
            });
    covered("secp256k1 crypto::generate on secp256k1", "crypto::generate",
            [&] { BOOST_TEST(crypto::generate<secp::keypair>().has_value()); });
    auto const encoded = public_of(keypair_of(0x64)).compressed();
    covered("secp256k1 crypto::from_bytes of a public key on secp256k1", "public_key::from_bytes",
            [&] { BOOST_TEST(crypto::from_bytes<secp::public_key>(encoded).has_value()); });
    covered(
        "secp256k1 crypto::from_bytes of a short public key on secp256k1", "public_key::from_bytes",
        [&] {
            BOOST_TEST(crypto::from_bytes<secp::public_key>(std::span(encoded).first(32)).error() ==
                       crypto::error::invalid_public_key);
        });
}

/**
 * The free crypto::sign and crypto::agree, each entering its own guard before the member's, and
 * refused once before the backend (a moved-from key pair).
 */
void cover_free_forms() {
    auto const made = keypair_of(0x62);
    auto const empty = moved_from();
    auto const peer = keypair_of(0x63).public_key();
    bytes32 const hash = secret_bytes(0x5e);
    bytes32 const randomness = secret_bytes(0x5f);
    covered("secp256k1 crypto::sign with ecdsa_sha256 on secp256k1", "crypto::sign", [&] {
        BOOST_TEST(crypto::sign(made, crypto::signing_schemes::ecdsa_sha256, hash).has_value());
    });
    covered("secp256k1 crypto::sign hedged on secp256k1", "crypto::sign", [&] {
        BOOST_TEST(crypto::sign(made, crypto::signing_schemes::ecdsa_sha256, hash, randomness)
                       .has_value());
    });
    covered(
        "secp256k1 crypto::sign with schnorr's randomness given on secp256k1", "crypto::sign", [&] {
            BOOST_TEST(
                crypto::sign(made, crypto::signing_schemes::schnorr, hash, randomness).has_value());
        });
    covered(
        "secp256k1 crypto::sign with ecdsa_sha256_recoverable on secp256k1", "crypto::sign", [&] {
            BOOST_TEST(crypto::sign(made, crypto::signing_schemes::ecdsa_sha256_recoverable, hash)
                           .has_value());
        });
    covered("secp256k1 crypto::sign with ecdsa_keccak256_recoverable of a message on secp256k1",
            "crypto::sign", [&] {
                BOOST_TEST(
                    crypto::sign(made, crypto::signing_schemes::ecdsa_keccak256_recoverable, hash)
                        .has_value());
            });
    covered("secp256k1 crypto::sign with ecdsa_keccak256_recoverable of a digest on secp256k1",
            "crypto::sign", [&] {
                BOOST_TEST(crypto::sign(made, crypto::signing_schemes::ecdsa_keccak256_recoverable,
                                        crypto::signing_schemes::prehashed{hash})
                               .has_value());
            });
    covered("secp256k1 crypto::sign with schnorr, its randomness drawn, on secp256k1",
            "crypto::sign", [&] {
                BOOST_TEST(crypto::sign(made, crypto::signing_schemes::schnorr, hash).has_value());
            });
    covered("secp256k1 crypto::sign moved from on secp256k1", "crypto::sign", [&] {
        BOOST_TEST(crypto::sign(empty, crypto::signing_schemes::ecdsa_sha256, hash).error() ==
                   crypto::error::invalid_state);
    });
    covered("secp256k1 crypto::agree on secp256k1", "crypto::agree",
            [&] { BOOST_TEST(crypto::agree(made, *peer).has_value()); });
    covered("secp256k1 crypto::agree moved from on secp256k1", "crypto::agree", [&] {
        BOOST_TEST(crypto::agree(empty, *peer).error() == crypto::error::invalid_state);
    });
}

/** The ECDSA signatures' low-S members, a refusal of each. */
void cover_low_s() {
    auto const signer = keypair_of(0x62);
    auto const ecdsa = signer.sign(crypto::signing_schemes::ecdsa_sha256,
                                   crypto::signing_schemes::prehashed{secret_bytes(0x5e)});
    auto const recoverable = signer.sign(crypto::signing_schemes::ecdsa_sha256_recoverable,
                                         crypto::signing_schemes::prehashed{secret_bytes(0x5e)});
    if (!BOOST_TEST(ecdsa.has_value()) || !BOOST_TEST(recoverable.has_value())) {
        return;
    }
    secp::ecdsa_signature const zero_signature{};
    secp::recoverable_signature const zero_recoverable{};
    constexpr char const* ecdsa_tag = "secp256k1_ecdsa_signature_tag::";
    constexpr char const* recoverable_tag = "secp256k1_recoverable_signature_tag::";
    covered("secp256k1::ecdsa_signature::low_s on secp256k1", std::string(ecdsa_tag) + "low_s",
            [&] { BOOST_TEST(ecdsa->low_s().has_value()); });
    covered("secp256k1::ecdsa_signature::is_low_s on secp256k1",
            std::string(ecdsa_tag) + "is_low_s", [&] { BOOST_TEST(ecdsa->is_low_s()); });
    covered("secp256k1::ecdsa_signature::low_s of a zero signature on secp256k1",
            std::string(ecdsa_tag) + "low_s", [&] {
                BOOST_TEST(zero_signature.low_s().error() == crypto::error::invalid_signature);
            });
    covered("secp256k1::ecdsa_signature::is_low_s of a zero signature on secp256k1",
            std::string(ecdsa_tag) + "is_low_s", [&] { BOOST_TEST(!zero_signature.is_low_s()); });
    covered("secp256k1::recoverable_signature::low_s on secp256k1",
            std::string(recoverable_tag) + "low_s",
            [&] { BOOST_TEST(recoverable->low_s().has_value()); });
    covered("secp256k1::recoverable_signature::is_low_s on secp256k1",
            std::string(recoverable_tag) + "is_low_s",
            [&] { BOOST_TEST(recoverable->is_low_s()); });
    covered("secp256k1::recoverable_signature::low_s of a zero signature on secp256k1",
            std::string(recoverable_tag) + "low_s", [&] {
                BOOST_TEST(zero_recoverable.low_s().error() == crypto::error::invalid_signature);
            });
    covered("secp256k1::recoverable_signature::is_low_s of a zero signature on secp256k1",
            std::string(recoverable_tag) + "is_low_s",
            [&] { BOOST_TEST(!zero_recoverable.is_low_s()); });
}

// ---------------------------------------------------------------------------------------------
// curves/secp256k1/ellswift.hpp.
// ---------------------------------------------------------------------------------------------

/** ElligatorSwift's encoding, decoding, creation and exchange, of a moved-from key pair too. */
void cover_ellswift() {
    auto const initiator = keypair_of(0x71);
    auto const responder = keypair_of(0x72);
    auto const empty = moved_from();
    bytes32 const randomness = secret_bytes(0x09);
    auto const initiator_encoding = secp::ellswift_create(initiator, randomness);
    auto const responder_encoding = secp::ellswift_create(responder, randomness);
    if (!BOOST_TEST(initiator_encoding.has_value()) ||
        !BOOST_TEST(responder_encoding.has_value())) {
        return;
    }
    auto const responder_key = public_of(responder);
    std::array<std::uint8_t, secp::ellswift_size> encoded{};
    covered("secp256k1::ellswift_encode on secp256k1",
            [&] { encoded = secp::ellswift_encode(responder_key, randomness); });
    BOOST_TEST(secp::ellswift_decode(encoded) == responder_key);
    // Each check calls the function alone: the comparison, guarded too, runs after it.
    std::optional<secp::public_key> decoded;
    covered("secp256k1::ellswift_decode on secp256k1",
            [&] { decoded = secp::ellswift_decode(*responder_encoding); });
    BOOST_TEST((decoded && *decoded == responder_key));
    covered("secp256k1::ellswift_create on secp256k1",
            [&] { BOOST_TEST(secp::ellswift_create(initiator, randomness).has_value()); });
    covered("secp256k1::ellswift_xdh on secp256k1", [&] {
        BOOST_TEST(secp::ellswift_xdh(initiator, *initiator_encoding, *responder_encoding,
                                      secp::ellswift_party::initiator)
                       .has_value());
    });
    covered("secp256k1::ellswift_create moved from on secp256k1", [&] {
        BOOST_TEST(secp::ellswift_create(empty, randomness).error() ==
                   crypto::error::invalid_state);
    });
    covered("secp256k1::ellswift_xdh moved from on secp256k1", [&] {
        BOOST_TEST(secp::ellswift_xdh(empty, *initiator_encoding, *responder_encoding,
                                      secp::ellswift_party::responder)
                       .error() == crypto::error::invalid_state);
    });
}

// ---------------------------------------------------------------------------------------------
// curves/secp256k1/formats.hpp.
// ---------------------------------------------------------------------------------------------

namespace formats_coverage {

namespace formats = crypto::formats;
namespace codecs = webcpp::codecs;
using point_codec = codecs::value_codec<formats::raw_t<>, secp::public_key>;
using compressed_codec =
    codecs::value_codec<formats::raw_t<formats::compressed_t>, secp::public_key>;
using xonly_codec = codecs::value_codec<formats::raw_t<formats::xonly_t>, secp::public_key>;
using spki_codec = codecs::value_codec<formats::spki_t<>, secp::public_key>;
using compressed_spki_codec =
    codecs::value_codec<formats::spki_t<formats::compressed_t>, secp::public_key>;
using xonly_key_codec = codecs::value_codec<formats::raw_t<>, secp::xonly_public_key>;
using secret_codec = codecs::value_codec<formats::raw_t<>, secp::keypair>;
using pkcs8_codec = codecs::value_codec<formats::pkcs8_t, secp::keypair>;
using der_codec = codecs::value_codec<formats::der_t, secp::ecdsa_signature>;

/** The key pair the checks encode and decode, its public key, and the buffers of its encodings. */
struct buffers {
    /** The key pair. */
    secp::keypair const& made;
    /** A key pair moved from. */
    secp::keypair const& empty;
    /** Its public key. */
    secp::public_key const& key;
    /** The point. */
    std::array<std::uint8_t, 65> point{};
    /** The compressed point. */
    std::array<std::uint8_t, 33> compressed{};
    /** The x-only key's x. */
    std::array<std::uint8_t, 32> xonly{};
    /** The SPKI. */
    std::array<std::uint8_t, 88> spki{};
    /** The compressed SPKI. */
    std::array<std::uint8_t, 56> compressed_spki{};
    /** The secret key, the key pair's raw. */
    std::array<std::uint8_t, 32> secret{};
    /** The PKCS#8. */
    std::array<std::uint8_t, 135> pkcs8{};
};

/** The public key's encodes, raw, raw(xonly) and spki in their forms. */
void cover_public_encodes(buffers& values) {
    covered("secp256k1 value_codec::encode of raw of a public key on secp256k1",
            "value_codec::encode", [&] {
                BOOST_TEST(point_codec::encode(formats::raw, values.key, values.point).has_value());
            });
    covered("secp256k1 value_codec::encode of raw(compressed) on secp256k1", "value_codec::encode",
            [&] {
                BOOST_TEST(compressed_codec::encode(formats::raw(formats::compressed), values.key,
                                                    values.compressed)
                               .has_value());
            });
    covered("secp256k1 value_codec::encode of raw(xonly) on secp256k1", "value_codec::encode", [&] {
        BOOST_TEST(xonly_codec::encode(formats::raw(formats::xonly), values.key, values.xonly)
                       .has_value());
    });
    covered("secp256k1 value_codec::encode of raw(xonly) into a short output on secp256k1",
            "value_codec::encode", [&] {
                BOOST_TEST(xonly_codec::encode(formats::raw(formats::xonly), values.key,
                                               std::span(values.xonly).first(31))
                               .error() == codecs::error::output_too_small);
            });
    covered("secp256k1 value_codec::encode of spki on secp256k1", "value_codec::encode", [&] {
        BOOST_TEST(spki_codec::encode(formats::spki, values.key, values.spki).has_value());
    });
    covered("secp256k1 value_codec::encode of spki(compressed) on secp256k1", "value_codec::encode",
            [&] {
                BOOST_TEST(compressed_spki_codec::encode(formats::spki(formats::compressed),
                                                         values.key, values.compressed_spki)
                               .has_value());
            });
    covered("secp256k1 value_codec::encode of spki into a short output on secp256k1",
            "value_codec::encode", [&] {
                BOOST_TEST(
                    spki_codec::encode(formats::spki, values.key, std::span(values.spki).first(1))
                        .error() == codecs::error::output_too_small);
            });
}

/** The public key's decodes, raw and spki in their forms, and the x-only key's raw. */
void cover_public_decodes(buffers& values) {
    covered("secp256k1 value_codec::decode of raw of a public key on secp256k1",
            "value_codec::decode",
            [&] { BOOST_TEST(point_codec::decode(formats::raw, values.point).has_value()); });
    covered(
        "secp256k1 value_codec::decode of raw(compressed) of 65 bytes on secp256k1",
        "value_codec::decode", [&] {
            BOOST_TEST(
                compressed_codec::decode(formats::raw(formats::compressed), values.point).error() ==
                crypto::error::invalid_public_key);
        });
    covered("secp256k1 value_codec::decode of spki on secp256k1", "value_codec::decode",
            [&] { BOOST_TEST(spki_codec::decode(formats::spki, values.spki).has_value()); });
    covered(
        "secp256k1 value_codec::decode of a compressed spki on secp256k1", "value_codec::decode",
        [&] { BOOST_TEST(spki_codec::decode(formats::spki, values.compressed_spki).has_value()); });
    covered(
        "secp256k1 value_codec::decode of a short spki on secp256k1", "value_codec::decode", [&] {
            BOOST_TEST(spki_codec::decode(formats::spki, std::span(values.spki).first(1)).error() ==
                       crypto::error::invalid_encoding);
        });
    auto const xonly_key = values.key.xonly();
    covered(
        "secp256k1 value_codec::encode of an x-only key's raw on secp256k1", "value_codec::encode",
        [&] {
            BOOST_TEST(xonly_key_codec::encode(formats::raw, xonly_key, values.xonly).has_value());
        });
    covered("secp256k1 value_codec::decode of an x-only key's raw on secp256k1",
            "value_codec::decode",
            [&] { BOOST_TEST(xonly_key_codec::decode(formats::raw, values.xonly).has_value()); });
    covered(
        "secp256k1 value_codec::decode of a short x-only key on secp256k1", "value_codec::decode",
        [&] {
            BOOST_TEST(
                xonly_key_codec::decode(formats::raw, std::span(values.xonly).first(31)).error() ==
                crypto::error::invalid_public_key);
        });
}

/** Every function of the key pair's raw and pkcs8, each entering its own guard first. */
void cover_private(buffers& values) {
    covered("secp256k1 value_codec::encode of pkcs8 on secp256k1", "value_codec::encode", [&] {
        BOOST_TEST(pkcs8_codec::encode(formats::pkcs8, values.made, values.pkcs8).has_value());
    });
    covered(
        "secp256k1 value_codec::encode of pkcs8 moved from on secp256k1", "value_codec::encode",
        [&] {
            BOOST_TEST(pkcs8_codec::encode(formats::pkcs8, values.empty, values.pkcs8).error() ==
                       crypto::error::invalid_state);
        });
    covered("secp256k1 value_codec::decode of pkcs8 on secp256k1", "value_codec::decode",
            [&] { BOOST_TEST(pkcs8_codec::decode(formats::pkcs8, values.pkcs8).has_value()); });
    covered("secp256k1 value_codec::decode of a short pkcs8 on secp256k1", "value_codec::decode",
            [&] {
                BOOST_TEST(
                    pkcs8_codec::decode(formats::pkcs8, std::span(values.pkcs8).first(1)).error() ==
                    crypto::error::invalid_encoding);
            });
    covered(
        "secp256k1 value_codec::encode of raw of a key pair on secp256k1", "value_codec::encode",
        [&] {
            BOOST_TEST(secret_codec::encode(formats::raw, values.made, values.secret).has_value());
        });
    covered(
        "secp256k1 value_codec::encode of raw of a key pair moved from on secp256k1",
        "value_codec::encode", [&] {
            BOOST_TEST(secret_codec::encode(formats::raw, values.empty, values.secret).error() ==
                       crypto::error::invalid_state);
        });
    covered("secp256k1 value_codec::decode of raw of a key pair on secp256k1",
            "value_codec::decode",
            [&] { BOOST_TEST(secret_codec::decode(formats::raw, values.secret).has_value()); });
    covered(
        "secp256k1 value_codec::decode of a short raw of a key pair on secp256k1",
        "value_codec::decode", [&] {
            BOOST_TEST(
                secret_codec::decode(formats::raw, std::span(values.secret).first(31)).error() ==
                crypto::error::invalid_key_size);
        });
}

/**
 * The key pair's decode with a memory resource, of raw, pkcs8 and pem(pkcs8), each entering its own
 * guard first (the detail decode's, the value codec's, is entered after it), and refused once.
 */
void cover_resource_decodes(buffers const& values) {
    std::pmr::memory_resource* const resource = std::pmr::get_default_resource();
    char const* const member = "secp256k1::basic_keypair::decode(memory_resource";
    covered(
        "secp256k1::basic_keypair::decode of raw with a memory resource on secp256k1", member, [&] {
            BOOST_TEST(secp::keypair::decode(formats::raw, values.secret, resource).has_value());
        });
    covered("secp256k1::basic_keypair::decode of a short raw with a memory resource on secp256k1",
            member, [&] {
                BOOST_TEST(secp::keypair::decode(formats::raw, std::span(values.secret).first(31),
                                                 resource)
                               .error() == crypto::error::invalid_key_size);
            });
    covered(
        "secp256k1::basic_keypair::decode of pkcs8 with a memory resource on secp256k1", member,
        [&] {
            BOOST_TEST(secp::keypair::decode(formats::pkcs8, values.pkcs8, resource).has_value());
        });
    covered("secp256k1::basic_keypair::decode of a short pkcs8 with a memory resource on secp256k1",
            member, [&] {
                BOOST_TEST(secp::keypair::decode(formats::pkcs8, std::span(values.pkcs8).first(1),
                                                 resource)
                               .error() == crypto::error::invalid_encoding);
            });
    auto const text = crypto::encode(formats::pem(formats::pkcs8), values.made);
    if (!BOOST_TEST(text.has_value())) {
        return;
    }
    covered(
        "secp256k1::basic_keypair::decode of pem(pkcs8) with a memory resource on secp256k1",
        member, [&] {
            BOOST_TEST(secp::keypair::decode(formats::pem(formats::pkcs8), text->view(), resource)
                           .has_value());
        });
    covered(
        "secp256k1::basic_keypair::decode of an empty pem(pkcs8) with a memory resource on "
        "secp256k1",
        member, [&] {
            BOOST_TEST(
                !secp::keypair::decode(formats::pem(formats::pkcs8), std::string_view{}, resource)
                     .has_value());
        });
}

/** The ECDSA signature's DER both ways, each refused once before libsecp256k1. */
void cover_der() {
    auto const signer = keypair_of(0x61);
    auto const ecdsa = signer.sign(crypto::signing_schemes::ecdsa_sha256,
                                   crypto::signing_schemes::prehashed{secret_bytes(0x5d)});
    if (!BOOST_TEST(ecdsa.has_value())) {
        return;
    }
    std::array<std::uint8_t, 72> der{};
    std::size_t der_size = 0;
    covered("secp256k1 value_codec::encode of der on secp256k1", "value_codec::encode", [&] {
        auto const written = der_codec::encode(formats::der, *ecdsa, der);
        if (BOOST_TEST(written.has_value())) {
            der_size = *written;
        }
    });
    covered("secp256k1 value_codec::decode of der on secp256k1", "value_codec::decode", [&] {
        BOOST_TEST(der_codec::decode(formats::der, std::span(der).first(der_size)).has_value());
    });
    std::array<std::uint8_t, 64> zero_r{};
    std::ranges::copy(std::span(ecdsa->bytes()).last(32), zero_r.begin() + 32);
    auto const out_of_range = secp::ecdsa_signature::from_bytes(zero_r);
    covered("secp256k1 value_codec::encode of der with r = 0 on secp256k1", "value_codec::encode",
            [&] {
                BOOST_TEST(out_of_range.has_value() &&
                           der_codec::encode(formats::der, *out_of_range, der).error() ==
                               crypto::error::invalid_signature);
            });
    covered("secp256k1 value_codec::decode of der of nothing on secp256k1", "value_codec::decode",
            [&] {
                BOOST_TEST(der_codec::decode(formats::der, std::span(der).first(0)).error() ==
                           crypto::error::invalid_signature);
            });
    enters_crypto("secp256k1 crypto::encode of der on secp256k1",
                  [&] { BOOST_TEST(crypto::encode(formats::der, *ecdsa).has_value()); });
    enters_crypto("secp256k1 crypto::decode of der on secp256k1", [&] {
        BOOST_TEST(
            crypto::decode<secp::ecdsa_signature>(formats::der, std::span(der).first(der_size))
                .has_value());
    });
    // The three signatures' raw: their bytes, with no libsecp256k1 call.
    webcpp::test::uncovered(
        "secp256k1 value_codec::encode of raw of an ECDSA signature on secp256k1",
        [&] { BOOST_TEST(crypto::encode(formats::raw, *ecdsa).has_value()); });
    webcpp::test::uncovered(
        "secp256k1 value_codec::decode of raw of an ECDSA signature on secp256k1", [&] {
            BOOST_TEST(
                crypto::decode<secp::ecdsa_signature>(formats::raw, ecdsa->bytes()).has_value());
        });
}

/** crypto::encode and crypto::decode of the guarded pairs, each entering a guard of crypto's. */
void cover_verbs(buffers const& values) {
    enters_crypto("secp256k1 crypto::encode of pkcs8 on secp256k1",
                  [&] { BOOST_TEST(crypto::encode(formats::pkcs8, values.made).has_value()); });
    enters_crypto("secp256k1 crypto::decode of pkcs8 on secp256k1", [&] {
        BOOST_TEST(crypto::decode<secp::keypair>(formats::pkcs8, values.pkcs8).has_value());
    });
    enters_crypto("secp256k1 crypto::encode of pem(pkcs8) on secp256k1", [&] {
        BOOST_TEST(crypto::encode(formats::pem(formats::pkcs8), values.made).has_value());
    });
    enters_crypto("secp256k1 crypto::decode of pem(pkcs8) on secp256k1", [&] {
        auto const text = crypto::encode(formats::pem(formats::pkcs8), values.made);
        BOOST_TEST(
            text.has_value() &&
            crypto::decode<secp::keypair>(formats::pem(formats::pkcs8), text->view()).has_value());
    });
    enters_crypto("secp256k1 crypto::encode of spki on secp256k1",
                  [&] { BOOST_TEST(crypto::encode(formats::spki, values.key).has_value()); });
    enters_crypto("secp256k1 crypto::decode of spki on secp256k1", [&] {
        BOOST_TEST(crypto::decode<secp::public_key>(formats::spki, values.spki).has_value());
    });
    enters_crypto("secp256k1 crypto::encode of raw(xonly) on secp256k1", [&] {
        BOOST_TEST(crypto::encode(formats::raw(formats::xonly), values.key).has_value());
    });
    enters_crypto("secp256k1 crypto::decode of an x-only key's raw on secp256k1", [&] {
        BOOST_TEST(
            crypto::decode<secp::xonly_public_key>(formats::raw(formats::xonly), values.xonly)
                .has_value());
    });
    enters_crypto("secp256k1 crypto::encode of raw of a key pair on secp256k1",
                  [&] { BOOST_TEST(crypto::encode(formats::raw, values.made).has_value()); });
    enters_crypto("secp256k1 crypto::decode of raw of a key pair on secp256k1", [&] {
        BOOST_TEST(crypto::decode<secp::keypair>(formats::raw, values.secret).has_value());
    });
}

}  // namespace formats_coverage

/**
 * secp256k1's formats (design R35): the value codecs as codecs calls them, each with an encoding
 * and one refused, inside their own guards (from_bytes', from_secret's and the members', which
 * they call, are entered after theirs); crypto::encode and crypto::decode of the guarded pairs,
 * which enter a guard of crypto's; and the signatures' raw, which enter none.
 */
void cover_formats() {
    auto const made = keypair_of(0x81);
    auto const empty = moved_from();
    auto const key = public_of(made);
    formats_coverage::buffers values{.made = made, .empty = empty, .key = key};
    formats_coverage::cover_public_encodes(values);
    formats_coverage::cover_public_decodes(values);
    formats_coverage::cover_private(values);
    formats_coverage::cover_resource_decodes(values);
    formats_coverage::cover_der();
    formats_coverage::cover_verbs(values);
}

// ---------------------------------------------------------------------------------------------
// curves/secp256k1/musig.hpp.
// ---------------------------------------------------------------------------------------------

/** MuSig2's aggregate key of two keys: its four members, and key_aggregate refused. */
void cover_musig_key() {
    std::array<secp::public_key, 2> const keys{
        public_of(keypair_of(0x91)),
        public_of(keypair_of(0x92)),
    };
    auto space = lent(musig::workspace_size(keys.size()));
    covered("musig::key_aggregate on secp256k1",
            [&] { BOOST_TEST(musig::key_aggregate(keys, space).has_value()); });
    covered("musig::key_aggregate of no key on secp256k1", [&] {
        BOOST_TEST(musig::key_aggregate(std::span(keys).first(0), space).error() ==
                   crypto::error::invalid_input_size);
    });
    auto aggregate = musig::key_aggregate(keys, space);
    if (!BOOST_TEST(aggregate.has_value())) {
        return;
    }
    bytes32 const tweak = secret_bytes(0x0a);
    bytes32 const too_large = secret_bytes(0xff);
    std::optional<secp::xonly_public_key> xonly_key;
    covered("musig::aggregate_key::xonly_public_key on secp256k1",
            [&] { xonly_key.emplace(aggregate->xonly_public_key()); });
    BOOST_TEST((xonly_key && xonly_key->bytes() != bytes32{}));
    std::optional<secp::public_key> full_key;
    covered("musig::aggregate_key::full_public_key on secp256k1",
            [&] { full_key = aggregate->full_public_key(); });
    BOOST_TEST((full_key && !(*full_key == keys[0])));
    covered("musig::aggregate_key::tweak_add on secp256k1",
            [&] { BOOST_TEST(aggregate->tweak_add(tweak).has_value()); });
    covered("musig::aggregate_key::tweak_xonly_add on secp256k1",
            [&] { BOOST_TEST(aggregate->tweak_xonly_add(tweak).has_value()); });
    covered("musig::aggregate_key::tweak_add of a tweak too large on secp256k1", [&] {
        BOOST_TEST(aggregate->tweak_add(too_large).error() == crypto::error::invalid_secret_key);
    });
    covered("musig::aggregate_key::tweak_xonly_add of a tweak too large on secp256k1", [&] {
        BOOST_TEST(aggregate->tweak_xonly_add(too_large).error() ==
                   crypto::error::invalid_secret_key);
    });
}

/** MuSig2's encodings: each parse, a short one refused, and each serialisation. */
void cover_musig_encodings(musig::public_nonce const& public_nonce,
                           musig::aggregate_nonce const& aggregate_nonce,
                           musig::partial_signature const& part) {
    std::array<std::uint8_t, musig::public_nonce_size> public_bytes{};
    std::array<std::uint8_t, musig::aggregate_nonce_size> aggregate_bytes{};
    std::array<std::uint8_t, musig::partial_signature_size> part_bytes{};
    covered("musig::serialize_public_nonce on secp256k1",
            [&] { public_bytes = musig::serialize_public_nonce(public_nonce); });
    covered("musig::serialize_aggregate_nonce on secp256k1",
            [&] { aggregate_bytes = musig::serialize_aggregate_nonce(aggregate_nonce); });
    covered("musig::serialize_partial_signature on secp256k1",
            [&] { part_bytes = musig::serialize_partial_signature(part); });
    covered("musig::parse_public_nonce on secp256k1",
            [&] { BOOST_TEST(musig::parse_public_nonce(public_bytes).has_value()); });
    covered("musig::parse_aggregate_nonce on secp256k1",
            [&] { BOOST_TEST(musig::parse_aggregate_nonce(aggregate_bytes).has_value()); });
    covered("musig::parse_partial_signature on secp256k1",
            [&] { BOOST_TEST(musig::parse_partial_signature(part_bytes).has_value()); });
    covered("musig::parse_public_nonce of a short encoding on secp256k1", [&] {
        BOOST_TEST(musig::parse_public_nonce(std::span(public_bytes).first(1)).error() ==
                   crypto::error::invalid_input_size);
    });
    covered("musig::parse_aggregate_nonce of a short encoding on secp256k1", [&] {
        BOOST_TEST(musig::parse_aggregate_nonce(std::span(aggregate_bytes).first(1)).error() ==
                   crypto::error::invalid_input_size);
    });
    covered("musig::parse_partial_signature of a short encoding on secp256k1", [&] {
        BOOST_TEST(musig::parse_partial_signature(std::span(part_bytes).first(1)).error() ==
                   crypto::error::invalid_input_size);
    });
}

/** A MuSig2 signature of two signers, as each step of its round leaves it. */
struct musig_round {
    /** The first signer. */
    secp::keypair alice = keypair_of(0x93);
    /** The second signer. */
    secp::keypair bob = keypair_of(0x94);
    /** Their public keys, in the order they are aggregated. */
    std::array<secp::public_key, 2> keys{public_of(alice), public_of(bob)};
    /** The 32-byte message signed. */
    bytes32 message = secret_bytes(0x5e);
    /** The aggregate of their keys. */
    std::optional<musig::aggregate_key> aggregate;
    /** The first signer's nonce. */
    std::optional<musig::nonce_pair> alice_nonce;
    /** The second signer's nonce. */
    std::optional<musig::nonce_pair> bob_nonce;
    /** A nonce of the second signer, which a moved-from key pair is refused to sign with. */
    std::optional<musig::nonce_pair> spare_nonce;
    /** The sum of both public nonces. */
    std::optional<musig::aggregate_nonce> nonce_sum;
    /** The session of the message. */
    std::optional<musig::session> session;
    /** The partial signatures, the first signer's first. */
    std::vector<musig::partial_signature> parts;

    /** Both public nonces, the first signer's first; both nonces are made. */
    [[nodiscard]] std::array<musig::public_nonce, 2> publics() const {
        return {alice_nonce->public_part, bob_nonce->public_part};
    }
};

/**
 * MuSig2's first round, as secp256k1_musig_test.cpp builds it: generate_nonce, of a moved-from key
 * pair too, and nonce_aggregate, of no nonce too.
 *
 * @param round The round, whose aggregate key is made.
 * @return Whether every nonce and their sum are made.
 */
bool cover_musig_nonces(musig_round& round) {
    auto const empty = moved_from();
    covered("musig::generate_nonce on secp256k1", [&] {
        auto made = musig::generate_nonce(round.alice, *round.aggregate, round.message);
        if (BOOST_TEST(made.has_value())) {
            round.alice_nonce.emplace(std::move(*made));
        }
    });
    covered("musig::generate_nonce moved from on secp256k1", [&] {
        BOOST_TEST(musig::generate_nonce(empty, *round.aggregate, round.message).error() ==
                   crypto::error::invalid_state);
    });
    auto bob_nonce = musig::generate_nonce(round.bob, *round.aggregate, round.message);
    auto spare_nonce = musig::generate_nonce(round.bob, *round.aggregate, round.message);
    if (!round.alice_nonce || !BOOST_TEST(bob_nonce.has_value()) ||
        !BOOST_TEST(spare_nonce.has_value())) {
        return false;
    }
    round.bob_nonce.emplace(std::move(*bob_nonce));
    round.spare_nonce.emplace(std::move(*spare_nonce));
    auto const publics = round.publics();
    auto space = lent(musig::workspace_size(publics.size()));
    covered("musig::nonce_aggregate on secp256k1", [&] {
        auto const summed = musig::nonce_aggregate(publics, space);
        if (BOOST_TEST(summed.has_value())) {
            round.nonce_sum = *summed;
        }
    });
    covered("musig::nonce_aggregate of no nonce on secp256k1", [&] {
        BOOST_TEST(musig::nonce_aggregate(std::span(publics).first(0), space).error() ==
                   crypto::error::invalid_input_size);
    });
    return round.nonce_sum.has_value();
}

/**
 * MuSig2's second round: nonce_process, and partial_sign, of a moved-from key pair too.
 *
 * @param round The round, whose nonces and their sum are made.
 * @return Whether the session and both partial signatures are made.
 */
bool cover_musig_signing(musig_round& round) {
    auto const empty = moved_from();
    covered("musig::nonce_process on secp256k1", [&] {
        auto const processed =
            musig::nonce_process(*round.nonce_sum, round.message, *round.aggregate);
        if (BOOST_TEST(processed.has_value())) {
            round.session = *processed;
        }
    });
    if (!round.session) {
        return false;
    }
    covered("musig::partial_sign on secp256k1", [&] {
        auto const part =
            musig::partial_sign(round.alice, std::move(round.alice_nonce->secret_part),
                                *round.aggregate, *round.session);
        if (BOOST_TEST(part.has_value())) {
            round.parts.push_back(*part);
        }
    });
    covered("musig::partial_sign moved from on secp256k1", [&] {
        BOOST_TEST(musig::partial_sign(empty, std::move(round.spare_nonce->secret_part),
                                       *round.aggregate, *round.session)
                       .error() == crypto::error::invalid_state);
    });
    auto const bob_part = musig::partial_sign(round.bob, std::move(round.bob_nonce->secret_part),
                                              *round.aggregate, *round.session);
    if (round.parts.empty() || !BOOST_TEST(bob_part.has_value())) {
        return false;
    }
    round.parts.push_back(*bob_part);
    return true;
}

/**
 * The end of a MuSig2 round: partial_signature_verify, and partial_signature_aggregate, of no
 * part too; then the encodings of its nonces and signatures.
 *
 * @param round The round, whose partial signatures are made.
 */
void cover_musig_aggregation(musig_round const& round) {
    auto const publics = round.publics();
    covered("musig::partial_signature_verify on secp256k1", [&] {
        BOOST_TEST(musig::partial_signature_verify(round.parts[0], publics[0], round.keys[0],
                                                   *round.aggregate, *round.session)
                       .has_value());
    });
    auto space = lent(musig::workspace_size(round.parts.size()));
    covered("musig::partial_signature_aggregate on secp256k1", [&] {
        BOOST_TEST(
            musig::partial_signature_aggregate(*round.session, round.parts, space).has_value());
    });
    covered("musig::partial_signature_aggregate of no part on secp256k1", [&] {
        BOOST_TEST(musig::partial_signature_aggregate(*round.session,
                                                      std::span(round.parts).first(0), space)
                       .error() == crypto::error::invalid_input_size);
    });
    cover_musig_encodings(publics[0], *round.nonce_sum, round.parts[0]);
}

/** A whole MuSig2 round of two signers, as secp256k1_musig_test.cpp builds it. */
void cover_musig_round() {
    musig_round round;
    auto space = lent(musig::workspace_size(round.keys.size()));
    auto const aggregate = musig::key_aggregate(round.keys, space);
    if (!BOOST_TEST(aggregate.has_value())) {
        return;
    }
    round.aggregate = *aggregate;
    if (cover_musig_nonces(round) && cover_musig_signing(round)) {
        cover_musig_aggregation(round);
    }
}

// ---------------------------------------------------------------------------------------------
// curves/secp256k1/silent_payments.hpp.
// ---------------------------------------------------------------------------------------------

/** A label lookup that knows one label, as a wallet's does. */
struct one_label {
    /** The label known. */
    sp::label known;

    /**
     * The label's tweak when the candidate is its point.
     *
     * @param candidate The label's point libsecp256k1 asks about.
     * @return The tweak, or nothing.
     */
    [[nodiscard]] std::optional<std::span<std::uint8_t const, 32>> operator()(
        std::span<std::uint8_t const, 33> candidate) const noexcept {
        if (std::ranges::equal(known.point, candidate)) {
            return std::span<std::uint8_t const, 32>(known.tweak);
        }
        return std::nullopt;
    }
};

/** A silent payment, as each step of sending and receiving it leaves it. */
struct silent_payment {
    /** The sender, with one plain input. */
    secp::keypair sender = keypair_of(0xa1);
    /** The recipient's scan key pair. */
    secp::keypair scan_key = keypair_of(0xa2);
    /** The recipient's spend key. */
    secp::public_key spend_key = public_of(keypair_of(0xa3));
    /** The smallest outpoint of the sender's inputs. */
    std::array<std::uint8_t, sp::outpoint_size> outpoint{1, 2, 3};
    /** The recipient's label. */
    std::optional<sp::label> made_label;
    /** The spend key with the label, which the sender pays. */
    std::optional<secp::public_key> labelled_key;
    /** The output the sender made. */
    std::array<bytes32, 1> outputs{};
    /** The summary of the sender's inputs, which the recipient scans with. */
    std::optional<sp::previous_outputs_summary> summary;
};

/**
 * create_label, of a moved-from key pair too, and create_labeled_spend_key.
 *
 * @param payment The payment, with no label yet.
 * @return Whether the label and the labelled spend key are made.
 */
bool cover_silent_payment_labels(silent_payment& payment) {
    auto const empty = moved_from();
    covered("silent_payments::create_label on secp256k1", [&] {
        auto const created = sp::create_label(payment.scan_key, 1);
        if (BOOST_TEST(created.has_value())) {
            payment.made_label = *created;
        }
    });
    covered("silent_payments::create_label moved from on secp256k1", [&] {
        BOOST_TEST(sp::create_label(empty, 1).error() == crypto::error::invalid_state);
    });
    if (!payment.made_label) {
        return false;
    }
    covered("silent_payments::create_labeled_spend_key on secp256k1", [&] {
        auto const created = sp::create_labeled_spend_key(payment.spend_key, *payment.made_label);
        if (BOOST_TEST(created.has_value())) {
            payment.labelled_key = *created;
        }
    });
    return payment.labelled_key.has_value();
}

/**
 * Sending: create_outputs to the labelled address, to no recipient too, and
 * make_previous_outputs_summary of the sender's key, of no input too.
 *
 * @param payment The payment, whose labelled spend key is made.
 * @return Whether the output and the summary are made.
 */
bool cover_silent_payment_sending(silent_payment& payment) {
    auto const scan_public = public_of(payment.scan_key);
    sp::recipient const address{.scan_key = scan_public, .spend_key = *payment.labelled_key};
    std::array<sp::recipient, 1> const recipients{address};
    std::array<secp::keypair const*, 1> const plain{&payment.sender};
    auto send_space = lent(sp::send_workspace_size(1, 0, 1));
    covered("silent_payments::create_outputs on secp256k1", [&] {
        BOOST_TEST(
            sp::create_outputs(recipients, payment.outpoint, {}, plain, payment.outputs, send_space)
                .has_value());
    });
    covered("silent_payments::create_outputs to no recipient on secp256k1", [&] {
        BOOST_TEST(sp::create_outputs(std::span(recipients).first(0), payment.outpoint, {}, plain,
                                      std::span(payment.outputs).first(0), send_space)
                       .error() == crypto::error::invalid_input_size);
    });
    std::array<secp::public_key, 1> const sender_keys{public_of(payment.sender)};
    auto summary_space = lent(sp::summary_workspace_size(0, 1));
    covered("silent_payments::make_previous_outputs_summary on secp256k1", [&] {
        auto const made =
            sp::make_previous_outputs_summary(payment.outpoint, {}, sender_keys, summary_space);
        if (BOOST_TEST(made.has_value())) {
            payment.summary = *made;
        }
    });
    covered("silent_payments::make_previous_outputs_summary of no input on secp256k1", [&] {
        BOOST_TEST(sp::make_previous_outputs_summary(payment.outpoint, {},
                                                     std::span(sender_keys).first(0), summary_space)
                       .error() == crypto::error::invalid_input_size);
    });
    return payment.summary.has_value();
}

/**
 * Receiving: scan_outputs with no label, with a lookup that finds the output (the program's
 * lookup runs inside the guard, ruling R6), and of no output.
 *
 * @param payment The payment, whose output and summary are made.
 */
void cover_silent_payment_scanning(silent_payment const& payment) {
    std::array<sp::found_output, 1> found{};
    auto space = lent(sp::scan_workspace_size(1));
    std::span<bytes32 const> const outputs(payment.outputs);
    one_label const lookup{.known = *payment.made_label};
    covered("silent_payments::scan_outputs on secp256k1", [&] {
        BOOST_TEST(sp::scan_outputs(payment.scan_key, payment.spend_key, *payment.summary, outputs,
                                    found, space)
                       .has_value());
    });
    covered("silent_payments::scan_outputs with a label lookup on secp256k1", [&] {
        auto const count = sp::scan_outputs(payment.scan_key, payment.spend_key, *payment.summary,
                                            outputs, found, space, lookup);
        if (BOOST_TEST(count.has_value())) {
            BOOST_TEST_EQ(*count, 1U);
        }
    });
    covered("silent_payments::scan_outputs of no output on secp256k1", [&] {
        BOOST_TEST(sp::scan_outputs(payment.scan_key, payment.spend_key, *payment.summary,
                                    outputs.first(0), found, space)
                       .error() == crypto::error::invalid_input_size);
    });
}

/**
 * Silent payments, as secp256k1_silent_payments_test.cpp builds them: a labelled address, an
 * output created to it, and the recipient's scan that finds it.
 */
void cover_silent_payments() {
    silent_payment payment;
    if (cover_silent_payment_labels(payment) && cover_silent_payment_sending(payment)) {
        cover_silent_payment_scanning(payment);
    }
}

// ---------------------------------------------------------------------------------------------
// curves/secp256k1/tweak.hpp.
// ---------------------------------------------------------------------------------------------

/** The tweaks, negations and combination of keys, and public_key_combine refused. */
void cover_tweaks() {
    bytes32 const secret_key = secret_bytes(0xb1);
    bytes32 const tweak = secret_bytes(0x0b);
    std::array<secp::public_key, 2> const keys{
        public_of(keypair_of(0xb2)),
        public_of(keypair_of(0xb3)),
    };
    covered("secp256k1::secret_key_tweak_add on secp256k1",
            [&] { BOOST_TEST(secp::secret_key_tweak_add(secret_key, tweak).has_value()); });
    covered("secp256k1::secret_key_tweak_mul on secp256k1",
            [&] { BOOST_TEST(secp::secret_key_tweak_mul(secret_key, tweak).has_value()); });
    covered("secp256k1::secret_key_negate on secp256k1",
            [&] { BOOST_TEST(secp::secret_key_negate(secret_key).has_value()); });
    covered("secp256k1::public_key_tweak_add on secp256k1",
            [&] { BOOST_TEST(secp::public_key_tweak_add(keys[0], tweak).has_value()); });
    covered("secp256k1::public_key_tweak_mul on secp256k1",
            [&] { BOOST_TEST(secp::public_key_tweak_mul(keys[0], tweak).has_value()); });
    boost::system::result<secp::public_key> negated = crypto::error::backend_failure;
    covered("secp256k1::public_key_negate on secp256k1",
            [&] { negated = secp::public_key_negate(keys[0]); });
    BOOST_TEST((negated && !(*negated == keys[0])));
    auto space = lent(secp::combine_workspace_size(keys.size()));
    covered("secp256k1::public_key_combine on secp256k1",
            [&] { BOOST_TEST(secp::public_key_combine(keys, space).has_value()); });
    covered("secp256k1::public_key_combine of no key on secp256k1", [&] {
        BOOST_TEST(secp::public_key_combine(std::span(keys).first(0), space).error() ==
                   crypto::error::invalid_input_size);
    });
}

// ---------------------------------------------------------------------------------------------
// An exception through the guard.
// ---------------------------------------------------------------------------------------------

#ifndef WEBCPP_CRYPTO_NO_EXCEPTIONS
using webcpp::test::force_dit;

using webcpp::test::lent_default_resource;
using webcpp::test::throwing_resource;

/** Throws `std::bad_alloc` through no guard. */
void throw_bad_alloc() {
    throw std::bad_alloc();
}

/** Records the thread's DIT when it is destroyed: during the unwinding, after the call's guards. */
class dit_recorder {
public:
    explicit dit_recorder(bool& seen) noexcept : seen_(&seen) {}

    dit_recorder(dit_recorder const&) = delete;
    dit_recorder& operator=(dit_recorder const&) = delete;
    dit_recorder(dit_recorder&&) = delete;
    dit_recorder& operator=(dit_recorder&&) = delete;

    ~dit_recorder() { *seen_ = webcpp::secure::dit_is_set(); }

private:
    bool* seen_;
};

/**
 * Runs `call`, which allocates from a throwing_resource, and reports whether `std::bad_alloc`
 * reached it. During the unwinding, after the call's guards, DIT must be as before the call. After
 * the catch it must be what a throw and a catch that cross no guard leave: as before, except on
 * Windows on ARM64, which clears DIT whenever it resumes a thread after a catch (secure's guard
 * page), whatever a guard did. A program that wants DIT after a catch there sets it again; so does
 * this function, with the state the unwinding left, so that `covered` judges the call's guards.
 *
 * @param call The call.
 * @return Whether the call threw `std::bad_alloc`.
 */
template <class Call>
bool throws_bad_alloc(Call const& call) {
    bool const before = webcpp::secure::dit_is_set();
    bool unguarded_threw = false;
    try {
        throw_bad_alloc();
    } catch (std::bad_alloc const&) {
        unguarded_threw = true;
    }
    bool const unguarded = webcpp::secure::dit_is_set();
    BOOST_TEST(unguarded_threw);
    force_dit(before);
    bool during_unwinding = !before;
    bool threw = false;
    try {
        dit_recorder const recorder{during_unwinding};
        call();
    } catch (std::bad_alloc const&) {
        threw = true;
    }
    BOOST_TEST_EQ(during_unwinding, before);
    BOOST_TEST_EQ(webcpp::secure::dit_is_set(), unguarded);
    force_dit(during_unwinding);
    return threw;
}

/**
 * An exception from the memory resource unwinds through basic_keypair::from_secret's guard,
 * through the pkcs8 value codec's decode, whose key pair takes its context from the default
 * resource, set to the throwing one, and through the key pair's decode of pem(pkcs8) given the
 * throwing one: the guards leave DIT clear from clear and set from set
 * (ruling R6), as throws_bad_alloc checks during the unwinding; after the catch, what the system
 * leaves.
 */
void throwing_resource_restores_state() {
    throwing_resource resource;
    auto const secret_key = secret_bytes(0xc1);
    auto const pkcs8 = crypto::encode(crypto::formats::pkcs8, keypair_of(0xc1));
    if (!BOOST_TEST(pkcs8.has_value())) {
        return;
    }
    auto const from_secret = [&] {
        static_cast<void>(secp::keypair::from_secret(secret_key, &resource));
    };
    // The decode reaches the resource through from_secret, guarded too: its own entry is checked
    // by cover_formats' refusal; here the subject is the state the unwinding leaves.
    using pkcs8_codec = webcpp::codecs::value_codec<crypto::formats::pkcs8_t, secp::keypair>;
    auto const decode = [&] {
        lent_default_resource const lent{resource};
        static_cast<void>(pkcs8_codec::decode(crypto::formats::pkcs8, pkcs8->view()));
    };
    auto const text =
        crypto::encode(crypto::formats::pem(crypto::formats::pkcs8), keypair_of(0xc1));
    if (!BOOST_TEST(text.has_value())) {
        return;
    }
    auto const decode_into = [&] {
        static_cast<void>(secp::keypair::decode(crypto::formats::pem(crypto::formats::pkcs8),
                                                text->view(), &resource));
    };
    for (bool const set : {false, true}) {
        std::string const from = set ? " from set" : " from clear";
        force_dit(set);
        covered("secp256k1::basic_keypair::from_secret with a throwing resource" + from +
                    " on secp256k1",
                [&] { BOOST_TEST(throws_bad_alloc(from_secret)); });
        BOOST_TEST_EQ(webcpp::secure::dit_is_set(), set && webcpp::secure::cpu_has_dit());
        covered("secp256k1 value_codec::decode of pkcs8 with a throwing resource" + from +
                    " on secp256k1",
                "value_codec::decode", [&] { BOOST_TEST(throws_bad_alloc(decode)); });
        BOOST_TEST_EQ(webcpp::secure::dit_is_set(), set && webcpp::secure::cpu_has_dit());
        covered("secp256k1::basic_keypair::decode of pem(pkcs8) with a throwing resource" + from +
                    " on secp256k1",
                "secp256k1::basic_keypair::decode(memory_resource",
                [&] { BOOST_TEST(throws_bad_alloc(decode_into)); });
        BOOST_TEST_EQ(webcpp::secure::dit_is_set(), set && webcpp::secure::cpu_has_dit());
    }
    force_dit(false);
    BOOST_TEST(!webcpp::secure::dit_is_set());
}
#endif

}  // namespace

int main() {
    cover_make_and_compare();
    cover_keypair_signing();
    cover_keypair_signing_moved_from();
    cover_keypair_agreement();
    cover_public_keys();
    cover_xonly_keys();
    cover_xonly_verify_and_tweak();
    cover_keypair_xonly();
    cover_verification();
    cover_ethereum_recovery();
    cover_public_key_verify();
    cover_free_factories();
    cover_free_forms();
    cover_low_s();
    webcpp::test::cover_signature<secp::ecdsa_signature>("secp256k1::ecdsa_signature", "secp256k1");
    webcpp::test::cover_signature<secp::recoverable_signature>("secp256k1::recoverable_signature",
                                                               "secp256k1");
    webcpp::test::cover_signature<secp::schnorr_signature>("secp256k1::schnorr_signature",
                                                           "secp256k1");
    cover_ellswift();
    cover_formats();
    cover_musig_key();
    cover_musig_round();
    cover_silent_payments();
    cover_tweaks();
#ifndef WEBCPP_CRYPTO_NO_EXCEPTIONS
    throwing_resource_restores_state();
#endif
    return webcpp::test::exit_status(boost::report_errors());
}
