// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// secp256k1's one allocation (spec section 8.5): from_secret allocates the signing context once, in
// the resource it is given, of libsecp256k1's preallocated size and aligned to max_align_t,
// and never through operator new nor the C library's allocator where the target lets a
// program count it; the signatures of every scheme (of a message and of a digest, hedged,
// recoverable, Schnorr's with its randomness given and drawn), the three agreements, the
// public key and the secret key, the public key's three byte forms, both verifications, Schnorr's
// with the typed key and with x-only bytes, the made public key, recovery, the DER and
// low-S functions, the x-only tweak, the tweaks, negations and combination of tweak.hpp, the
// formats of formats.hpp (DER, both SPKIs, raw(xonly), the x-only key's raw, PKCS#8, through
// codecs::encode and codecs::decode), the ElligatorSwift functions of
// ellswift.hpp, the MuSig2 functions of musig.hpp and the silent payments of
// silent_payments.hpp allocate nothing, each counted alone
// (a key pair decoded from pkcs8 or raw takes its one block from the default resource, which the
// test sets to its own); the destructor
// gives the block back; a refused from_secret allocates nothing. A control proves the counter
// moves.

#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1/ellswift.hpp>
#include <webcpp/crypto/curves/secp256k1/formats.hpp>
#include <webcpp/crypto/curves/secp256k1/musig.hpp>
#include <webcpp/crypto/curves/secp256k1/silent_payments.hpp>
#include <webcpp/crypto/curves/secp256k1/tweak.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/counting.hpp"
#include "support/default_resource.hpp"

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <memory_resource>
#include <optional>
#include <span>
#include <utility>

namespace crypto = webcpp::crypto;
namespace codecs = webcpp::codecs;
namespace secp = webcpp::crypto::curves::secp256k1;

namespace {

// A resource of one block in a buffer of its own, which counts what it is asked: it calls no
// allocator, so that the counters see webcpp's allocations alone.
class counting_resource final : public std::pmr::memory_resource {
public:
    std::size_t allocated = 0;
    std::size_t deallocated = 0;
    std::size_t size = 0;
    std::size_t alignment = 0;

private:
    void* do_allocate(std::size_t bytes, std::size_t align) override {
        ++allocated;
        size = bytes;
        alignment = align;
        BOOST_TEST(bytes <= buffer_.size());
        return buffer_.data();
    }

    void do_deallocate(void* p, std::size_t bytes, std::size_t align) override {
        ++deallocated;
        BOOST_TEST(p == buffer_.data());
        BOOST_TEST_EQ(bytes, size);
        BOOST_TEST_EQ(align, alignment);
    }

    [[nodiscard]] bool do_is_equal(std::pmr::memory_resource const& other) const noexcept override {
        return this == &other;
    }

    alignas(std::max_align_t) std::array<std::byte, 1024> buffer_{};
};

// silent_payments.hpp: the key pair pays itself, scan and spend, with one plain input, finds
// the output, labels its change, pays the labelled address and finds that output through the
// lookup; each workspace on the stack, each step counted alone by `none`.
void silent_payments_allocate_nothing(secp::keypair const& key, secp::public_key const& own_key,
                                      auto const& none) {
    namespace sp = secp::silent_payments;
    sp::recipient const address{.scan_key = own_key, .spend_key = own_key};
    std::array<sp::recipient, 1> const recipients{address};
    std::array<std::uint8_t, sp::outpoint_size> const outpoint{7};
    std::array<secp::keypair const*, 1> const plain_inputs{&key};
    std::array<secp::public_key, 1> const input_keys{own_key};
    std::array<std::array<std::uint8_t, 32>, 1> payment_outputs{};
    alignas(std::max_align_t) std::array<std::byte, sp::send_workspace_size(1, 0, 1)> send_space{};
    none("create_outputs", [&] {
        return sp::create_outputs(recipients, outpoint, {}, plain_inputs, payment_outputs,
                                  send_space);
    });
    std::optional<sp::label> change_label;
    none("create_label", [&] {
        auto r = sp::create_label(key, 0);
        if (r) {
            change_label.emplace(*r);
        }
        return r;
    });
    if (!BOOST_TEST(change_label.has_value())) {
        return;
    }
    std::optional<secp::public_key> labelled_key;
    none("create_labeled_spend_key", [&] {
        auto r = sp::create_labeled_spend_key(own_key, *change_label);
        if (r) {
            labelled_key.emplace(*r);
        }
        return r;
    });
    if (!BOOST_TEST(labelled_key.has_value())) {
        return;
    }
    alignas(std::max_align_t) std::array<std::byte, sp::summary_workspace_size(0, 1)>
        summary_space{};
    std::optional<sp::previous_outputs_summary> summary;
    none("make_previous_outputs_summary", [&] {
        auto r = sp::make_previous_outputs_summary(outpoint, {}, input_keys, summary_space);
        if (r) {
            summary.emplace(*r);
        }
        return r;
    });
    if (!BOOST_TEST(summary.has_value())) {
        return;
    }
    alignas(std::max_align_t) std::array<std::byte, sp::scan_workspace_size(1)> scan_space{};
    std::array<sp::found_output, 1> found{};
    none("scan_outputs", [&] {
        auto r = sp::scan_outputs(key, own_key, *summary, payment_outputs, found, scan_space);
        return r && *r == 1;
    });
    // An output paid to the change label: no direct match, so the scan computes label
    // candidates and calls the lookup, which is counted with it.
    sp::recipient const change_recipient{.scan_key = own_key, .spend_key = *labelled_key};
    std::array<sp::recipient, 1> const change_recipients{change_recipient};
    std::array<std::array<std::uint8_t, 32>, 1> change_outputs{};
    none("create_outputs to a labelled address", [&] {
        return sp::create_outputs(change_recipients, outpoint, {}, plain_inputs, change_outputs,
                                  send_space);
    });
    std::size_t lookup_calls = 0;
    auto const change_lookup = [&](std::span<std::uint8_t const, 33> candidate) noexcept
        -> std::optional<std::span<std::uint8_t const, 32>> {
        ++lookup_calls;
        if (std::ranges::equal(candidate, change_label->point)) {
            return std::span<std::uint8_t const, 32>(change_label->tweak);
        }
        return std::nullopt;
    };
    none("scan_outputs with a label lookup", [&] {
        auto r = sp::scan_outputs(key, own_key, *summary, change_outputs, found, scan_space,
                                  change_lookup);
        return r && *r == 1;
    });
    BOOST_TEST(lookup_calls > 0);
    BOOST_TEST(found[0].label_point == std::optional(change_label->point));
}

}  // namespace

// One allocation count around each call, in one scope that holds the key pair and its buffers.
// NOLINTNEXTLINE(readability-function-cognitive-complexity): the calls share that scope
int main() {
    std::cout << "the C library's allocations counted: " << webcpp::test::c_allocations_counted
              << "\n";
    // The control: one operator new moves the counter. A call of the function, not a
    // new-expression, whose allocation the optimizer may elide ([expr.new]), as -O3 does. The
    // block passes through a volatile, as counting_test's do: GCC 15 at -O3 inlines the
    // replaced operator delete, whose std::free it then pairs with the operator new it cannot
    // see into (-Wmismatched-new-delete), though the replaced new allocates with malloc.
    std::size_t const control = webcpp::test::allocations();
    void* volatile const control_block = ::operator new(sizeof(int));
    ::operator delete(control_block);
    BOOST_TEST(webcpp::test::allocations() > control);

    counting_resource resource;
    std::array<std::uint8_t, 32> secret{};
    secret.fill(0x42);
    std::array<std::uint8_t, 32> message{};
    message.fill(0x17);
    std::array<std::uint8_t, 32> const aux{};
    std::array<std::uint8_t, 32> const zero{};
    {
        std::size_t const before = webcpp::test::allocations();
        // A refused from_secret allocates nothing, in the resource or elsewhere.
        BOOST_TEST(secp::keypair::from_secret(zero, &resource).error() ==
                   crypto::error::invalid_secret_key);
        BOOST_TEST_EQ(resource.allocated, 0U);

        auto made = secp::keypair::from_secret(secret, &resource);
        BOOST_TEST(made.has_value());
        BOOST_TEST_EQ(resource.allocated, 1U);
        BOOST_TEST_EQ(resource.size, secp256k1_context_preallocated_size(
                                         webcpp::crypto::detail::secp256k1_context_flags));
        BOOST_TEST_EQ(resource.alignment, alignof(std::max_align_t));
        secp::keypair key = std::move(*made);

        crypto::signing_schemes::prehashed const digest{message};
        auto const schnorr = key.sign(crypto::signing_schemes::schnorr, message, aux);
        auto const drawn = key.sign(crypto::signing_schemes::schnorr, message);
        auto const ecdsa = key.sign(crypto::signing_schemes::ecdsa_sha256, digest);
        auto const of_message = key.sign(crypto::signing_schemes::ecdsa_sha256, message);
        auto const public_key = key.public_key();
        auto const secret_key = key.secret();
        if (!BOOST_TEST(public_key.has_value())) {
            return webcpp::test::exit_status(boost::report_errors());
        }
        auto const xonly = public_key->xonly();
        auto const shared = key.agree_hashed(*public_key);
        auto const shared_x = key.agree(*public_key);
        auto const shared_point = key.agree_point(*public_key);
        auto const hedged = key.sign(crypto::signing_schemes::ecdsa_sha256, digest, aux);
        auto const recoverable =
            key.sign(crypto::signing_schemes::ecdsa_sha256_recoverable, digest);
        auto const uncompressed = public_key->uncompressed();
        auto const compressed = public_key->compressed();
        auto const verifier = secp::public_key::from_bytes(compressed);
        BOOST_TEST(schnorr && ecdsa && secret_key && shared && shared_x && shared_point);
        BOOST_TEST(drawn && of_message && hedged && recoverable && verifier);
        BOOST_TEST(crypto::verify(crypto::signing_schemes::schnorr,
                                  crypto::verification_policies::canonical, *schnorr, message,
                                  xonly)
                       .has_value());
        BOOST_TEST(crypto::verify(crypto::signing_schemes::schnorr,
                                  crypto::verification_policies::canonical, *drawn, message,
                                  *public_key)
                       .has_value());
        BOOST_TEST(crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                                  crypto::verification_policies::low_s_only, *ecdsa, digest,
                                  *verifier)
                       .has_value());
        BOOST_TEST(crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                                  crypto::verification_policies::low_s_only, *of_message, message,
                                  *verifier)
                       .has_value());
        BOOST_TEST_EQ(webcpp::test::allocations(), before);

        // Each of the DER and low-S functions and the x-only key's, alone: no allocation.
        auto const none = [](char const* name, auto&& call) {
            std::size_t const at = webcpp::test::allocations();
            bool const succeeded = static_cast<bool>(call());
            if (!succeeded || webcpp::test::allocations() != at) {
                BOOST_ERROR(name);
            }
        };
        std::array<std::uint8_t, 72> der{};
        std::size_t der_size = 0;
        none("encode of der", [&] {
            auto const r = codecs::encode(crypto::formats::der, *ecdsa, std::span(der));
            der_size = r ? *r : 0;
            return r;
        });
        auto const encoded = std::span<std::uint8_t const>(der).first(der_size);
        none("decode of der",
             [&] { return codecs::decode<secp::ecdsa_signature>(crypto::formats::der, encoded); });
        none("low_s", [&] { return ecdsa->low_s(); });
        none("is_low_s", [&] { return ecdsa->is_low_s(); });
        none("recoverable low_s", [&] { return recoverable->low_s(); });
        none("recoverable is_low_s", [&] { return recoverable->is_low_s(); });
        none("xonly_public_key::from_bytes",
             [&] { return secp::xonly_public_key::from_bytes(xonly.bytes()); });
        none("xonly_public_key::bytes",
             [&] { return xonly.bytes() != std::array<std::uint8_t, 32>{}; });
        none("xonly_public_key <=>", [&] { return (xonly <=> xonly) == 0; });
        auto const same_xonly = public_key->xonly();
        none("xonly_public_key ==", [&] { return xonly == same_xonly; });
        none("xonly_public_key::verify", [&] {
            return xonly.verify(crypto::signing_schemes::schnorr,
                                crypto::verification_policies::canonical, *schnorr, message);
        });
        auto const tweaked_xonly = xonly.tweak_add(message);
        none("xonly_public_key::tweak_add", [&] { return xonly.tweak_add(message); });
        none("xonly_public_key::verify_tweak",
             [&] { return tweaked_xonly && xonly.verify_tweak(message, *tweaked_xonly); });
        none("keypair::xonly_public_key", [&] { return key.xonly_public_key(); });
        none("keypair::xonly_parity", [&] { return key.xonly_parity(); });
        auto const parsed = secp::public_key::from_bytes(uncompressed);
        none("public_key::from_bytes", [&] { return secp::public_key::from_bytes(compressed); });
        none("public_key::compressed", [&] { return parsed->compressed() == compressed; });
        none("public_key::uncompressed", [&] { return parsed->uncompressed() == uncompressed; });
        none("public_key::xonly", [&] { return parsed->xonly() == xonly; });
        none("recover", [&] {
            return secp::recover(crypto::signing_schemes::ecdsa_sha256_recoverable,
                                 crypto::verification_policies::low_s_only, *recoverable, digest);
        });
        none("public_key <=>", [&] { return (*parsed <=> *parsed) == 0; });
        none("keypair::tweak_xonly", [&] { return key.tweak_xonly(message); });

        // tweak.hpp: the tweaks, the negations and the combination, its workspace on the stack.
        none("secret_key_tweak_add", [&] { return secp::secret_key_tweak_add(secret, message); });
        none("secret_key_tweak_mul", [&] { return secp::secret_key_tweak_mul(secret, message); });
        none("secret_key_negate", [&] { return secp::secret_key_negate(secret); });
        none("public_key_tweak_add", [&] { return secp::public_key_tweak_add(*parsed, message); });
        none("public_key_tweak_mul", [&] { return secp::public_key_tweak_mul(*parsed, message); });
        none("public_key_negate", [&] {
            auto const negated = secp::public_key_negate(*parsed);
            return negated && *negated != *parsed;
        });
        alignas(std::max_align_t) std::array<std::byte, secp::combine_workspace_size(2)> space{};
        std::array<secp::public_key, 2> const pair{*parsed, *parsed};
        none("public_key_combine", [&] { return secp::public_key_combine(pair, space); });

        // formats.hpp: both SPKIs, the raw forms and the PKCS#8, written and read.
        std::array<std::uint8_t, 135> encoding{};
        std::size_t spki_size = 0;
        none("encode of spki", [&] {
            auto const r = codecs::encode(crypto::formats::spki, *parsed, std::span(encoding));
            spki_size = r ? *r : 0;
            return r;
        });
        none("decode of spki", [&] {
            return codecs::decode<secp::public_key>(
                crypto::formats::spki, std::span<std::uint8_t const>(encoding).first(spki_size));
        });
        none("encode of spki(compressed)", [&] {
            return codecs::encode(crypto::formats::spki(crypto::formats::compressed), *parsed);
        });
        none("encode of raw(xonly)",
             [&] { return codecs::encode(crypto::formats::raw(crypto::formats::xonly), *parsed); });
        none("decode of an x-only key's raw", [&] {
            return codecs::decode<secp::xonly_public_key>(crypto::formats::raw, xonly.bytes());
        });
        none("encode of pkcs8", [&] { return codecs::encode(crypto::formats::pkcs8, key); });
        none("encode of pkcs8 into a span",
             [&] { return codecs::encode(crypto::formats::pkcs8, key, std::span(encoding)); });

        // ellswift.hpp: the encoding of a key and of a key pair, its decoding, and the exchange.
        std::array<std::uint8_t, secp::ellswift_size> noise{};
        none("ellswift_encode", [&] {
            noise = secp::ellswift_encode(*parsed, aux);
            return true;
        });
        none("ellswift_decode", [&] { return secp::ellswift_decode(noise) == *parsed; });
        none("ellswift_create", [&] { return secp::ellswift_create(key, aux); });
        none("ellswift_xdh", [&] {
            return secp::ellswift_xdh(key, noise, noise, secp::ellswift_party::initiator);
        });

        // musig.hpp: one signer's two rounds, its workspace on the stack, each step alone.
        namespace musig = secp::musig;
        // The key pair was tweaked above: its key now, not the one parsed before.
        auto const signer_key = key.public_key();
        if (!BOOST_TEST(signer_key.has_value())) {
            return webcpp::test::exit_status(boost::report_errors());
        }
        std::array<secp::public_key, 1> const signer_keys{*signer_key};
        alignas(std::max_align_t) std::array<std::byte, musig::workspace_size(1)> musig_space{};
        std::optional<musig::aggregate_key> signers_key;
        none("key_aggregate", [&] {
            auto r = musig::key_aggregate(signer_keys, musig_space);
            if (r) {
                signers_key.emplace(*r);
            }
            return r;
        });
        if (!BOOST_TEST(signers_key.has_value())) {
            return webcpp::test::exit_status(boost::report_errors());
        }
        none("aggregate_key::xonly_public_key", [&] {
            return signers_key->xonly_public_key().bytes() != std::array<std::uint8_t, 32>{};
        });
        none("aggregate_key::full_public_key",
             [&] { return signers_key->full_public_key() == signers_key->full_public_key(); });
        none("aggregate_key::tweak_add", [&] { return signers_key->tweak_add(message); });
        none("aggregate_key::tweak_xonly_add",
             [&] { return signers_key->tweak_xonly_add(message); });
        // The tweaks stay in the aggregate key, whose cache the session reads; the signer's key
        // pair signs as it is.
        std::optional<musig::nonce_pair> nonces;
        none("generate_nonce", [&] {
            auto r = musig::generate_nonce(key, *signers_key, message);
            if (r) {
                nonces.emplace(std::move(*r));
            }
            return r.has_value();
        });
        if (!BOOST_TEST(nonces.has_value())) {
            return webcpp::test::exit_status(boost::report_errors());
        }
        std::array<musig::public_nonce, 1> const public_nonces{nonces->public_part};
        std::optional<musig::aggregate_nonce> nonce_sum;
        none("nonce_aggregate", [&] {
            auto r = musig::nonce_aggregate(public_nonces, musig_space);
            if (r) {
                nonce_sum.emplace(*r);
            }
            return r;
        });
        std::optional<musig::session> signing_session;
        none("nonce_process", [&] {
            auto r = musig::nonce_process(*nonce_sum, message, *signers_key);
            if (r) {
                signing_session.emplace(*r);
            }
            return r;
        });
        std::optional<musig::partial_signature> part;
        none("partial_sign", [&] {
            auto r = musig::partial_sign(key, std::move(nonces->secret_part), *signers_key,
                                         *signing_session);
            if (r) {
                part.emplace(*r);
            }
            return r;
        });
        none("partial_signature_verify", [&] {
            return musig::partial_signature_verify(*part, public_nonces[0], *signer_key,
                                                   *signers_key, *signing_session);
        });
        std::array<musig::partial_signature, 1> const parts{*part};
        none("partial_signature_aggregate", [&] {
            return musig::partial_signature_aggregate(*signing_session, parts, musig_space);
        });
        none("serialize_public_nonce, parse_public_nonce", [&] {
            return musig::parse_public_nonce(musig::serialize_public_nonce(public_nonces[0]));
        });
        none("serialize_aggregate_nonce, parse_aggregate_nonce", [&] {
            return musig::parse_aggregate_nonce(musig::serialize_aggregate_nonce(*nonce_sum));
        });
        none("serialize_partial_signature, parse_partial_signature", [&] {
            return musig::parse_partial_signature(musig::serialize_partial_signature(*part));
        });

        silent_payments_allocate_nothing(key, *signer_key, none);
        BOOST_TEST_EQ(resource.allocated, 1U);
        BOOST_TEST_EQ(resource.deallocated, 0U);

        // The decode of pkcs8 makes a key pair: its one block from the default resource, nothing
        // else, as from_secret without a resource takes it.
        counting_resource decoded_resource;
        {
            webcpp::test::lent_default_resource const lending{decoded_resource};
            none("decode of pkcs8", [&] {
                return codecs::decode<secp::keypair>(crypto::formats::pkcs8, std::span(encoding));
            });
            none("decode of raw of a key pair",
                 [&] { return codecs::decode<secp::keypair>(crypto::formats::raw, secret); });
        }
        BOOST_TEST_EQ(decoded_resource.allocated, 2U);
        BOOST_TEST_EQ(decoded_resource.deallocated, 2U);
        // The decode with a resource takes its block from the one given, none from the default.
        counting_resource given_resource;
        {
            webcpp::test::lent_default_resource const lending{decoded_resource};
            none("decode of pkcs8 with a resource", [&] {
                return secp::keypair::decode(crypto::formats::pkcs8, std::span(encoding),
                                             &given_resource);
            });
            none("decode of raw of a key pair with a resource", [&] {
                return secp::keypair::decode(crypto::formats::raw, secret, &given_resource);
            });
        }
        BOOST_TEST_EQ(decoded_resource.allocated, 2U);
        BOOST_TEST_EQ(given_resource.allocated, 2U);
        BOOST_TEST_EQ(given_resource.deallocated, 2U);
    }
    // The destructor gave the block back, once.
    BOOST_TEST_EQ(resource.deallocated, 1U);
    return webcpp::test::exit_status(boost::report_errors());
}
