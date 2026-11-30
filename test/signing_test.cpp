// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// signing.hpp's vocabulary, over stand-in key types that this test declares: the scheme and
// policy tags take no `{}`, prehashed deduces its size from a fixed-size digest and converts to
// and from nothing, can_sign and can_verify accept a message or a marker of the scheme's digest
// size, and refuse a marker on a backend that completes by itself; can_verify takes a policy the
// key's curve accepts for the scheme (detail::accepted_policies) and no other, and the signature
// type the key's curve names for the scheme (detail::signature_of) and no other, bytes included;
// the catch-all verify is a candidate only where no curve declares a verifier, and the one of the
// arity before the policies takes every scheme; sha256_of gives FIPS 180-2's digest.

#include <webcpp/crypto/detail/signature.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/hex.hpp"

#include <boost/core/lightweight_test.hpp>
#include <boost/hash2/digest.hpp>
#include <boost/system/result.hpp>

#include <array>
#include <concepts>
#include <cstdint>
#include <span>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

namespace crypto = webcpp::crypto;

namespace {

// A key pair whose backend signs a digest, with ECDSA over SHA-256 alone.
struct stand_in_keypair {};

// The public key that goes with it.
struct stand_in_public_key {};

// A synchronous backend.
struct stand_in_backend {};

// A key pair whose backend completes by itself, as the browser's will.
struct stand_in_async_keypair {};

// A backend that completes by itself.
struct stand_in_async_backend {};

// A public key a curve gives a verifier of its own, so that the catch-all steps aside.
struct stand_in_verified_key {};

// The signature of the stand-in public key under ECDSA over SHA-256.
struct stand_in_signature_tag {
    [[maybe_unused]] static constexpr bool recoverable = false;
};

using stand_in_signature = crypto::detail::basic_signature<stand_in_signature_tag, 64>;

// Another curve's signature, of the same size.
struct other_signature_tag {
    [[maybe_unused]] static constexpr bool recoverable = false;
};

using other_signature = crypto::detail::basic_signature<other_signature_tag, 64>;

// An empty struct without an explicit default constructor, to show the check below can pass.
struct plain_tag {};

}  // namespace

namespace webcpp::crypto::detail {

template <>
inline constexpr bool signs_with_v<stand_in_keypair, signing_schemes::ecdsa_sha256_t> = true;

template <>
inline constexpr bool verifies_with_v<stand_in_public_key, signing_schemes::ecdsa_sha256_t> = true;

template <>
struct signature_of<stand_in_public_key, signing_schemes::ecdsa_sha256_t> {
    using type = stand_in_signature;
};

template <>
struct accepted_policies<signing_schemes::ecdsa_sha256_t, stand_in_public_key> {
    using type = policy_list<verification_policies::low_s_only_t, verification_policies::any_s_t>;
};

template <>
struct key_backend<stand_in_keypair> {
    using type = stand_in_backend;
};

template <>
inline constexpr bool signs_with_v<stand_in_async_keypair, signing_schemes::ecdsa_sha256_t> = true;

template <>
struct key_backend<stand_in_async_keypair> {
    using type = stand_in_async_backend;
};

template <>
inline constexpr bool asynchronous_backend_v<stand_in_async_backend> = true;

template <>
inline constexpr bool has_verifier_v<signing_schemes::ecdsa_sha256_t, stand_in_verified_key> = true;

}  // namespace webcpp::crypto::detail

namespace {

using digest32 = std::array<std::uint8_t, 32>;
using message_span = std::span<std::uint8_t const>;

// A function that takes a tag by value, declared only: the concept below asks whether `{}` can
// initialize its parameter, which is copy-list-initialization. A static member, so that no
// compiler reports a function template nothing calls.
template <class Tag>
struct taker {
    static void take(Tag tag);
};

template <class Tag>
concept from_empty_braces = requires { taker<Tag>::take({}); };

// The tags: an explicit default constructor keeps `{}` from standing for a scheme.
static_assert(from_empty_braces<plain_tag>);

template <class... Schemes>
constexpr bool none_from_empty_braces(crypto::detail::scheme_list<Schemes...> /*list*/) noexcept {
    return (!from_empty_braces<Schemes> && ...);
}

static_assert(none_from_empty_braces(crypto::detail::all_schemes{}));

// The policies, the same: no `{}`, each one in the library's one list, and nothing else.
template <class... Policies>
constexpr bool no_policy_from_empty_braces(
    crypto::detail::policy_list<Policies...> /*list*/) noexcept {
    return (!from_empty_braces<Policies> && ...);
}

static_assert(no_policy_from_empty_braces(crypto::detail::all_policies{}));
static_assert(std::is_same_v<decltype(crypto::verification_policies::low_s_only),
                             crypto::verification_policies::low_s_only_t const>);
static_assert(std::is_same_v<decltype(crypto::verification_policies::any_s),
                             crypto::verification_policies::any_s_t const>);
static_assert(std::is_same_v<decltype(crypto::verification_policies::canonical),
                             crypto::verification_policies::canonical_t const>);
static_assert(crypto::detail::is_policy_v<crypto::verification_policies::low_s_only_t>);
static_assert(crypto::detail::is_policy_v<crypto::verification_policies::any_s_t>);
static_assert(crypto::detail::is_policy_v<crypto::verification_policies::canonical_t>);
static_assert(!crypto::detail::is_policy_v<crypto::signing_schemes::ecdsa_sha256_t>);
static_assert(!crypto::detail::is_policy_v<plain_tag>);
static_assert(!crypto::detail::is_scheme_v<crypto::verification_policies::canonical_t>);
// A key no curve declares policies for accepts none; the stand-in's, the two of its row.
static_assert(!crypto::detail::policy_accepted_v<crypto::verification_policies::low_s_only_t,
                                                 crypto::signing_schemes::ecdsa_sha256_t,
                                                 stand_in_verified_key>);
static_assert(crypto::detail::policy_accepted_v<crypto::verification_policies::any_s_t,
                                                crypto::signing_schemes::ecdsa_sha256_t,
                                                stand_in_public_key>);
static_assert(!crypto::detail::policy_accepted_v<crypto::verification_policies::canonical_t,
                                                 crypto::signing_schemes::ecdsa_sha256_t,
                                                 stand_in_public_key>);
static_assert(!std::is_constructible_v<crypto::signing_schemes::ecdsa_sha256_t, int>);
static_assert(std::is_same_v<decltype(crypto::signing_schemes::eddsa),
                             crypto::signing_schemes::eddsa_t const>);
static_assert(std::is_same_v<decltype(crypto::signing_schemes::eddsa_prehashed),
                             crypto::signing_schemes::eddsa_prehashed_t const>);
static_assert(std::is_same_v<decltype(crypto::signing_schemes::ecdsa_sha256),
                             crypto::signing_schemes::ecdsa_sha256_t const>);
static_assert(std::is_same_v<decltype(crypto::signing_schemes::ecdsa_sha256_recoverable),
                             crypto::signing_schemes::ecdsa_sha256_recoverable_t const>);
static_assert(std::is_same_v<decltype(crypto::signing_schemes::ecdsa_keccak256_recoverable),
                             crypto::signing_schemes::ecdsa_keccak256_recoverable_t const>);
static_assert(std::is_same_v<decltype(crypto::signing_schemes::schnorr),
                             crypto::signing_schemes::schnorr_t const>);

// The schemes' sizes.
static_assert(crypto::detail::scheme_traits<crypto::signing_schemes::eddsa_t>::signature_size ==
              64);
static_assert(crypto::detail::scheme_traits<crypto::signing_schemes::eddsa_t>::digest_size == 0);
static_assert(
    crypto::detail::scheme_traits<crypto::signing_schemes::eddsa_prehashed_t>::signature_size ==
    64);
static_assert(
    crypto::detail::scheme_traits<crypto::signing_schemes::eddsa_prehashed_t>::digest_size == 64);
static_assert(
    crypto::detail::scheme_traits<crypto::signing_schemes::ecdsa_sha256_t>::signature_size == 64);
static_assert(crypto::detail::scheme_traits<crypto::signing_schemes::ecdsa_sha256_t>::digest_size ==
              32);
static_assert(crypto::detail::scheme_traits<
                  crypto::signing_schemes::ecdsa_sha256_recoverable_t>::signature_size == 65);
static_assert(crypto::detail::scheme_traits<
                  crypto::signing_schemes::ecdsa_sha256_recoverable_t>::digest_size == 32);
static_assert(crypto::detail::scheme_traits<
                  crypto::signing_schemes::ecdsa_keccak256_recoverable_t>::signature_size == 65);
static_assert(crypto::detail::scheme_traits<
                  crypto::signing_schemes::ecdsa_keccak256_recoverable_t>::digest_size == 32);
static_assert(crypto::detail::scheme_traits<crypto::signing_schemes::schnorr_t>::signature_size ==
              64);
static_assert(crypto::detail::scheme_traits<crypto::signing_schemes::schnorr_t>::digest_size == 0);

// The marker deduces its size from a fixed-size digest of each kind.
static_assert(std::is_same_v<decltype(crypto::signing_schemes::prehashed{digest32{}}),
                             crypto::signing_schemes::prehashed<32>>);
static_assert(
    std::is_same_v<decltype(crypto::signing_schemes::prehashed{boost::hash2::digest<32>{}}),
                   crypto::signing_schemes::prehashed<32>>);
static_assert(std::is_same_v<decltype(crypto::signing_schemes::prehashed{
                                 std::declval<std::span<std::uint8_t, 48>>()}),
                             crypto::signing_schemes::prehashed<48>>);
static_assert(std::is_same_v<decltype(crypto::signing_schemes::prehashed{
                                 std::declval<std::span<std::uint8_t const, 32>>()}),
                             crypto::signing_schemes::prehashed<32>>);

// No conversion turns a span or an array into a marker, or a marker into a span.
static_assert(!std::is_convertible_v<std::span<std::uint8_t const, 32>,
                                     crypto::signing_schemes::prehashed<32>>);
static_assert(!std::is_convertible_v<crypto::signing_schemes::prehashed<32>, message_span>);
static_assert(!std::is_convertible_v<digest32, crypto::signing_schemes::prehashed<32>>);
static_assert(
    !std::is_convertible_v<boost::hash2::digest<32>, crypto::signing_schemes::prehashed<32>>);

// What is a message and what is a marker.
static_assert(crypto::detail::is_message_v<digest32>);
static_assert(crypto::detail::is_message_v<message_span>);
static_assert(crypto::detail::is_message_v<std::vector<std::uint8_t>>);
static_assert(!crypto::detail::is_message_v<crypto::signing_schemes::prehashed<32>>);
static_assert(!crypto::detail::is_message_v<int>);
static_assert(crypto::detail::is_prehashed_v<crypto::signing_schemes::prehashed<32>>);
static_assert(!crypto::detail::is_prehashed_v<digest32>);

// A backend signs a digest unless it completes by itself; a byte key has no backend.
static_assert(crypto::detail::signs_prehashed_v<stand_in_backend>);
static_assert(crypto::detail::signs_prehashed_v<void>);
static_assert(!crypto::detail::signs_prehashed_v<stand_in_async_backend>);
static_assert(std::is_void_v<crypto::detail::key_backend<stand_in_public_key>::type>);

// can_sign: a message of any size, or a marker of the scheme's digest size.
static_assert(
    crypto::can_sign<stand_in_keypair, crypto::signing_schemes::ecdsa_sha256_t, digest32>);
static_assert(
    crypto::can_sign<stand_in_keypair, crypto::signing_schemes::ecdsa_sha256_t, digest32 const&>);
static_assert(
    crypto::can_sign<stand_in_keypair, crypto::signing_schemes::ecdsa_sha256_t, message_span>);
static_assert(crypto::can_sign<stand_in_keypair, crypto::signing_schemes::ecdsa_sha256_t,
                               crypto::signing_schemes::prehashed<32>>);
static_assert(!crypto::can_sign<stand_in_keypair, crypto::signing_schemes::ecdsa_sha256_t,
                                crypto::signing_schemes::prehashed<48>>);
static_assert(!crypto::can_sign<stand_in_keypair, crypto::signing_schemes::ecdsa_sha256_t, int>);
static_assert(
    !crypto::can_sign<stand_in_keypair, crypto::signing_schemes::schnorr_t, message_span>);
static_assert(!crypto::can_sign<stand_in_keypair, crypto::signing_schemes::eddsa_t, message_span>);

// On a backend that completes by itself, the message alone.
static_assert(crypto::can_sign<stand_in_async_keypair, crypto::signing_schemes::ecdsa_sha256_t,
                               message_span>);
static_assert(!crypto::can_sign<stand_in_async_keypair, crypto::signing_schemes::ecdsa_sha256_t,
                                crypto::signing_schemes::prehashed<32>>);

// can_verify: the same, over the public key, with the key's signature type.
static_assert(crypto::can_verify<crypto::signing_schemes::ecdsa_sha256_t,
                                 crypto::verification_policies::low_s_only_t, stand_in_signature,
                                 message_span, stand_in_public_key>);
static_assert(
    crypto::can_verify<crypto::signing_schemes::ecdsa_sha256_t,
                       crypto::verification_policies::low_s_only_t, stand_in_signature const&,
                       crypto::signing_schemes::prehashed<32>, stand_in_public_key const&>);
static_assert(!crypto::can_verify<crypto::signing_schemes::ecdsa_sha256_t,
                                  crypto::verification_policies::low_s_only_t, stand_in_signature,
                                  crypto::signing_schemes::prehashed<48>, stand_in_public_key>);
static_assert(!crypto::can_verify<crypto::signing_schemes::schnorr_t,
                                  crypto::verification_policies::canonical_t, stand_in_signature,
                                  message_span, stand_in_public_key>);
// A policy the scheme does not accept on the key, and a type that is no policy, are refused.
static_assert(!crypto::can_verify<crypto::signing_schemes::ecdsa_sha256_t,
                                  crypto::verification_policies::canonical_t, stand_in_signature,
                                  message_span, stand_in_public_key>);
static_assert(!crypto::can_verify<crypto::signing_schemes::ecdsa_sha256_t, plain_tag,
                                  stand_in_signature, message_span, stand_in_public_key>);
static_assert(crypto::can_verify<crypto::signing_schemes::ecdsa_sha256_t,
                                 crypto::verification_policies::any_s_t const&, stand_in_signature,
                                 message_span, stand_in_public_key>);
// Another type of the same size, and bytes, are no signature of the key's (design R1).
static_assert(!crypto::can_verify<crypto::signing_schemes::ecdsa_sha256_t,
                                  crypto::verification_policies::low_s_only_t, other_signature,
                                  message_span, stand_in_public_key>);
static_assert(!crypto::can_verify<crypto::signing_schemes::ecdsa_sha256_t,
                                  crypto::verification_policies::low_s_only_t,
                                  std::array<std::uint8_t, 64>, message_span, stand_in_public_key>);
static_assert(!crypto::can_verify<
              crypto::signing_schemes::ecdsa_sha256_t, crypto::verification_policies::low_s_only_t,
              std::span<std::uint8_t const>, message_span, stand_in_public_key>);
// A key whose curve names no signature type verifies nothing.
static_assert(std::is_void_v<
              crypto::detail::signature_of_t<stand_in_keypair, crypto::signing_schemes::eddsa_t>>);

// The two traits are apart: a key pair does not verify, a public key does not sign.
static_assert(
    !crypto::can_sign<stand_in_public_key, crypto::signing_schemes::ecdsa_sha256_t, message_span>);
static_assert(!crypto::can_verify<crypto::signing_schemes::ecdsa_sha256_t,
                                  crypto::verification_policies::low_s_only_t, stand_in_signature,
                                  message_span, stand_in_keypair>);

// The catch-all verify is a candidate where no curve declares a verifier, and steps aside where
// one does; a requires-expression reads its declaration alone, never its refusal.
template <class PublicKey>
concept catch_all_verify = requires(std::array<std::uint8_t, 64> const& signature,
                                    message_span message, PublicKey const& public_key) {
    {
        crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                       crypto::verification_policies::low_s_only, signature, message, public_key)
    } -> std::same_as<boost::system::result<void>>;
};
static_assert(
    !crypto::detail::has_verifier_v<crypto::signing_schemes::ecdsa_sha256_t, stand_in_public_key>);
static_assert(catch_all_verify<stand_in_public_key>);
static_assert(!catch_all_verify<stand_in_verified_key>);

// A backend named first, as every curve's verify takes it, is no scheme: the catch-all, whose
// first template parameter is the scheme, steps aside for it, and adds no error of its own to a
// call that a curve's verify takes.
template <class Backend, class PublicKey>
concept catch_all_verify_on = requires(std::array<std::uint8_t, 64> const& signature,
                                       message_span message, PublicKey const& public_key) {
    crypto::verify<Backend>(crypto::signing_schemes::ecdsa_sha256,
                            crypto::verification_policies::low_s_only, signature, message,
                            public_key);
};
static_assert(!catch_all_verify_on<stand_in_backend, stand_in_public_key>);
static_assert(catch_all_verify_on<crypto::signing_schemes::ecdsa_sha256_t, stand_in_public_key>);

// The catch-all of the arity before the policies, verify(scheme, signature, input, key), takes a
// scheme tag alone: a four-argument verify whose first argument is not a scheme, found by
// argument-dependent lookup through a crypto type, is not captured; one whose second argument is
// a policy is not either (it lacks its key, and no verify takes it).
template <class Scheme>
concept catch_all_takes = requires(Scheme scheme, std::array<std::uint8_t, 64> const& signature,
                                   message_span message, stand_in_public_key const& public_key) {
    crypto::verify(scheme, signature, message, public_key);
};

template <class... Schemes>
constexpr bool catch_all_takes_each(crypto::detail::scheme_list<Schemes...> /*list*/) noexcept {
    return (catch_all_takes<Schemes> && ...);
}

static_assert(catch_all_takes_each(crypto::detail::all_schemes{}));
static_assert(!catch_all_takes<int>);

template <class Policy>
concept catch_all_takes_policy =
    requires(Policy policy, message_span message, stand_in_public_key const& public_key) {
        crypto::verify(crypto::signing_schemes::ecdsa_sha256, policy, message, public_key);
    };
static_assert(!catch_all_takes_policy<crypto::verification_policies::low_s_only_t>);
static_assert(catch_all_takes_policy<plain_tag>);
static_assert(!catch_all_takes<crypto::signing_schemes::prehashed<32>>);
static_assert(crypto::detail::is_scheme_v<crypto::signing_schemes::ecdsa_sha256_recoverable_t>);
static_assert(crypto::detail::is_scheme_v<crypto::signing_schemes::ecdsa_keccak256_recoverable_t>);
// Ethereum's scheme takes a message or Keccak-256's 32-byte digest, and no other size.
static_assert(crypto::detail::input_valid_v<crypto::signing_schemes::ecdsa_keccak256_recoverable_t,
                                            message_span, void>);
static_assert(crypto::detail::input_valid_v<crypto::signing_schemes::ecdsa_keccak256_recoverable_t,
                                            crypto::signing_schemes::prehashed<32>, void>);
static_assert(!crypto::detail::input_valid_v<crypto::signing_schemes::ecdsa_keccak256_recoverable_t,
                                             crypto::signing_schemes::prehashed<20>, void>);
// Ed25519ph takes SHA-512's 64-byte digest alone: no message, of any size, and no other digest.
static_assert(crypto::detail::is_scheme_v<crypto::signing_schemes::eddsa_prehashed_t>);
static_assert(!crypto::detail::takes_message_v<crypto::signing_schemes::eddsa_prehashed_t>);
static_assert(crypto::detail::takes_message_v<crypto::signing_schemes::eddsa_t>);
// The fact lives in the scheme's traits; a type with none, a test's own scheme, takes a message.
static_assert(
    !crypto::detail::scheme_traits<crypto::signing_schemes::eddsa_prehashed_t>::takes_message);
static_assert(crypto::detail::scheme_traits<crypto::signing_schemes::schnorr_t>::takes_message);
static_assert(crypto::detail::takes_message_v<plain_tag>);
static_assert(crypto::detail::input_valid_v<crypto::signing_schemes::eddsa_prehashed_t,
                                            crypto::signing_schemes::prehashed<64>, void>);
static_assert(
    !crypto::detail::input_valid_v<crypto::signing_schemes::eddsa_prehashed_t, message_span, void>);
static_assert(!crypto::detail::input_valid_v<crypto::signing_schemes::eddsa_prehashed_t,
                                             std::array<std::uint8_t, 64>, void>);
static_assert(!crypto::detail::input_valid_v<crypto::signing_schemes::eddsa_prehashed_t,
                                             crypto::signing_schemes::prehashed<32>, void>);
static_assert(
    !crypto::detail::input_valid_v<crypto::signing_schemes::eddsa_prehashed_t,
                                   crypto::signing_schemes::prehashed<64>, stand_in_async_backend>);
static_assert(!crypto::detail::input_valid_v<crypto::signing_schemes::eddsa_t,
                                             crypto::signing_schemes::prehashed<64>, void>);
static_assert(!crypto::detail::is_scheme_v<crypto::signing_schemes::ecdsa_sha256_t const>);

// The library's one list of schemes: is_scheme_v is true of each of its members, each has its
// traits, and the list is the six tags.
template <class... Schemes>
constexpr bool all_are_schemes(crypto::detail::scheme_list<Schemes...> /*list*/) noexcept {
    return (crypto::detail::is_scheme_v<Schemes> && ...) &&
           ((crypto::detail::scheme_traits<Schemes>::signature_size != 0) && ...);
}

static_assert(all_are_schemes(crypto::detail::all_schemes{}));
static_assert(
    std::is_same_v<crypto::detail::all_schemes,
                   crypto::detail::scheme_list<
                       crypto::signing_schemes::eddsa_t, crypto::signing_schemes::eddsa_prehashed_t,
                       crypto::signing_schemes::ecdsa_sha256_t,
                       crypto::signing_schemes::ecdsa_sha256_recoverable_t,
                       crypto::signing_schemes::ecdsa_keccak256_recoverable_t,
                       crypto::signing_schemes::schnorr_t>>);
static_assert(!crypto::detail::is_scheme_v<crypto::detail::all_schemes>);
static_assert(!crypto::detail::is_scheme_v<crypto::signing_schemes::prehashed<32>>);
static_assert(!crypto::detail::in_scheme_list_v<crypto::signing_schemes::eddsa_t, int>);
static_assert(!crypto::detail::in_scheme_list_v<crypto::signing_schemes::eddsa_t,
                                                std::tuple<crypto::signing_schemes::eddsa_t>>);

// sha256_of is SHA-256: FIPS 180-2's "abc" and the empty message.
void sha256_of_is_sha256() {
    std::array<std::uint8_t, 3> const abc{'a', 'b', 'c'};
    BOOST_TEST(
        crypto::detail::sha256_of(abc) ==
        webcpp::test::hex<32>("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    BOOST_TEST(
        crypto::detail::sha256_of(message_span{}) ==
        webcpp::test::hex<32>("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
}

// message_bytes views a message's bytes where they are.
void message_bytes_views_the_message() {
    std::vector<std::uint8_t> const message{1, 2, 3};
    auto const bytes = crypto::detail::message_bytes(message);
    BOOST_TEST_EQ(bytes.data(), message.data());
    BOOST_TEST_EQ(bytes.size(), message.size());
    BOOST_TEST(crypto::detail::message_bytes(message_span{}).empty());
}

// The marker views the digest it is given, and the valid inputs pass the checks.
void prehashed_views_the_digest() {
    digest32 const digest = crypto::detail::sha256_of(message_span{});
    crypto::signing_schemes::prehashed const marker{digest};
    BOOST_TEST_EQ(marker.digest.data(), digest.data());
    boost::hash2::digest<32> hashed{};
    crypto::signing_schemes::prehashed const from_hash2{hashed};
    BOOST_TEST_EQ(from_hash2.digest.data(), hashed.data());
    crypto::detail::check_input<crypto::signing_schemes::ecdsa_sha256_t,
                                crypto::signing_schemes::prehashed<32>, stand_in_backend>();
    crypto::detail::check_input<crypto::signing_schemes::ecdsa_sha256_recoverable_t,
                                crypto::signing_schemes::prehashed<32>, void>();
    crypto::detail::check_input<crypto::signing_schemes::ecdsa_keccak256_recoverable_t,
                                crypto::signing_schemes::prehashed<32>, void>();
    crypto::detail::check_input<crypto::signing_schemes::eddsa_t, digest32, void>();
    crypto::detail::check_input<crypto::signing_schemes::eddsa_prehashed_t,
                                crypto::signing_schemes::prehashed<64>, void>();
    crypto::detail::check_input<crypto::signing_schemes::schnorr_t, message_span,
                                stand_in_async_backend>();
}

}  // namespace

int main() {
    sha256_of_is_sha256();
    message_bytes_views_the_message();
    prehashed_views_the_digest();
    return webcpp::test::exit_status(boost::report_errors());
}
