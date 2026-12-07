// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 What every curve's signing shares (design D1 to D3): the scheme tags, `eddsa`, `eddsa_prehashed`,
 `ecdsa_sha256`, `ecdsa_sha256_recoverable`, `ecdsa_keccak256_recoverable` and `schnorr`, all in
 the namespace `crypto::signing_schemes`, and the library's one list of them,
 `detail::all_schemes`; the verification policies, `low_s_only`, `any_s` and `canonical`, in the
 namespace `crypto::verification_policies`, their one list, `detail::all_policies`, and
 `detail::accepted_policies`, which each curve specialises beside its verifier with the policies
 each scheme takes on its keys (design D9); the marker of a digest,
 `signing_schemes::prehashed{digest}`; the concepts `can_sign` and `can_verify`, which say which
 key, scheme, policy, signature and input go together; `detail::check_policy`, which stops a
 `verify`, an `async_verify` or a `recover` given a policy its scheme does not take, naming the
 ones it takes, and `detail::check_signature` and `detail::checked_signature_bytes`, which stop one
 given a signature of another curve or scheme, naming the type expected (design R1); and the
 catch-alls of `verify`, which stop the build with what goes together, and with the policies of
 the scheme when the call has none. Every verification takes its policy second, after the scheme:
 `verify(scheme, policy, signature, input, public_key)` (design R27). The free
 synchronous `sign(key_pair, scheme, input)`, the key pair's `sign` (design D9), is in
 `keypair.hpp`, constrained by `crypto::signing_keypair`.

 A signature's input is a message, any bytes that convert to `std::span<std::uint8_t const>`, of
 any size, empty included, or a digest marked as one, `signing_schemes::prehashed{digest}`: no call
 tells the two apart by a span's size. Each curve's header includes this one and declares, for its
 own key types, the schemes they have, through the traits of `detail`.

 @see "Signatures: the scheme and the input", in the guide.
*/
#ifndef WEBCPP_CRYPTO_SIGNING_HPP
#define WEBCPP_CRYPTO_SIGNING_HPP

#include <webcpp/crypto/config.hpp>

#include <webcpp/crypto/detail/asynchronous.hpp>
#include <webcpp/crypto/detail/capabilities.hpp>
#include <webcpp/crypto/detail/signature.hpp>
#include <webcpp/hash/algorithms.hpp>  // webcpp::hash::sha2_256, ECDSA's hash of a message

#include <boost/hash2/digest.hpp>
#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <type_traits>

namespace webcpp::crypto {
namespace signing_schemes {

/**
 * The type of @ref eddsa, Ed25519's signature scheme (RFC 8032's pure Ed25519).
 *
 * Its explicit default constructor keeps `{}` from standing for a scheme.
 */
struct eddsa_t {
    /** Makes the tag; explicit, so that only its name makes one. */
    explicit eddsa_t() = default;
};

/**
 * The type of @ref eddsa_prehashed, Ed25519ph, Ed25519's signature of a message's SHA-512 (RFC
 * 8032's prehashed form).
 *
 * Its explicit default constructor keeps `{}` from standing for a scheme.
 */
struct eddsa_prehashed_t {
    /** Makes the tag; explicit, so that only its name makes one. */
    explicit eddsa_prehashed_t() = default;
};

/**
 * The type of @ref ecdsa_sha256, ECDSA over SHA-256, on P-256 and secp256k1.
 *
 * Its explicit default constructor keeps `{}` from standing for a scheme.
 */
struct ecdsa_sha256_t {
    /** Makes the tag; explicit, so that only its name makes one. */
    explicit ecdsa_sha256_t() = default;
};

/**
 * The type of @ref ecdsa_sha256_recoverable, ECDSA over SHA-256 with the recovery id, on
 * secp256k1.
 *
 * Its explicit default constructor keeps `{}` from standing for a scheme.
 */
struct ecdsa_sha256_recoverable_t {
    /** Makes the tag; explicit, so that only its name makes one. */
    explicit ecdsa_sha256_recoverable_t() = default;
};

/**
 * The type of @ref ecdsa_keccak256_recoverable, Ethereum's recoverable ECDSA over Keccak-256, on
 * secp256k1.
 *
 * Its explicit default constructor keeps `{}` from standing for a scheme.
 */
struct ecdsa_keccak256_recoverable_t {
    /** Makes the tag; explicit, so that only its name makes one. */
    explicit ecdsa_keccak256_recoverable_t() = default;
};

/**
 * The type of @ref schnorr, BIP340's Schnorr signatures, on secp256k1.
 *
 * Its explicit default constructor keeps `{}` from standing for a scheme.
 */
struct schnorr_t {
    /** Makes the tag; explicit, so that only its name makes one. */
    explicit schnorr_t() = default;
};
}  // namespace signing_schemes

namespace detail {

/**
 * A list of scheme tags, which the checks that hold for every scheme fold over.
 *
 * @tparam Schemes Scheme tags.
 */
template <class... Schemes>
struct scheme_list {};

/**
 * The library's one list of schemes, every scheme tag: a new scheme is one more tag here, and
 * `is_scheme_v` and the signing key pair concept, `crypto::signing_keypair`, take it from this
 * list.
 */
using all_schemes =
    scheme_list<signing_schemes::eddsa_t, signing_schemes::eddsa_prehashed_t,
                signing_schemes::ecdsa_sha256_t, signing_schemes::ecdsa_sha256_recoverable_t,
                signing_schemes::ecdsa_keccak256_recoverable_t, signing_schemes::schnorr_t>;

/**
 * Whether `Type` is a member of the list `List`: false for a type that is not a `scheme_list`.
 *
 * @tparam Type Any type.
 * @tparam List A `scheme_list`.
 */
template <class Type, class List>
inline constexpr bool in_scheme_list_v = false;

/**
 * Whether `Type` is one of `Schemes`.
 *
 * @tparam Type Any type.
 * @tparam Schemes The list's scheme tags.
 */
template <class Type, class... Schemes>
inline constexpr bool in_scheme_list_v<Type, scheme_list<Schemes...>> =
    (std::is_same_v<Type, Schemes> || ...);

/**
 * Whether `Type` is one of the scheme tags, a member of `all_schemes`.
 *
 * @tparam Type Any type.
 */
template <class Type>
inline constexpr bool is_scheme_v = in_scheme_list_v<Type, all_schemes>;

}  // namespace detail

namespace verification_policies {

/**
 * The type of @ref low_s_only, ECDSA's verification that refuses a high S.
 *
 * Its explicit default constructor keeps `{}` from standing for a policy.
 */
struct low_s_only_t {
    /** Makes the tag; explicit, so that only its name makes one. */
    explicit low_s_only_t() = default;
};

/**
 * The type of @ref any_s, ECDSA's verification that accepts a valid signature whatever its S.
 *
 * Its explicit default constructor keeps `{}` from standing for a policy.
 */
struct any_s_t {
    /** Makes the tag; explicit, so that only its name makes one. */
    explicit any_s_t() = default;
};

/**
 * The type of @ref canonical, the verification of Ed25519 and of BIP340 that accepts only
 * canonical encodings.
 *
 * Its explicit default constructor keeps `{}` from standing for a policy.
 */
struct canonical_t {
    /** Makes the tag; explicit, so that only its name makes one. */
    explicit canonical_t() = default;
};

}  // namespace verification_policies

namespace detail {

/**
 * A list of verification policy tags: the library's own, and the ones a scheme accepts on a key.
 *
 * @tparam Policies Policy tags.
 */
template <class... Policies>
struct policy_list {};

/**
 * The library's one list of verification policies, every policy tag: `is_policy_v` takes it from
 * this list.
 */
using all_policies =
    policy_list<verification_policies::low_s_only_t, verification_policies::any_s_t,
                verification_policies::canonical_t>;

/**
 * Whether `Type` is a member of the list `List`: false for a type that is not a `policy_list`.
 *
 * @tparam Type Any type.
 * @tparam List A `policy_list`.
 */
template <class Type, class List>
inline constexpr bool in_policy_list_v = false;

/**
 * Whether `Type` is one of `Policies`.
 *
 * @tparam Type Any type.
 * @tparam Policies The list's policy tags.
 */
template <class Type, class... Policies>
inline constexpr bool in_policy_list_v<Type, policy_list<Policies...>> =
    (std::is_same_v<Type, Policies> || ...);

/**
 * Whether `Type` is one of the verification policy tags, a member of `all_policies`.
 *
 * @tparam Type Any type.
 */
template <class Type>
inline constexpr bool is_policy_v = in_policy_list_v<Type, all_policies>;

/**
 * The verification policies the scheme `Scheme` accepts on the public key `Key`: none here; each
 * curve declares its own beside its verifier (design D9), `void` standing for the key a
 * `recover` gives. The curve's header is included before a call or the trait names its keys.
 *
 * @tparam Scheme A scheme tag.
 * @tparam Key The public key's type, without its reference and qualifiers, or `void` for
 * `curves::secp256k1::recover`.
 */
template <class Scheme, class Key>
struct accepted_policies {
    /** The policies, none. */
    using type = policy_list<>;
};

/**
 * Whether the scheme `Scheme` accepts the verification policy `Policy` on the key `Key`: when
 * the policy is in the curve's `accepted_policies<Scheme, Key>`.
 *
 * @tparam Policy The policy's type, or any type.
 * @tparam Scheme A scheme tag.
 * @tparam Key The public key's type, without its reference and qualifiers, or `void`.
 */
template <class Policy, class Scheme, class Key>
inline constexpr bool policy_accepted_v =
    in_policy_list_v<Policy, typename accepted_policies<Scheme, Key>::type>;

}  // namespace detail

namespace signing_schemes {

/**
 * Ed25519's signature scheme, RFC 8032's pure Ed25519: it signs the message itself, of any
 * length, and takes no digest; its signature is 64 bytes.
 */
inline constexpr eddsa_t eddsa{};

/**
 * Ed25519ph, RFC 8032's Ed25519 over a digest: it signs the 64 bytes of a message's SHA-512, given
 * as `prehashed{digest}`, and never the message itself; its signature is 64 bytes, a
 * `curves::ed25519::signature` as `eddsa`'s, which it is not interchangeable with: each verifies
 * under its own scheme alone.
 *
 * A message given in pieces is signed by `curves::ed25519::prehashed_signer`, which hashes it. It
 * runs on a native backend: WebCrypto has no Ed25519ph.
 */
inline constexpr eddsa_prehashed_t eddsa_prehashed{};

/**
 * ECDSA over SHA-256: the message is hashed with SHA-256 inside the call, or a 32-byte digest is
 * given as `prehashed{digest}`; its signature is 64 bytes, r and s, with a low s.
 */
inline constexpr ecdsa_sha256_t ecdsa_sha256{};

/**
 * ECDSA over SHA-256 with the recovery id, secp256k1's: its signature is 65 bytes, r, s and the
 * id, from which `recover` gives the public key.
 */
inline constexpr ecdsa_sha256_recoverable_t ecdsa_sha256_recoverable{};

/**
 * Ethereum's recoverable ECDSA, secp256k1's: the message is hashed with Keccak-256 inside the call
 * (the original padding, never SHA3-256; it needs XKCP, `/third_party//xkcp`), or a 32-byte digest
 * the program builds is given as `prehashed{digest}`; its signature is 65 bytes, r, s with a low
 * s and the recovery id, from which `recover` gives the public key.
 *
 * Ethereum's `v` and the address are the program's to compute.
 */
inline constexpr ecdsa_keccak256_recoverable_t ecdsa_keccak256_recoverable{};

/**
 * BIP340's Schnorr signatures, secp256k1's: it signs the message itself, of any length, and has
 * no prehash mode; its signature is 64 bytes, against an x-only key,
 * `curves::secp256k1::xonly_public_key`.
 */
inline constexpr schnorr_t schnorr{};

/**
 * A digest given to a scheme that signs one, in place of the message it hashes:
 * `key.sign(crypto::signing_schemes::ecdsa_sha256, crypto::signing_schemes::prehashed{digest})`.
 *
 * It refers to the digest, which stays the caller's: the marker must not outlive it, so a marker
 * of a temporary, such as `prehashed{hasher.result()}`, is valid only within the full expression
 * that makes it, as the argument of a call. Its size is fixed by its type, deduced from a
 * `std::array<std::uint8_t, N>`, a `std::span<std::uint8_t const, N>` (or of `std::uint8_t`) or a
 * `boost::hash2::digest<N>`; a span of a dynamic size stops the build. No conversion turns a span
 * or an array into a marker, or a marker into a span: a message is never read as a digest, nor a
 * digest as a message.
 *
 * @tparam N The digest's size in bytes, never `std::dynamic_extent`.
 */
template <std::size_t N>
struct prehashed {
    static_assert(
        N != std::dynamic_extent,
        "webcpp::crypto: crypto::signing_schemes::prehashed takes a digest of a fixed size: a "
        "std::array<std::uint8_t, N> or a std::span<std::uint8_t const, N>.");

    /** The digest's bytes, the caller's. */
    std::span<std::uint8_t const, N> digest;

    /**
     * Marks the bytes `digest_bytes` views as a digest.
     *
     * @param digest_bytes The digest, which must outlive the marker's use.
     */
    constexpr explicit prehashed(std::span<std::uint8_t const, N> digest_bytes) noexcept
        : digest(digest_bytes) {}

    /**
     * Marks a Boost.Hash2 digest, a hasher's result, as a digest.
     *
     * @param hashed_digest The digest, which must outlive the marker's use.
     */
    constexpr explicit prehashed(boost::hash2::digest<N> const& hashed_digest) noexcept
        requires(N != std::dynamic_extent)
        : digest(hashed_digest.data(), N) {}
};

/**
 * Deduces the size of a digest held in an array.
 *
 * @tparam N The digest's size in bytes.
 */
template <std::size_t N>
prehashed(std::array<std::uint8_t, N> const&) -> prehashed<N>;

/**
 * Deduces the size of a digest viewed by a span of constant bytes; a dynamic size stops the
 * build.
 *
 * @tparam N The digest's size in bytes.
 */
template <std::size_t N>
prehashed(std::span<std::uint8_t const, N>) -> prehashed<N>;

/**
 * Deduces the size of a digest viewed by a span of bytes; a dynamic size stops the build.
 *
 * @tparam N The digest's size in bytes.
 */
template <std::size_t N>
prehashed(std::span<std::uint8_t, N>) -> prehashed<N>;

/**
 * Deduces the size of a Boost.Hash2 digest, a hasher's result.
 *
 * @tparam N The digest's size in bytes.
 */
template <std::size_t N>
prehashed(boost::hash2::digest<N> const&) -> prehashed<N>;
}  // namespace signing_schemes

namespace verification_policies {

/**
 * ECDSA's verification that refuses a signature whose S is above (n - 1) / 2, as
 * `invalid_signature` before any backend call on P-256 and before recovery in
 * `curves::secp256k1::recover`.
 *
 * It is Bitcoin's rule (BIP 146), Ethereum's for a transaction (EIP-2), and libsecp256k1's own.
 * secp256k1's ECDSA, the recoverable schemes included, takes it alone; P-256's takes it or
 * `any_s`.
 */
inline constexpr low_s_only_t low_s_only{};

/**
 * ECDSA's verification that accepts a valid signature whatever its S, as FIPS 186-5 and
 * WebCrypto do: P-256's, for a signature a browser or a passkey made, whose S may be high.
 */
inline constexpr any_s_t any_s{};

/**
 * The verification of `eddsa`, `eddsa_prehashed` and `schnorr`, the only policy they take: for
 * Ed25519, libsodium's rules, S below the group order, canonical encodings of R and A, neither of
 * small order; for BIP340, its verification, which accepts only r below p and s below n.
 */
inline constexpr canonical_t canonical{};

}  // namespace verification_policies

namespace detail {

/** False for every type, so that a refusal's `static_assert` fires only when it is reached. */
template <class Type>
inline constexpr bool refused_v = false;

/**
 * The sizes of a scheme's signature and of the digest it takes, specialised for each tag.
 *
 * @tparam Scheme A scheme tag.
 */
template <class Scheme>
struct scheme_traits;

/** Ed25519's: a 64-byte signature, and no digest. */
template <>
struct scheme_traits<signing_schemes::eddsa_t> {
    /** Whether it takes a message: it does. */
    static constexpr bool takes_message = true;
    /** The signature's size in bytes. */
    static constexpr std::size_t signature_size = 64;
    /** The digest's size in bytes, 0: the scheme takes none. */
    static constexpr std::size_t digest_size = 0;
};

/** Ed25519ph's: a 64-byte signature, and SHA-512's 64-byte digest. */
template <>
struct scheme_traits<signing_schemes::eddsa_prehashed_t> {
    /** Whether it takes a message: no, its digest alone. */
    static constexpr bool takes_message = false;
    /** The signature's size in bytes. */
    static constexpr std::size_t signature_size = 64;
    /** The digest's size in bytes, SHA-512's. */
    static constexpr std::size_t digest_size = 64;
};

/** ECDSA over SHA-256's: a 64-byte signature, and SHA-256's 32-byte digest. */
template <>
struct scheme_traits<signing_schemes::ecdsa_sha256_t> {
    /** Whether it takes a message: it does. */
    static constexpr bool takes_message = true;
    /** The signature's size in bytes. */
    static constexpr std::size_t signature_size = 64;
    /** The digest's size in bytes, SHA-256's. */
    static constexpr std::size_t digest_size = 32;
};

/** Recoverable ECDSA over SHA-256's: a 65-byte signature, and SHA-256's 32-byte digest. */
template <>
struct scheme_traits<signing_schemes::ecdsa_sha256_recoverable_t> {
    /** Whether it takes a message: it does. */
    static constexpr bool takes_message = true;
    /** The signature's size in bytes, with the recovery id. */
    static constexpr std::size_t signature_size = 65;
    /** The digest's size in bytes, SHA-256's. */
    static constexpr std::size_t digest_size = 32;
};

/** Ethereum's recoverable ECDSA's: a 65-byte signature, and Keccak-256's 32-byte digest. */
template <>
struct scheme_traits<signing_schemes::ecdsa_keccak256_recoverable_t> {
    /** Whether it takes a message: it does. */
    static constexpr bool takes_message = true;
    /** The signature's size in bytes, with the recovery id. */
    static constexpr std::size_t signature_size = 65;
    /** The digest's size in bytes, Keccak-256's. */
    static constexpr std::size_t digest_size = 32;
};

/** BIP340's: a 64-byte signature, and no digest. */
template <>
struct scheme_traits<signing_schemes::schnorr_t> {
    /** Whether it takes a message: it does. */
    static constexpr bool takes_message = true;
    /** The signature's size in bytes. */
    static constexpr std::size_t signature_size = 64;
    /** The digest's size in bytes, 0: the scheme takes none. */
    static constexpr std::size_t digest_size = 0;
};

/**
 * Whether `Type` is a marker, `prehashed<N>`.
 *
 * @tparam Type The input's type, without its reference and qualifiers.
 */
template <class Type>
inline constexpr bool is_prehashed_v = false;

/**
 * Whether a marker is a marker: it is.
 *
 * @tparam N The digest's size in bytes.
 */
template <std::size_t N>
inline constexpr bool is_prehashed_v<signing_schemes::prehashed<N>> = true;

/**
 * Whether `Type` is a message: bytes that convert to `std::span<std::uint8_t const>`, of any
 * size, and not a marker.
 *
 * @tparam Type The input's type, without its reference and qualifiers.
 */
template <class Type>
inline constexpr bool is_message_v =
    !is_prehashed_v<Type> && std::is_convertible_v<Type const&, std::span<std::uint8_t const>>;

/**
 * Whether the key pair `Keypair` signs with the scheme `Scheme`: false, unless the key pair's
 * curve says so, for its key pair types alone (a public key or bytes never sign).
 *
 * A curve's header specialises it: the header is included before `can_sign` or this trait is
 * used on its key pairs, or the specialisation comes after the first use (ill-formed).
 *
 * @tparam Keypair A key pair's type, without its reference and qualifiers.
 * @tparam Scheme A scheme tag.
 */
template <class Keypair, class Scheme>
inline constexpr bool signs_with_v = false;

/**
 * Whether the public key `PublicKey` verifies the scheme `Scheme`: false, unless the key's curve
 * says so, for its public key types (a key pair never verifies: its public key does).
 *
 * A curve's header specialises it: the header is included before `can_verify`, `crypto::verify`
 * or this trait is used on its public keys, or the specialisation comes after the first use
 * (ill-formed).
 *
 * @tparam PublicKey A curve's public key type, without its reference and qualifiers.
 * @tparam Scheme A scheme tag.
 */
template <class PublicKey, class Scheme>
inline constexpr bool verifies_with_v = false;

/**
 * Whether the key pair `Keypair` signs a digest given as `signing_schemes::prehashed` with
 * `Scheme`, where its curve signs with the scheme: true, unless the curve's header says its
 * backend's engine lacks the digest form (P-256's on a backend with the message form alone).
 *
 * A curve's header specialises it, as `signs_with_v`.
 *
 * @tparam Keypair A key pair's type, without its reference and qualifiers.
 * @tparam Scheme A scheme tag.
 */
template <class Keypair, class Scheme>
inline constexpr bool signs_digest_v = true;

/**
 * Whether the public key `PublicKey` verifies a digest given as `signing_schemes::prehashed` with
 * `Scheme`, as `signs_digest_v` asks the key pair.
 *
 * A curve's header specialises it, as `verifies_with_v`.
 *
 * @tparam PublicKey A curve's public key type, without its reference and qualifiers.
 * @tparam Scheme A scheme tag.
 */
template <class PublicKey, class Scheme>
inline constexpr bool verifies_digest_v = true;

/**
 * The backend of a key type, `void` for a byte key; each curve specialises it for its own, in
 * its header, which is included before the trait is used on its keys.
 *
 * @tparam Key A key pair's or a public key's type.
 */
template <class Key>
struct key_backend {
    /** The backend, `void`: none. */
    using type = void;
};

/**
 * Whether a key whose backend is `Backend` signs and verifies a digest: every backend that does
 * not complete by itself (WebCrypto has no prehash mode); a byte key, whose backend is `void`,
 * does.
 *
 * @tparam Backend The key's backend, or `void`.
 */
template <class Backend>
inline constexpr bool signs_prehashed_v = !asynchronous_backend_v<Backend>;

/**
 * Whether the scheme `Scheme` takes a message, as its `scheme_traits` says (`takes_message`):
 * every scheme but `eddsa_prehashed`, which takes its digest alone; true for a type with no traits,
 * such as a test's own scheme.
 *
 * @tparam Scheme A scheme tag, or any type.
 */
template <class Scheme>
inline constexpr bool takes_message_v = true;

/**
 * Whether a scheme with traits takes a message: its `scheme_traits<Scheme>::takes_message`.
 *
 * @tparam Scheme A scheme tag with traits.
 */
template <class Scheme>
    requires requires { scheme_traits<Scheme>::takes_message; }
inline constexpr bool takes_message_v<Scheme> = scheme_traits<Scheme>::takes_message;

/**
 * Whether `Input` is a valid input of `Scheme` on `Backend`: a message, on every scheme that takes
 * one and every backend.
 *
 * @tparam Scheme A scheme tag.
 * @tparam Input The input's type, without its reference and qualifiers.
 * @tparam Backend The key's backend, or `void`.
 */
template <class Scheme, class Input, class Backend>
inline constexpr bool input_valid_v = is_message_v<Input> && takes_message_v<Scheme>;

/**
 * Whether a marker is a valid input of `Scheme` on `Backend`: when the scheme takes a digest of
 * its size and the backend signs one.
 *
 * @tparam Scheme A scheme tag.
 * @tparam N The digest's size in bytes.
 * @tparam Backend The key's backend, or `void`.
 */
template <class Scheme, std::size_t N, class Backend>
inline constexpr bool input_valid_v<Scheme, signing_schemes::prehashed<N>, Backend> =
    scheme_traits<Scheme>::digest_size != 0 && N == scheme_traits<Scheme>::digest_size &&
    signs_prehashed_v<Backend>;

/**
 * Stops the build with the first reason `Input` is not a valid input of `Scheme` on `Backend`,
 * one message alone, and does nothing for a valid one.
 *
 * @tparam Scheme A scheme tag.
 * @tparam Input The input's type, without its reference and qualifiers.
 * @tparam Backend The key's backend, or `void`.
 */
template <class Scheme, class Input, class Backend>
constexpr void check_input() noexcept {
    if constexpr (!is_prehashed_v<Input> && is_message_v<Input> && !takes_message_v<Scheme>) {
        static_assert(
            refused_v<Input>,
            "webcpp::crypto: crypto::signing_schemes::eddsa_prehashed (RFC 8032's Ed25519ph) signs "
            "a digest, the message's SHA-512: crypto::signing_schemes::prehashed{digest} of a "
            "std::array<std::uint8_t, 64>; sign the message itself with "
            "crypto::signing_schemes::eddsa, or give it in pieces to "
            "curves::ed25519::prehashed_signer.");
    } else if constexpr (!is_prehashed_v<Input>) {
        static_assert(
            is_message_v<Input>,
            "webcpp::crypto: a signature's input is a message (bytes, as std::span<std::uint8_t "
            "const>) or crypto::signing_schemes::prehashed{digest}.");
    } else if constexpr (std::is_same_v<Scheme, signing_schemes::eddsa_t>) {
        static_assert(
            refused_v<Input>,
            "webcpp::crypto: crypto::signing_schemes::eddsa signs the message itself (RFC "
            "8032's pure Ed25519) and takes no digest; a message's SHA-512 is signed with "
            "crypto::signing_schemes::eddsa_prehashed (Ed25519ph).");
    } else if constexpr (decltype(Input::digest)::extent != scheme_traits<Scheme>::digest_size &&
                         std::is_same_v<Scheme, signing_schemes::eddsa_prehashed_t>) {
        static_assert(
            refused_v<Input>,
            "webcpp::crypto: crypto::signing_schemes::eddsa_prehashed takes a 64-byte digest, "
            "SHA-512's: crypto::signing_schemes::prehashed{digest} of a std::array<std::uint8_t, "
            "64>.");
    } else if constexpr (std::is_same_v<Scheme, signing_schemes::schnorr_t>) {
        static_assert(
            refused_v<Input>,
            "webcpp::crypto: crypto::signing_schemes::schnorr (BIP340) signs a message of "
            "any length and has no prehash mode: pass the message.");
    } else if constexpr (decltype(Input::digest)::extent != scheme_traits<Scheme>::digest_size &&
                         std::is_same_v<Scheme, signing_schemes::ecdsa_sha256_recoverable_t>) {
        static_assert(refused_v<Input>,
                      "webcpp::crypto: crypto::signing_schemes::ecdsa_sha256_recoverable takes a "
                      "32-byte digest, SHA-256's: crypto::signing_schemes::prehashed{digest} of a "
                      "std::array<std::uint8_t, 32>.");
    } else if constexpr (decltype(Input::digest)::extent != scheme_traits<Scheme>::digest_size &&
                         std::is_same_v<Scheme, signing_schemes::ecdsa_keccak256_recoverable_t>) {
        static_assert(
            refused_v<Input>,
            "webcpp::crypto: crypto::signing_schemes::ecdsa_keccak256_recoverable takes a "
            "32-byte digest, Keccak-256's: crypto::signing_schemes::prehashed{digest} of "
            "a std::array<std::uint8_t, 32>.");
    } else if constexpr (decltype(Input::digest)::extent != scheme_traits<Scheme>::digest_size) {
        static_assert(
            refused_v<Input>,
            "webcpp::crypto: crypto::signing_schemes::ecdsa_sha256 takes a 32-byte digest, "
            "SHA-256's: crypto::signing_schemes::prehashed{digest} of a std::array<std::uint8_t, "
            "32>.");
    } else if constexpr (!signs_prehashed_v<Backend>) {
        // The texts name the backends that have the prehash mode (T108), generated in
        // detail/capabilities.hpp: WebCrypto's words on the browser's backend.
        if constexpr (std::is_same_v<Backend, backends::browser>) {
            static_assert(refused_v<Input>, WEBCPP_CRYPTO_DETAIL_BROWSER_LACKS_PREHASHED_ECDSA);
        } else {
            static_assert(refused_v<Input>,
                          WEBCPP_CRYPTO_DETAIL_ASYNCHRONOUS_LACKS_PREHASHED_ECDSA);
        }
    }
}

/**
 * Stops the build: Ed25519ph, `eddsa_prehashed`, asked of a backend that completes by itself,
 * which WebCrypto is and has no Ed25519ph.
 *
 * Every function of the scheme, `sign` and `verify`, member and free, and their asynchronous
 * forms, calls it first after its guard, before any engine is named, so that its text is the
 * build's one message and is written once; `curves::ed25519::prehashed_signer`, which names its
 * engine as a member, reaches it through that engine's primary template.
 *
 * @tparam Backend The backend that completes by itself, which makes the refusal dependent.
 */
template <class Backend>
constexpr void refuse_ed25519ph_on_asynchronous_backend() noexcept {
    // The texts name the backends that have Ed25519ph (T108), generated in
    // detail/capabilities.hpp: WebCrypto's words on the browser's backend.
    if constexpr (std::is_same_v<Backend, backends::browser>) {
        static_assert(refused_v<Backend>, WEBCPP_CRYPTO_DETAIL_BROWSER_LACKS_ED25519PH);
    } else {
        static_assert(refused_v<Backend>, WEBCPP_CRYPTO_DETAIL_ASYNCHRONOUS_LACKS_ED25519PH);
    }
}

/**
 * The bytes of a message, viewed where they are.
 *
 * @tparam Input A message's type: bytes that convert to `std::span<std::uint8_t const>`.
 * @param message_input A message: bytes that convert to `std::span<std::uint8_t const>`.
 * @return The view of its bytes.
 */
template <class Input>
[[nodiscard]] constexpr std::span<std::uint8_t const> message_bytes(
    Input const& message_input) noexcept {
    return std::span<std::uint8_t const>(message_input);
}

/**
 * SHA-256 of a message (webcpp::hash's `sha2_256`, Boost.Hash2's): the digest ECDSA over SHA-256
 * signs and verifies, as WebCrypto's ECDSA with SHA-256 hashes it.
 *
 * @param message_bytes Public bytes, of any size.
 * @return The 32-byte digest.
 */
[[nodiscard]] inline std::array<std::uint8_t, 32> sha256_of(
    std::span<std::uint8_t const> message_bytes) noexcept {
    ::webcpp::hash::sha2_256 sha256_hasher;
    sha256_hasher.update(message_bytes.data(), message_bytes.size());
    static_assert(std::is_same_v<::webcpp::hash::sha2_256::result_type, boost::hash2::digest<32>>);
    auto const hash_result = sha256_hasher.result();
    std::array<std::uint8_t, 32> digest_bytes{};
    std::copy_n(hash_result.data(), digest_bytes.size(), digest_bytes.begin());
    return digest_bytes;
}

struct ed25519_signature_tag;
struct p256_ecdsa_signature_tag;
struct secp256k1_ecdsa_signature_tag;
struct secp256k1_recoverable_signature_tag;
struct secp256k1_schnorr_signature_tag;

/**
 * The verifier of `curves::ed25519::prehashed_signer`, Ed25519ph's streaming signer, for
 * `check_signature`: it verifies a message given in pieces, under no scheme tag. Declared only.
 */
struct ed25519ph_verifier_t;

/**
 * Whether `Expected` is the signature type of the tag `Tag` and of the size `Size`.
 *
 * @tparam Expected A signature type.
 * @tparam Tag A signature type's tag.
 * @tparam Size Its size in bytes.
 */
template <class Expected, class Tag, std::size_t Size>
inline constexpr bool is_signature_of_tag_v = std::is_same_v<Expected, basic_signature<Tag, Size>>;

/**
 * Whether `Signature` is `Expected`, the signature type `Verifier` takes, and, when it is not,
 * stops the build with the message that names the type expected and how to make one from bytes:
 * every `verify` and `recover`, member and free, synchronous and asynchronous, asks it before it
 * reads the signature, and goes on only when it is true. The text is the verifier's: a static
 * assertion's message is a literal, so each pair of a signature type and a verifier has its own
 * branch, and a pair that has none stops the build too, so that a new verifier adds its branch.
 *
 * @tparam Expected The signature type of the key and scheme: a `basic_signature`.
 * @tparam Signature The type given, without its reference and qualifiers.
 * @tparam Verifier The scheme tag the call verifies or recovers under, or
 * `ed25519ph_verifier_t` for Ed25519ph's streaming signer, `curves::ed25519::prehashed_signer`.
 * @return Whether `Signature` is `Expected`; false only in a build that stops.
 */
template <class Expected, class Signature, class Verifier>
[[nodiscard]] constexpr bool check_signature() noexcept {
    constexpr bool signature_matches = std::is_same_v<Expected, Signature>;
    constexpr bool ed25519_expected = is_signature_of_tag_v<Expected, ed25519_signature_tag, 64>;
    if constexpr (ed25519_expected && std::is_same_v<Verifier, ed25519ph_verifier_t>) {
        static_assert(signature_matches,
                      "webcpp::crypto: verify: Ed25519ph verifies a curves::ed25519::signature: "
                      "make one from 64 bytes with curves::ed25519::signature::from_bytes.");
    } else if constexpr (ed25519_expected && std::is_same_v<Verifier, signing_schemes::eddsa_t>) {
        static_assert(
            signature_matches,
            "webcpp::crypto: verify: an Ed25519 key verifies a curves::ed25519::signature "
            "under crypto::signing_schemes::eddsa: make one from 64 bytes with "
            "curves::ed25519::signature::from_bytes.");
    } else if constexpr (ed25519_expected &&
                         std::is_same_v<Verifier, signing_schemes::eddsa_prehashed_t>) {
        static_assert(
            signature_matches,
            "webcpp::crypto: verify: an Ed25519 key verifies a curves::ed25519::signature "
            "under crypto::signing_schemes::eddsa_prehashed: make one from 64 bytes with "
            "curves::ed25519::signature::from_bytes.");
    } else if constexpr (is_signature_of_tag_v<Expected, secp256k1_schnorr_signature_tag, 64> &&
                         std::is_same_v<Verifier, signing_schemes::schnorr_t>) {
        static_assert(signature_matches,
                      "webcpp::crypto: verify: crypto::signing_schemes::schnorr verifies a "
                      "curves::secp256k1::schnorr_signature: make one from 64 bytes with "
                      "curves::secp256k1::schnorr_signature::from_bytes.");
    } else if constexpr (is_signature_of_tag_v<Expected, secp256k1_recoverable_signature_tag, 65> &&
                         (std::is_same_v<Verifier, signing_schemes::ecdsa_sha256_recoverable_t> ||
                          std::is_same_v<Verifier,
                                         signing_schemes::ecdsa_keccak256_recoverable_t>)) {
        static_assert(signature_matches,
                      "webcpp::crypto: recover takes a curves::secp256k1::recoverable_signature: "
                      "make one from 65 bytes with "
                      "curves::secp256k1::recoverable_signature::from_bytes.");
    } else if constexpr (is_signature_of_tag_v<Expected, p256_ecdsa_signature_tag, 64> &&
                         std::is_same_v<Verifier, signing_schemes::ecdsa_sha256_t>) {
        static_assert(signature_matches,
                      "webcpp::crypto: verify: a P-256 key verifies a "
                      "curves::p256::ecdsa_signature: make one from 64 bytes with "
                      "curves::p256::ecdsa_signature::from_bytes.");
    } else if constexpr (is_signature_of_tag_v<Expected, secp256k1_ecdsa_signature_tag, 64> &&
                         std::is_same_v<Verifier, signing_schemes::ecdsa_sha256_t>) {
        static_assert(signature_matches,
                      "webcpp::crypto: verify: a secp256k1 key verifies a "
                      "curves::secp256k1::ecdsa_signature under "
                      "crypto::signing_schemes::ecdsa_sha256: make one from 64 bytes with "
                      "curves::secp256k1::ecdsa_signature::from_bytes.");
    } else {
        static_assert(refused_v<Verifier>,
                      "webcpp::crypto: check_signature: no verifier takes this signature type "
                      "under this scheme; a curve or a scheme that adds one adds its branch.");
    }
    return signature_matches;
}

/**
 * The bytes `checked_signature_bytes` gives where its build stops: zeros, which nothing reads.
 *
 * @tparam Size The signature's size in bytes.
 */
template <std::size_t Size>
inline constexpr std::array<std::uint8_t, Size> no_signature_bytes{};

/**
 * The bytes of the signature a `verify` or a `recover` reads, once `check_signature` has found it
 * of the type `Verifier` takes: the one place each of them asks, so that a signature of another
 * type is that one message alone, and nothing after it stops the build again.
 *
 * @tparam Expected The signature type of the key and scheme: a `basic_signature`.
 * @tparam Verifier The scheme tag, or `ed25519ph_verifier_t`, as `check_signature` takes it.
 * @tparam Signature The type given.
 * @param signature_value The signature.
 * @return Its bytes; never reached for another type, whose build stops (zeros, which nothing
 * reads).
 */
template <class Expected, class Verifier, class Signature>
[[nodiscard]] constexpr std::array<std::uint8_t, Expected::size> const& checked_signature_bytes(
    Signature const& signature_value) noexcept {
    if constexpr (check_signature<Expected, Signature, Verifier>()) {
        return signature_value.bytes();
    } else {
        // Never compiled into a program: check_signature stopped the build.
        return no_signature_bytes<Expected::size>;
    }
}

/**
 * Whether a curve gives `crypto::verify` of `Scheme` for the public key `Key`: false here; each
 * curve specialises it for its own keys, and the catch-all `verify` steps aside where it is true.
 * The curve's header is included before a call or the trait names its keys.
 *
 * @tparam Scheme A scheme tag.
 * @tparam Key The public key's type, without its reference and qualifiers.
 */
template <class Scheme, class Key>
inline constexpr bool has_verifier_v = false;

/**
 * Whether the scheme is one of the two recoverable ones, which `curves::secp256k1::recover` takes.
 *
 * @tparam Scheme A scheme tag.
 */
template <class Scheme>
inline constexpr bool is_recoverable_scheme_v =
    std::is_same_v<Scheme, signing_schemes::ecdsa_sha256_recoverable_t> ||
    std::is_same_v<Scheme, signing_schemes::ecdsa_keccak256_recoverable_t>;

/**
 * The row of design D9's table a scheme and a key fall in, which names the policies a refusal
 * gives: `check_policy` and `refuse_missing_policy` both read it, so that a curve or a scheme that
 * adds a row adds it here once.
 */
enum class policy_row {
    /** `eddsa` on its key. */
    eddsa,
    /** `eddsa_prehashed` on its key. */
    eddsa_prehashed,
    /** `schnorr` on either of its keys. */
    schnorr,
    /** A recoverable scheme, in `curves::secp256k1::recover`. */
    recover,
    /** `ecdsa_sha256` on a key that accepts `low_s_only` and `any_s`, P-256's. */
    ecdsa_p256,
    /** `ecdsa_sha256` on a key that accepts `low_s_only` alone, secp256k1's. */
    ecdsa_secp256k1,
    /** No row: a key no curve declares policies for. */
    none,
};

/**
 * The row of `Scheme` on `Key`: by the scheme, and for `ecdsa_sha256` by the policies the key's
 * curve declares, so that this header names no curve.
 *
 * @tparam Scheme A scheme tag.
 * @tparam Key The public key's type, or `void` for `curves::secp256k1::recover`.
 * @return Its row.
 */
template <class Scheme, class Key>
[[nodiscard]] consteval policy_row policy_row_of() noexcept {
    using accepted = accepted_policies<Scheme, Key>::type;
    if constexpr (std::is_same_v<Scheme, signing_schemes::eddsa_t>) {
        return policy_row::eddsa;
    } else if constexpr (std::is_same_v<Scheme, signing_schemes::eddsa_prehashed_t>) {
        return policy_row::eddsa_prehashed;
    } else if constexpr (std::is_same_v<Scheme, signing_schemes::schnorr_t>) {
        return policy_row::schnorr;
    } else if constexpr (is_recoverable_scheme_v<Scheme>) {
        return policy_row::recover;
    } else if constexpr (std::is_same_v<accepted, policy_list<verification_policies::low_s_only_t,
                                                              verification_policies::any_s_t>>) {
        return policy_row::ecdsa_p256;
    } else if constexpr (std::is_same_v<accepted,
                                        policy_list<verification_policies::low_s_only_t>>) {
        return policy_row::ecdsa_secp256k1;
    } else {
        return policy_row::none;
    }
}

/**
 * Whether `Policy` is a policy `Scheme` accepts on `Key`, and, when it is not, stops the build with
 * the message that names the policies the scheme accepts, one fixed text per row of design D9
 * (`policy_row_of`): every `verify`, `async_verify` and `recover`, member and free, asks it after
 * its scheme and before the signature, and goes on only when it is true. The failed requirement of
 * the static assertion, `policy_accepted_v<Policy, Scheme, Key>`, names the three types.
 *
 * @tparam Policy The policy's type, without its reference and qualifiers, or any type.
 * @tparam Scheme The scheme tag the call verifies or recovers under.
 * @tparam Key The public key's type, or `void` for `curves::secp256k1::recover`.
 * @return Whether the scheme accepts the policy on the key; false only in a build that stops.
 */
template <class Policy, class Scheme, class Key>
[[nodiscard]] constexpr bool check_policy() noexcept {
    constexpr policy_row row = policy_row_of<Scheme, Key>();
    if constexpr (row == policy_row::eddsa || row == policy_row::eddsa_prehashed) {
        static_assert(policy_accepted_v<Policy, Scheme, Key>,
                      "webcpp::crypto: verify: crypto::signing_schemes::eddsa and eddsa_prehashed "
                      "take crypto::verification_policies::canonical.");
    } else if constexpr (row == policy_row::schnorr) {
        static_assert(policy_accepted_v<Policy, Scheme, Key>,
                      "webcpp::crypto: verify: crypto::signing_schemes::schnorr takes "
                      "crypto::verification_policies::canonical.");
    } else if constexpr (row == policy_row::recover) {
        static_assert(policy_accepted_v<Policy, Scheme, Key>,
                      "webcpp::crypto: curves::secp256k1::recover takes "
                      "crypto::verification_policies::low_s_only.");
    } else if constexpr (row == policy_row::ecdsa_p256) {
        static_assert(
            policy_accepted_v<Policy, Scheme, Key>,
            "webcpp::crypto: verify: crypto::signing_schemes::ecdsa_sha256 on a P-256 key "
            "takes crypto::verification_policies::low_s_only or any_s.");
    } else if constexpr (row == policy_row::ecdsa_secp256k1) {
        static_assert(
            policy_accepted_v<Policy, Scheme, Key>,
            "webcpp::crypto: verify: crypto::signing_schemes::ecdsa_sha256 on a secp256k1 "
            "key takes crypto::verification_policies::low_s_only.");
    } else {
        static_assert(refused_v<Scheme>,
                      "webcpp::crypto: check_policy: no row of policies for this scheme and key; a "
                      "curve or a scheme that adds a verifier adds its row.");
    }
    return policy_accepted_v<Policy, Scheme, Key>;
}

/**
 * Stops the build: a `verify`, an `async_verify` or a `recover` of the arity before the policies,
 * with no policy after the scheme. The message names the policies of the scheme's row
 * (`policy_row_of`; design D9, one fixed text per case), or all three for a key no curve declares
 * a verifier for.
 *
 * @tparam Scheme The scheme tag given.
 * @tparam Key The public key's type, or `void` for `curves::secp256k1::recover`.
 */
template <class Scheme, class Key>
constexpr void refuse_missing_policy() noexcept {
    constexpr policy_row row = policy_row_of<Scheme, Key>();
    if constexpr (row == policy_row::eddsa) {
        static_assert(refused_v<Scheme>,
                      "webcpp::crypto: verify takes a verification policy after the scheme: "
                      "crypto::signing_schemes::eddsa takes "
                      "crypto::verification_policies::canonical.");
    } else if constexpr (row == policy_row::eddsa_prehashed) {
        static_assert(refused_v<Scheme>,
                      "webcpp::crypto: verify takes a verification policy after the scheme: "
                      "crypto::signing_schemes::eddsa_prehashed takes "
                      "crypto::verification_policies::canonical.");
    } else if constexpr (row == policy_row::schnorr) {
        static_assert(refused_v<Scheme>,
                      "webcpp::crypto: verify takes a verification policy after the scheme: "
                      "crypto::signing_schemes::schnorr takes "
                      "crypto::verification_policies::canonical.");
    } else if constexpr (row == policy_row::recover) {
        static_assert(refused_v<Scheme>,
                      "webcpp::crypto: recover takes a verification policy after the scheme: "
                      "curves::secp256k1::recover takes "
                      "crypto::verification_policies::low_s_only.");
    } else if constexpr (row == policy_row::ecdsa_p256) {
        static_assert(refused_v<Scheme>,
                      "webcpp::crypto: verify takes a verification policy after the scheme: "
                      "crypto::signing_schemes::ecdsa_sha256 on a P-256 key takes "
                      "crypto::verification_policies::low_s_only or any_s.");
    } else if constexpr (row == policy_row::ecdsa_secp256k1) {
        static_assert(refused_v<Scheme>,
                      "webcpp::crypto: verify takes a verification policy after the scheme: "
                      "crypto::signing_schemes::ecdsa_sha256 on a secp256k1 key takes "
                      "crypto::verification_policies::low_s_only.");
    } else {
        static_assert(refused_v<Scheme>,
                      "webcpp::crypto: verify takes a verification policy after the scheme: "
                      "crypto::verification_policies::low_s_only, any_s or canonical, as the "
                      "scheme accepts.");
    }
}

}  // namespace detail

/**
 * Whether the key pair `Keypair` signs `Input` with `Scheme`: when its curve has the scheme and
 * the input is a message, or a marker of the scheme's digest size on a backend that signs one
 * (for P-256, one with `capabilities::p256_ecdsa_signing`).
 *
 * @tparam Keypair A key pair's type.
 * @tparam Scheme A scheme tag.
 * @tparam Input The input's type: a message, or `prehashed<N>`.
 */
template <class Keypair, class Scheme, class Input>
concept can_sign =
    detail::signs_with_v<std::remove_cvref_t<Keypair>, Scheme> &&
    detail::input_valid_v<Scheme, std::remove_cvref_t<Input>,
                          typename detail::key_backend<std::remove_cvref_t<Keypair>>::type> &&
    (!detail::is_prehashed_v<std::remove_cvref_t<Input>> ||
     detail::signs_digest_v<std::remove_cvref_t<Keypair>, Scheme>);

/**
 * Whether `crypto::verify` checks a signature of the type `Signature` and of `Scheme` over `Input`
 * against `PublicKey` under `Policy`: when the key's curve has the scheme, the scheme accepts the
 * policy on that key (design D9), the signature is the type of the key's curve and scheme
 * (`curves::p256::ecdsa_signature` for a P-256 key, ...), and the input is a message, or a marker
 * of the scheme's digest size on a backend that verifies one (for P-256, one with
 * `capabilities::p256_ecdsa_verifying`).
 *
 * @tparam Scheme A scheme tag.
 * @tparam Policy A verification policy's type.
 * @tparam Signature The signature's type.
 * @tparam Input The input's type: a message, or `prehashed<N>`.
 * @tparam PublicKey A curve's public key type.
 */
template <class Scheme, class Policy, class Signature, class Input, class PublicKey>
concept can_verify =
    detail::verifies_with_v<std::remove_cvref_t<PublicKey>, Scheme> &&
    detail::policy_accepted_v<std::remove_cvref_t<Policy>, Scheme,
                              std::remove_cvref_t<PublicKey>> &&
    std::is_same_v<std::remove_cvref_t<Signature>,
                   detail::signature_of_t<std::remove_cvref_t<PublicKey>, Scheme>> &&
    detail::input_valid_v<Scheme, std::remove_cvref_t<Input>,
                          typename detail::key_backend<std::remove_cvref_t<PublicKey>>::type> &&
    (!detail::is_prehashed_v<std::remove_cvref_t<Input>> ||
     detail::verifies_digest_v<std::remove_cvref_t<PublicKey>, Scheme>);

/**
 * Stops the build: no curve verifies a signature of `Scheme` against this public key.
 *
 * Each curve declares `crypto::verify` for its own keys and schemes; this one is chosen only when
 * none of them is, and says which keys go with which scheme.
 *
 * @tparam Scheme A scheme tag.
 * @tparam Policy The policy's type.
 * @tparam Signature The signature's type.
 * @tparam Input The input's type.
 * @tparam PublicKey The public key's type.
 * @param signing_scheme The scheme.
 * @param verification_policy The policy.
 * @param signature_value The signature.
 * @param signing_input The message or the marker.
 * @param public_key The public key.
 * @return Never: the call does not compile.
 */
template <class Scheme, class Policy, class Signature, class Input, class PublicKey>
    requires(detail::is_scheme_v<Scheme> &&
             !detail::has_verifier_v<Scheme, std::remove_cvref_t<PublicKey>>)
[[nodiscard]] boost::system::result<void> verify(
    [[maybe_unused]] Scheme signing_scheme, [[maybe_unused]] Policy verification_policy,
    [[maybe_unused]] Signature const& signature_value, [[maybe_unused]] Input const& signing_input,
    [[maybe_unused]] PublicKey const& public_key) noexcept {
    static_assert(
        detail::refused_v<Scheme>,
        "webcpp::crypto: verify: this public key does not go with this scheme: "
        "crypto::signing_schemes::eddsa and crypto::signing_schemes::eddsa_prehashed take "
        "a curves::ed25519::public_key, crypto::signing_schemes::ecdsa_sha256 a "
        "curves::p256::basic_public_key or a curves::secp256k1::public_key, "
        "crypto::signing_schemes::schnorr a curves::secp256k1::public_key or a "
        "curves::secp256k1::xonly_public_key; a crypto::signing_schemes::ecdsa_sha256_recoverable "
        "or a crypto::signing_schemes::ecdsa_keccak256_recoverable signature gives its key to "
        "curves::secp256k1::recover.");
    return {};
}

/**
 * Stops the build: a `verify` of the arity before the verification policies, with no policy after
 * the scheme.
 *
 * It takes `verify(scheme, signature, input, public_key)` and, with the backend named first, as
 * every curve's verify takes it, `verify<Backend>(scheme, signature, input, public_key)`; the
 * message names the policies the scheme takes on the key (design D9).
 *
 * @tparam Named The backend, when the call names one first; nothing otherwise.
 * @tparam Scheme A scheme tag.
 * @tparam Signature The signature's type, which is no policy.
 * @tparam Input The input's type.
 * @tparam PublicKey The public key's type.
 * @param signing_scheme The scheme.
 * @param signature_value The signature.
 * @param signing_input The message or the marker.
 * @param public_key The public key.
 * @return Never: the call does not compile.
 */
template <class... Named, class Scheme, class Signature, class Input, class PublicKey>
    requires(sizeof...(Named) <= 1 && detail::is_scheme_v<Scheme> &&
             !detail::is_policy_v<Signature>)
[[nodiscard]] boost::system::result<void> verify(
    [[maybe_unused]] Scheme signing_scheme, [[maybe_unused]] Signature const& signature_value,
    [[maybe_unused]] Input const& signing_input,
    [[maybe_unused]] PublicKey const& public_key) noexcept {
    detail::refuse_missing_policy<Scheme, std::remove_cvref_t<PublicKey>>();
    return {};
}

}  // namespace webcpp::crypto

#endif  // WEBCPP_CRYPTO_SIGNING_HPP
