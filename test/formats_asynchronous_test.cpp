// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The private formats on a backend whose key pairs live in WebCrypto (design D7): on every curve
// whose key pair takes an asynchronous backend, Ed25519, X25519 and P-256 (secp256k1's key pair has
// none, ruling F26), a key pair of the stand-in backend (support/asynchronous_stand_in.hpp) has
// no raw, no pkcs8 and no pem(pkcs8) value codec, codecs' own concepts saying so, and crypto's
// check refuses each with the reason that names WebCrypto's exportKey; its public key keeps raw,
// spki and pem(spki), as on a synchronous backend. The messages are the message tests
// pkcs8_on_asynchronous_ed25519, raw_on_asynchronous_x25519 and pkcs8_on_asynchronous_p256.
// Everything here is checked at compile time: no key pair of the stand-in is made.

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/ed25519/formats.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/p256/formats.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/curves/x25519/formats.hpp>
#include <webcpp/crypto/formats.hpp>

#include "support/asynchronous_stand_in.hpp"

namespace {

namespace codecs = webcpp::codecs;
namespace crypto = webcpp::crypto;
namespace detail = crypto::detail;
namespace formats = crypto::formats;

using pem_pkcs8_t = formats::pem_t<formats::pkcs8_t>;
using pem_spki_t = formats::pem_t<formats::spki_t<>>;

/** Whether crypto refuses `Format` on `Value` for the reason D7 names, encoding and decoding. */
template <class Format, class Value>
constexpr bool refused_as_private_on_asynchronous() noexcept {
    return detail::refusal_reason_v<Format, Value> ==
               detail::refusal_reason::private_on_asynchronous &&
           !detail::pair_accepted<false, Format, Value>() &&
           !detail::pair_accepted<true, Format, Value>();
}

/**
 * The checks of one curve's key pair on the stand-in: codecs has none of the private formats for
 * it, crypto refuses each with D7's reason, and its public key has every public format.
 *
 * @tparam Keypair The key pair, on the stand-in backend.
 */
template <class Keypair>
constexpr bool private_formats_refused() noexcept {
    using public_key = Keypair::public_key_type;
    static_assert(detail::asynchronous_backend_v<typename Keypair::backend_type>);
    static_assert(!codecs::encodable<Keypair, formats::raw_t<>>);
    static_assert(!codecs::encodable<Keypair, formats::pkcs8_t>);
    static_assert(!codecs::encodable<Keypair, pem_pkcs8_t>);
    static_assert(!codecs::decodable<Keypair, formats::raw_t<>>);
    static_assert(!codecs::decodable<Keypair, formats::pkcs8_t>);
    static_assert(!codecs::decodable<Keypair, pem_pkcs8_t>);
    static_assert(refused_as_private_on_asynchronous<formats::raw_t<>, Keypair>());
    static_assert(refused_as_private_on_asynchronous<formats::pkcs8_t, Keypair>());
    static_assert(refused_as_private_on_asynchronous<pem_pkcs8_t, Keypair>());
    static_assert(codecs::encodable<public_key, formats::raw_t<>>);
    static_assert(codecs::encodable<public_key, formats::spki_t<>>);
    static_assert(codecs::encodable<public_key, pem_spki_t>);
    static_assert(codecs::decodable<public_key, formats::spki_t<>>);
    static_assert(detail::pair_accepted<false, formats::spki_t<>, public_key>());
    static_assert(detail::pair_accepted<true, formats::spki_t<>, public_key>());
    static_assert(detail::pair_accepted<false, pem_spki_t, public_key>());
    static_assert(detail::pair_accepted<true, pem_spki_t, public_key>());
    return true;
}

static_assert(
    private_formats_refused<crypto::curves::ed25519::basic_keypair<stand_in_async_backend>>());
static_assert(
    private_formats_refused<crypto::curves::x25519::basic_keypair<stand_in_async_backend>>());
static_assert(
    private_formats_refused<crypto::curves::p256::basic_keypair<stand_in_async_backend>>());

}  // namespace

int main() {
    return 0;
}
