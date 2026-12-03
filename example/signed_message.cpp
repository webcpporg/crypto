// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// An author signs a message with a BIP340 Schnorr signature and a reader verifies it with the
// author's public key alone. No server vouches for the message: any change to the text breaks
// the signature, so peers can trust what they receive from untrusted relays. A Nostr event carries
// its author's key as the 32 bytes of its x coordinate (NIP-01): the reader makes the typed x-only
// key of them and verifies under it as well.
// tag::program[]
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1/formats.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/crypto/random_device.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/secure/erase_secret.hpp>

#include <boost/hash2/sha2.hpp>
#include <boost/system/result.hpp>

#include <array>
#include <cstdint>
#include <cstdio>
#include <string_view>

namespace crypto = webcpp::crypto;
namespace codecs = webcpp::codecs;
namespace secure = webcpp::secure;
namespace secp256k1 = webcpp::crypto::curves::secp256k1;

namespace {

// The message is hashed to a fixed-size id, and the id is what gets signed.
std::array<std::uint8_t, 32> id_of(std::string_view text) {
    boost::hash2::sha2_256 hash;
    hash.update(text.data(), text.size());
    auto const digest = hash.result();
    std::array<std::uint8_t, 32> id{};
    std::copy_n(digest.data(), id.size(), id.begin());
    return id;
}

// tag::keygen[]
boost::system::result<secp256k1::keypair> generate_key() {
    crypto::random_device device;
    std::array<std::uint8_t, 32> secret{};
    for (;;) {
        auto const filled = device.fill(secret);
        if (!filled) {
            return filled.error();
        }
        auto key = secp256k1::keypair::from_secret(secret);
        // Not every 32 bytes are a key (zero, or too large), which is astronomically rare:
        // draw again. Any other error is real.
        if (key || key.error() != crypto::error::invalid_secret_key) {
            // The key pair keeps its own copy, which it wipes; this one goes now.
            secure::erase_secret(secret);
            return key;
        }
    }
}

// end::keygen[]

}  // namespace

int main() {
    auto author = generate_key();
    if (!author) {
        return 1;
    }
    auto const public_key = author->public_key();
    if (!public_key) {
        return 1;
    }

    // tag::sign[]
    auto const id = id_of("meet at noon");
    // sign draws 32 fresh auxiliary bytes, which make the signature unpredictable and guard
    // against fault attacks (BIP340).
    auto const signature = author->sign(crypto::signing_schemes::schnorr, id);
    if (!signature) {
        return 1;
    }
    // end::sign[]

    // tag::verify[]
    // The reader needs only the message, the signature and the public key.
    if (!crypto::verify(crypto::signing_schemes::schnorr, crypto::verification_policies::canonical,
                        *signature, id_of("meet at noon"), *public_key)) {
        return 1;
    }
    std::printf("verified\n");
    auto const altered =
        crypto::verify(crypto::signing_schemes::schnorr, crypto::verification_policies::canonical,
                       *signature, id_of("meet at nine"), *public_key);
    if (altered || altered.error() != crypto::error::invalid_signature) {
        return 1;
    }
    std::printf("altered message refused: invalid_signature\n");

    // A Nostr event names its author by 32 bytes, the key's x alone: the reader makes the typed
    // x-only key of them, which checks that they are a point's x, and verifies under it.
    auto const published =
        codecs::encode(crypto::formats::raw(crypto::formats::xonly), *public_key);
    auto const event_key = published ? codecs::decode<secp256k1::xonly_public_key>(
                                           crypto::formats::raw, published->view())
                                     : published.error();
    if (!event_key || !event_key->verify(crypto::signing_schemes::schnorr,
                                         crypto::verification_policies::canonical, *signature,
                                         id_of("meet at noon"))) {
        return 1;
    }
    std::printf("verified with the event's 32-byte key\n");
    // end::verify[]
    return 0;
}

// end::program[]
