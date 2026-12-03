// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A server's secp256k1 key in files that OpenSSL also reads: its public key written as PEM SPKI
// with codecs::encode for a configuration file its clients read, uncompressed as OpenSSL and node
// write it, printed and read back with codecs::decode, and an SPKI stored compressed, as the
// library's former default wrote it, read back too; its x-only key, BIP340's 32 bytes, as a Nostr
// client publishes it; its key pair written as PEM PKCS#8 for the server's own key file, a secret
// result never printed, and read back. The secret is the fixed 0x11 repeated, so that the output
// is fixed: a real server draws its own.
//
// tag::program[]
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1/formats.hpp>
#include <webcpp/crypto/formats.hpp>

#include <array>
#include <cstdint>
#include <cstdio>

namespace crypto = webcpp::crypto;
namespace codecs = webcpp::codecs;
namespace formats = webcpp::crypto::formats;
namespace secp256k1 = webcpp::crypto::curves::secp256k1;

namespace {

// The public key as PEM SPKI, printed as the configuration file holds it, and read back from that
// text: the same key. A file written compressed reads back to it as well.
bool public_key_to_pem(secp256k1::public_key const& key) {
    auto const text = codecs::encode(formats::pem(formats::spki), key);
    if (!text) {
        return false;
    }
    std::printf("%.*s", static_cast<int>(text->view().size()), text->view().data());
    auto const back =
        codecs::decode<secp256k1::public_key>(formats::pem(formats::spki), text->view());
    auto const stored = key.encode(formats::pem(formats::spki(formats::compressed)));
    if (!stored) {
        return false;
    }
    auto const from_stored =
        secp256k1::public_key::decode(formats::pem(formats::spki), stored->view());
    return back && *back == key && from_stored && *from_stored == key;
}

// The x-only key, as a Nostr client publishes it, and read back into the typed x-only key.
bool xonly_key(secp256k1::public_key const& key) {
    auto const xonly = codecs::encode(formats::raw(formats::xonly), key);
    if (!xonly) {
        return false;
    }
    std::printf("x-only ");
    for (std::uint8_t const byte : xonly->view()) {
        std::printf("%02x", byte);
    }
    std::printf("\n");
    auto const back = codecs::decode<secp256k1::xonly_public_key>(formats::raw, xonly->view());
    return back && *back == key.xonly();
}

// The key pair as PEM PKCS#8, which holds the secret: the result is a secret text, which wipes
// itself, decoded in place. Read back, it is a key pair of the same public key.
bool key_pair_to_pem(secp256k1::keypair const& key_pair) {
    auto const text = key_pair.encode(formats::pem(formats::pkcs8));
    if (!text) {
        return false;
    }
    std::printf("PKCS#8: %zu bytes, %zu characters of PEM, kept secret\n",
                formats::max_encoded_size<formats::pkcs8_t, secp256k1::keypair>, text->size());
    auto const back = secp256k1::keypair::decode(formats::pem(formats::pkcs8), text->view());
    if (!back) {
        return false;
    }
    auto const back_key = back->public_key();
    auto const original_key = key_pair.public_key();
    return back_key && original_key && *back_key == *original_key;
}

}  // namespace

int main() {
    std::array<std::uint8_t, 32> secret_key{};
    secret_key.fill(0x11);
    auto const key_pair = codecs::decode<secp256k1::keypair>(formats::raw, secret_key);
    auto const key = key_pair ? key_pair->public_key() : key_pair.error();
    if (!key || !public_key_to_pem(*key) || !xonly_key(*key) || !key_pair_to_pem(*key_pair)) {
        std::printf("failed\n");
        return 1;
    }
    std::printf("read back: same key\n");
    return 0;
}

// end::program[]
