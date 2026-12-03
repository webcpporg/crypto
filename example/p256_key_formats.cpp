// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// RFC 6979's P-256 key in the files other programs read: its public key written as PEM SPKI with
// codecs::encode, the text OpenSSL reads and whose DER a WebCrypto peer's importKey("spki") reads,
// printed and read back with codecs::decode; its compressed point, 33 bytes, printed and read back
// with formats::raw, which takes either point; its key pair written as PEM PKCS#8 for the program's
// own key file, a secret result never printed, and read back. The key is RFC 6979's published one,
// so that the output is fixed: a real program draws its own.
//
// tag::program[]
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/p256/formats.hpp>
#include <webcpp/crypto/formats.hpp>

#include <array>
#include <cstdint>
#include <cstdio>

namespace crypto = webcpp::crypto;
namespace codecs = webcpp::codecs;
namespace formats = webcpp::crypto::formats;
namespace p256 = webcpp::crypto::curves::p256;

namespace {

// The public key as PEM SPKI, printed as a configuration file holds it, and read back from that
// text: the same point.
bool public_key_to_pem(p256::public_key const& key) {
    auto const text = codecs::encode(formats::pem(formats::spki), key);
    if (!text) {
        return false;
    }
    std::printf("%.*s", static_cast<int>(text->view().size()), text->view().data());
    auto const back = codecs::decode<p256::public_key>(formats::pem(formats::spki), text->view());
    return back && *back == key;
}

// The compressed point, 02 or 03 by y's parity then x, as a peer may send it: raw reads it back,
// its y computed on BearSSL.
bool compressed_point(p256::public_key const& key) {
    auto const compressed = key.encode(formats::raw(formats::compressed));
    if (!compressed) {
        return false;
    }
    std::printf("compressed ");
    for (std::uint8_t const byte : compressed->view()) {
        std::printf("%02x", byte);
    }
    std::printf("\n");
    auto const back = p256::public_key::decode(formats::raw, compressed->view());
    return back && *back == key;
}

// The key pair as PEM PKCS#8, which holds the scalar: the result is a secret text, which wipes
// itself, decoded in place. Read back, it is a key pair of the same public key.
bool key_pair_to_pem(p256::keypair const& key_pair) {
    auto const text = key_pair.encode(formats::pem(formats::pkcs8));
    if (!text) {
        return false;
    }
    std::printf("PKCS#8: %zu bytes, %zu characters of PEM, kept secret\n",
                formats::max_encoded_size<formats::pkcs8_t, p256::keypair>, text->size());
    auto const back = p256::keypair::decode(formats::pem(formats::pkcs8), text->view());
    if (!back) {
        return false;
    }
    auto const back_key = back->public_key();
    auto const original_key = key_pair.public_key();
    return back_key && original_key && *back_key == *original_key;
}

}  // namespace

int main() {
    // RFC 6979 section A.2.5's key: a published scalar, never a real key.
    std::array<std::uint8_t, 32> const scalar{
        0xc9, 0xaf, 0xa9, 0xd8, 0x45, 0xba, 0x75, 0x16, 0x6b, 0x5c, 0x21,
        0x57, 0x67, 0xb1, 0xd6, 0x93, 0x4e, 0x50, 0xc3, 0xdb, 0x36, 0xe8,
        0x9b, 0x12, 0x7b, 0x8a, 0x62, 0x2b, 0x12, 0x0f, 0x67, 0x21,
    };
    auto const key_pair = codecs::decode<p256::keypair>(formats::raw, scalar);
    auto const key = key_pair ? key_pair->public_key() : key_pair.error();
    if (!key || !public_key_to_pem(*key) || !compressed_point(*key) ||
        !key_pair_to_pem(*key_pair)) {
        std::printf("failed\n");
        return 1;
    }
    std::printf("read back: same key\n");
    return 0;
}

// end::program[]
