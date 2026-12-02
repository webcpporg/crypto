// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A wallet's key as text, as a domain library such as webcpp::bitcoin would write it, over
// webcpp::hash's Base58Check: the compressed WIF key of Bitcoin Core's key_io_valid.json
// (L5nJeqKmpHp4P7F8ZYyjwc5a7P4d8EabuGAzfGJk7yC1BJyzNaEd, whose key is ff778740...b843f8) read into
// a secret result and made into a secp256k1 key pair through formats::raw, written back from the
// key pair's formats::raw to the same text, and the key's pay-to-public-key-hash address, version
// byte 0 and the hash160 of the compressed public key, 18YrtUdbxosh7wha8nq7M1g6F64RyW8rLH, which
// Python's hashlib and a plain implementation of secp256k1's arithmetic give too.
//
// tag::program[]
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1/formats.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/hash/algorithms.hpp>
#include <webcpp/hash/base58_with_checksum.hpp>
#include <webcpp/secure/constant_time_equal.hpp>
#include <webcpp/secure/secret.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <span>
#include <string>
#include <string_view>

namespace codecs = webcpp::codecs;
namespace crypto = webcpp::crypto;
namespace formats = webcpp::crypto::formats;
namespace secp256k1 = webcpp::crypto::curves::secp256k1;

namespace {

// A mainnet secret key's version byte, and the flag that says its address hashes the compressed
// public key: a WIF payload is the version, the 32 bytes of the key, then the flag.
constexpr std::uint8_t wif_version = 0x80;
constexpr std::uint8_t compressed_flag = 0x01;
constexpr std::size_t wif_payload_size = 34;

void print_hex(char const* label, std::span<std::uint8_t const> bytes) {
    std::printf("%s ", label);
    for (std::uint8_t const byte : bytes) {
        std::printf("%02x", byte);
    }
    std::printf("\n");
}

// tag::read[]
// A WIF key read into codecs' secret result, which holds it in place, with no heap, and wipes it
// when it goes; its version and flag checked; its 32 bytes made into a key pair.
boost::system::result<secp256k1::keypair> read_wif(std::string_view wif) {
    auto const payload =
        codecs::decode<codecs::secret_bytes<100>>(webcpp::hash::formats::base58_with_checksum, wif);
    if (!payload) {
        return payload.error();
    }
    auto const bytes = payload->view();
    if (bytes.size() != wif_payload_size || bytes.front() != wif_version ||
        bytes.back() != compressed_flag) {
        return crypto::error::invalid_encoding;
    }
    return crypto::decode<secp256k1::keypair>(formats::raw, bytes.subspan(1, 32));
}

// end::read[]

// tag::write[]
// The key pair written as WIF: its formats::raw is a secret result, the payload a secure::secret,
// and the text the secret result of a secret operation; each is wiped when it goes. The text is
// compared with the one read, and never printed.
bool writes_back(secp256k1::keypair const& key_pair, std::string_view wif) {
    auto const secret_key = key_pair.encode(formats::raw);
    if (!secret_key) {
        return false;
    }
    webcpp::secure::secret<wif_payload_size> payload;
    auto const writable = payload.writable();
    writable.front() = wif_version;
    std::ranges::copy(secret_key->view(), writable.begin() + 1);
    writable.back() = compressed_flag;
    auto const text = codecs::encode(webcpp::hash::formats::base58_with_checksum, payload);
    // The text holds the secret: compared in constant time, as every buffer of the key is held.
    return text && webcpp::secure::constant_time_equal(text->view(), wif);
}

// end::write[]

// tag::address[]
// The address: version byte 0, then the hash160 of the compressed public key, SHA-256 then
// RIPEMD-160 (webcpp::hash's), written with the checksum.
bool print_address(secp256k1::public_key const& key) {
    auto const point = crypto::encode(formats::raw(formats::compressed), key);
    if (!point) {
        return false;
    }
    print_hex("public key", point->view());
    webcpp::hash::sha2_256 first;
    first.update(point->view().data(), point->view().size());
    auto const inner = first.result();
    webcpp::hash::ripemd_160 second;
    second.update(inner.data(), inner.size());
    auto const hash160 = second.result();
    std::array<std::uint8_t, 21> payload{};
    std::ranges::copy(hash160, payload.begin() + 1);
    auto const address = codecs::encode(webcpp::hash::formats::base58_with_checksum, payload);
    if (!address) {
        return false;
    }
    std::printf("address %.*s\n", static_cast<int>(address->view().size()), address->view().data());
    return address->view() == std::string_view{"18YrtUdbxosh7wha8nq7M1g6F64RyW8rLH"};
}

// end::address[]

}  // namespace

int main() {
    std::string_view const wif = "L5nJeqKmpHp4P7F8ZYyjwc5a7P4d8EabuGAzfGJk7yC1BJyzNaEd";
    auto const key_pair = read_wif(wif);
    auto const key = key_pair ? key_pair->public_key() : key_pair.error();
    if (!key || !print_address(*key)) {
        std::printf("failed\n");
        return 1;
    }
    std::printf("written back: %s\n", writes_back(*key_pair, wif) ? "the same text" : "another");

    // One character changed is a mistyped key, refused by the checksum, never another key.
    std::array<char, 52> typo{};
    std::ranges::copy(wif, typo.begin());
    typo[10] = typo[10] == '2' ? '3' : '2';
    auto const refused = read_wif(std::string_view(typo.data(), typo.size()));
    std::string const verdict = refused ? std::string("accepted") : refused.error().message();
    std::printf("a typo: %s\n", verdict.c_str());
    return refused || refused.error() != codecs::error::checksum_mismatch ? 1 : 0;
}

// end::program[]
