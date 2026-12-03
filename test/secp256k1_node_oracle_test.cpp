// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// node's crypto module as an outside oracle of secp256k1's formats, on Emscripten under node
// (WebCrypto has no secp256k1, so node's own module is the oracle the spec names). From a printed
// seed, 64 key pairs, each made by codecs::decode of 32 random bytes in formats::raw:
//
// - node's createPrivateKey imports codecs::encode(formats::pkcs8, ...)'s bytes, and its export
//   as "pkcs8" equals them, byte for byte; createPublicKey of that private key exports as "spki"
//   the bytes codecs::encode(formats::spki, ...) gives, the uncompressed point, secp256k1's
//   default (design R1). Two checks.
// - node's createPublicKey imports the SPKI in each point form, uncompressed and compressed, and
//   exports it unchanged; codecs::decode reads node's exports back to the same key pair and key.
//   One check.
//
// n counts the checks that agree, 3 per key pair, 192 in all. The program prints
// `oracle ok <n>` and passes when n is 192. Each node call is an EM_JS function, synchronous (no
// JSPI), which returns its bytes through the heap.

#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1/formats.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/test/exit_status.hpp>

#include <boost/core/lightweight_test.hpp>

#include <emscripten/em_js.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <random>
#include <span>
#include <utility>
#include <vector>

namespace {

namespace crypto = webcpp::crypto;
namespace codecs = webcpp::codecs;
namespace formats = webcpp::crypto::formats;
namespace secp = webcpp::crypto::curves::secp256k1;

using bytes = std::vector<std::uint8_t>;

// The key pairs' seed, which makes a failure reproducible.
constexpr std::uint64_t seed = 0x736563703235366bULL;

// node's crypto module: a PKCS#8 or an SPKI imported and exported again as DER, and the SPKI of
// a PKCS#8's public key. Each writes the bytes to `output` and returns their count, or -1 when
// node refused (the message goes to the console).
// clang-format off
EM_JS(int, node_pkcs8, (const std::uint8_t* input, std::size_t input_size, std::uint8_t* output), {
    try {
        const crypto = process.getBuiltinModule('node:crypto');
        const der = HEAPU8.slice(input, input + input_size);
        const key = crypto.createPrivateKey({key: der, format: 'der', type: 'pkcs8'});
        const back = new Uint8Array(key.export({format: 'der', type: 'pkcs8'}));
        HEAPU8.set(back, output);
        return back.length;
    } catch (e) {
        console.error("node pkcs8: " + e);
        return -1;
    }
});

EM_JS(int, node_spki, (const std::uint8_t* input, std::size_t input_size, std::uint8_t* output), {
    try {
        const crypto = process.getBuiltinModule('node:crypto');
        const der = HEAPU8.slice(input, input + input_size);
        const key = crypto.createPublicKey({key: der, format: 'der', type: 'spki'});
        const back = new Uint8Array(key.export({format: 'der', type: 'spki'}));
        HEAPU8.set(back, output);
        return back.length;
    } catch (e) {
        console.error("node spki: " + e);
        return -1;
    }
});

EM_JS(int, node_public_of, (const std::uint8_t* input, std::size_t input_size,
                            std::uint8_t* output), {
    try {
        const crypto = process.getBuiltinModule('node:crypto');
        const der = HEAPU8.slice(input, input + input_size);
        const key = crypto.createPrivateKey({key: der, format: 'der', type: 'pkcs8'});
        const back = new Uint8Array(
            crypto.createPublicKey(key).export({format: 'der', type: 'spki'}));
        HEAPU8.set(back, output);
        return back.length;
    } catch (e) {
        console.error("node public key: " + e);
        return -1;
    }
});
// clang-format on

// The bytes node gives back for `input` through `call`, or none when it refused.
template <class Call>
bytes through_node(Call call, std::span<std::uint8_t const> input) {
    std::array<std::uint8_t, 256> out{};
    int const size = call(input.data(), input.size(), out.data());
    if (!BOOST_TEST(size > 0)) {
        return {};
    }
    return {out.begin(), out.begin() + size};
}

// The bytes of an encoding.
template <class Encoding>
bytes bytes_of(Encoding const& encoding) {
    if (!BOOST_TEST(encoding.has_value())) {
        return {};
    }
    return {encoding->view().begin(), encoding->view().end()};
}

// A key pair from 32 random bytes: bytes from_secret refuses are drawn again.
secp::keypair draw(std::mt19937_64& generator) {
    for (;;) {
        std::array<std::uint8_t, 32> secret{};
        for (auto& octet : secret) {
            octet = static_cast<std::uint8_t>(generator());
        }
        auto made = codecs::decode<secp::keypair>(formats::raw, secret);
        if (made) {
            return std::move(*made);
        }
    }
}

// One key pair: the three checks, the number that agree.
std::size_t agreed_on(secp::keypair const& pair) {
    auto const key = pair.public_key();
    if (!BOOST_TEST(key.has_value())) {
        return 0;
    }
    auto const pkcs8 = bytes_of(codecs::encode(formats::pkcs8, pair));
    auto const spki = bytes_of(codecs::encode(formats::spki, *key));
    auto const compressed_spki = bytes_of(codecs::encode(formats::spki(formats::compressed), *key));
    std::size_t agreed = 0;

    auto const node_private = through_node(node_pkcs8, pkcs8);
    agreed += BOOST_TEST(node_private == pkcs8) ? 1 : 0;
    auto const node_public = through_node(node_public_of, pkcs8);
    agreed += BOOST_TEST(node_public == spki) ? 1 : 0;

    auto const node_spki_bytes = through_node(node_spki, spki);
    auto const node_compressed = through_node(node_spki, compressed_spki);
    auto const pair_back = codecs::decode<secp::keypair>(formats::pkcs8, node_private);
    auto const key_back = codecs::decode<secp::public_key>(formats::spki, node_spki_bytes);
    auto const compressed_back = codecs::decode<secp::public_key>(formats::spki, node_compressed);
    bool const read_back = node_spki_bytes == spki && node_compressed == compressed_spki &&
                           pair_back.has_value() && pair_back->public_key().has_value() &&
                           *pair_back->public_key() == *key && key_back.has_value() &&
                           *key_back == *key && compressed_back.has_value() &&
                           *compressed_back == *key;
    agreed += BOOST_TEST(read_back) ? 1 : 0;
    return agreed;
}

}  // namespace

int main() {
    std::printf("secp256k1 node oracle: seed %llu\n", static_cast<unsigned long long>(seed));
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp): reproducible
    std::mt19937_64 generator(seed);
    std::size_t agreed = 0;
    for (int round = 0; round < 64; ++round) {
        agreed += agreed_on(draw(generator));
    }
    std::printf("oracle ok %zu\n", agreed);
    BOOST_TEST_EQ(agreed, 192U);
    return webcpp::test::exit_status(boost::report_errors());
}
