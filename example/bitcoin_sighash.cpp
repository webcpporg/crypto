// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Signs a Bitcoin legacy or segwit v0 input's sighash: SHA-256d of the transaction's
// serialization, computed by the program with webcpp::hash, signed as a digest with ECDSA over
// SHA-256, verified, and written as strict DER for the witness. Crypto computes no sighash: the
// serialization and its hash are the protocol's, a domain library's work; the sighash is the
// SHA-256 of a SHA-256, so the second hash is the scheme's own and the digest is honest under
// crypto::signing_schemes::ecdsa_sha256. A taproot sighash, BIP341's tagged hash, is the message of
// crypto::signing_schemes::schnorr instead (musig_taproot.cpp, taproot_tweak.cpp).
// tag::program[]
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1/formats.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/hash/algorithms.hpp>
#include <webcpp/secure/erase_secret.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <span>
#include <string_view>

namespace crypto = webcpp::crypto;
namespace secure = webcpp::secure;
namespace secp256k1 = webcpp::crypto::curves::secp256k1;

namespace {

// Prints bytes in hex after a name, 32 bytes (64 digits) to a line, the lines after the first
// indented under the first, so that a long value stays readable on a narrow page.
void print_hex(char const* name, std::span<std::uint8_t const> bytes) {
    int const indent = std::printf("%s ", name);
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        if (i != 0 && i % 32 == 0) {
            std::printf("\n%*s", indent, "");
        }
        std::printf("%02x", bytes[i]);
    }
    std::printf("\n");
}

}  // namespace

int main() {
    // A fixed secret keeps the output the same on every run: ECDSA here is deterministic
    // (RFC 6979), so the same key and sighash always give the same signature.
    std::array<std::uint8_t, 32> secret{};
    secret.fill(0x11);
    auto key = secp256k1::keypair::from_secret(secret);
    secure::erase_secret(secret);
    if (!key) {
        return 1;
    }
    auto const public_key = key->public_key();
    if (!public_key) {
        return 1;
    }

    // tag::sighash[]
    // The program's work, not crypto's: the serialization a domain library writes (BIP143's for
    // segwit v0), stood for here by a fixed preimage, and its SHA-256d.
    std::string_view const preimage = "example transaction serialization";
    webcpp::hash::sha2_256 first;
    first.update(preimage.data(), preimage.size());
    auto const once = first.result();
    webcpp::hash::sha2_256 second;
    second.update(once.data(), once.size());
    auto const sighash = second.result();
    print_hex("sighash", std::span<std::uint8_t const>(sighash.data(), sighash.size()));

    // tag::sign[]
    // The sighash is a SHA-256 digest: marked as one, ECDSA over SHA-256 signs it as given.
    auto const signature = key->sign(crypto::signing_schemes::ecdsa_sha256,
                                     crypto::signing_schemes::prehashed{sighash});
    if (!signature || !crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                                      crypto::verification_policies::low_s_only, *signature,
                                      crypto::signing_schemes::prehashed{sighash}, *public_key)) {
        return 1;
    }
    // end::sign[]
    // Its strict DER, as a script carries it: the signature's member of codecs::encode.
    auto const der = signature->encode(crypto::formats::der);
    if (!der) {
        return 1;
    }
    print_hex("der    ", der->view());
    // end::sighash[]
    std::printf("verified, low S: %s\n", signature->is_low_s() ? "yes" : "no");
    return 0;
}

// end::program[]
