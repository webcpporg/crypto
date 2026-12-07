// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The throughput page (the foundation's task 4.4; the lane browser, Chromium and Firefox): each
// operation of each algorithm of the browser's backend, on the browser and on the native backends
// compiled to WebAssembly in the same page (libsodium, BearSSL), in operations per second, printed
// as a Markdown table, one row per operation and backend, which run.mjs writes to a file for the
// guide. Measured, never judged: no row passes or fails by its number. The synchronous forms are
// timed, each operation repeated until a quarter of a second has passed. Built in release alone:
// a debug build stops (published measurements are release builds').

#ifndef NDEBUG
#error "browser_throughput measures release builds alone: build it with variant=release"
#endif

#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/ciphers/aes.hpp>
#include <webcpp/crypto/ciphers/gcm.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/test/exit_status.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <vector>

namespace {

namespace crypto = webcpp::crypto;
namespace ed25519 = crypto::curves::ed25519;
namespace p256 = crypto::curves::p256;
namespace x25519 = crypto::curves::x25519;
using crypto::backends::bearssl;
using crypto::backends::browser;
using crypto::backends::sodium;

/** What the page measured: the rows printed, and whether every operation succeeded. */
struct measured {
    int rows = 0;
    bool every_operation_succeeded = true;
};

/** Times `operation` until a quarter of a second has passed and prints its row. */
template <class Operation>
void row(measured& page, char const* algorithm, char const* operation_name, char const* backend,
         Operation operation) {
    using clock = std::chrono::steady_clock;
    auto const start = clock::now();
    auto const until = start + std::chrono::milliseconds(250);
    long count = 0;
    do {
        if (!operation()) {
            page.every_operation_succeeded = false;
            std::printf("browser throughput: %s %s on %s failed\n", algorithm, operation_name,
                        backend);
            return;
        }
        ++count;
    } while (clock::now() < until);
    double const seconds = std::chrono::duration<double>(clock::now() - start).count();
    std::printf("| %s | %s | %s | %.0f |\n", algorithm, operation_name, backend,
                static_cast<double>(count) / seconds);
    ++page.rows;
}

/** AES-256-GCM's seal of 16 KiB on `Backend`. */
template <class Backend>
void gcm_rows(measured& page, char const* backend) {
    std::array<std::uint8_t, 32> key{};
    key.fill(0x42);
    auto cipher = crypto::ciphers::gcm<crypto::ciphers::aes256<Backend>>::from_key(key);
    std::vector<std::uint8_t> data(16 * 1024, 0x61);
    std::array<std::uint8_t, 12> const nonce{1};
    row(page, "AES-256-GCM", "seal 16 KiB", backend,
        [&] { return cipher && cipher->seal(nonce, {}, data).has_value(); });
}

/** Ed25519's sign and verify of 64 bytes on `Backend`. */
template <class Backend>
void ed25519_rows(measured& page, char const* backend) {
    std::array<std::uint8_t, 32> seed{};
    seed.fill(7);
    std::array<std::uint8_t, 64> const message{};
    auto const key_pair = ed25519::basic_keypair<Backend>::from_secret(seed);
    auto const public_key = key_pair ? key_pair->public_key() : key_pair.error();
    auto const signature =
        key_pair ? key_pair->sign(crypto::signing_schemes::eddsa, message) : key_pair.error();
    row(page, "Ed25519", "sign 64 bytes", backend, [&] {
        return key_pair && key_pair->sign(crypto::signing_schemes::eddsa, message).has_value();
    });
    row(page, "Ed25519", "verify 64 bytes", backend, [&] {
        return public_key && signature &&
               crypto::verify<Backend>(crypto::signing_schemes::eddsa,
                                       crypto::verification_policies::canonical, *signature,
                                       message, *public_key)
                   .has_value();
    });
}

/** X25519's agreement on `Backend`. */
template <class Backend>
void x25519_rows(measured& page, char const* backend) {
    std::array<std::uint8_t, 32> secret{};
    secret.fill(9);
    std::array<std::uint8_t, 32> peer_secret{};
    peer_secret.fill(11);
    auto const key_pair = x25519::basic_keypair<Backend>::from_secret(secret);
    auto const peer = x25519::basic_keypair<sodium>::from_secret(peer_secret);
    auto const peer_key = peer ? peer->public_key() : peer.error();
    row(page, "X25519", "agree", backend,
        [&] { return key_pair && peer_key && key_pair->agree(*peer_key).has_value(); });
}

/** P-256's ECDSA sign and verify of 64 bytes and ECDH on `Backend`. */
template <class Backend>
void p256_rows(measured& page, char const* backend) {
    std::array<std::uint8_t, 32> scalar{};
    scalar.fill(5);
    std::array<std::uint8_t, 32> peer_scalar{};
    peer_scalar.fill(6);
    std::array<std::uint8_t, 64> const message{};
    auto const key_pair = p256::basic_keypair<Backend>::from_secret(scalar);
    auto const public_key = key_pair ? key_pair->public_key() : key_pair.error();
    auto const signature = key_pair ? key_pair->sign(crypto::signing_schemes::ecdsa_sha256, message)
                                    : key_pair.error();
    auto const peer = p256::basic_keypair<Backend>::from_secret(peer_scalar);
    auto const peer_key = peer ? peer->public_key() : peer.error();
    row(page, "P-256", "ECDSA sign 64 bytes", backend, [&] {
        return key_pair &&
               key_pair->sign(crypto::signing_schemes::ecdsa_sha256, message).has_value();
    });
    row(page, "P-256", "ECDSA verify 64 bytes", backend, [&] {
        return public_key && signature &&
               crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                              crypto::verification_policies::low_s_only, *signature, message,
                              *public_key)
                   .has_value();
    });
    row(page, "P-256", "ECDH", backend,
        [&] { return key_pair && peer_key && key_pair->agree(*peer_key).has_value(); });
}

}  // namespace

int main() {
    measured page;
    std::printf("| Algorithm | Operation | Backend | Operations per second |\n");
    std::printf("| --- | --- | --- | --- |\n");
    gcm_rows<browser>(page, "the browser's WebCrypto");
    gcm_rows<bearssl>(page, "BearSSL, WebAssembly");
    ed25519_rows<browser>(page, "the browser's WebCrypto");
    ed25519_rows<sodium>(page, "libsodium, WebAssembly");
    x25519_rows<browser>(page, "the browser's WebCrypto");
    x25519_rows<sodium>(page, "libsodium, WebAssembly");
    p256_rows<browser>(page, "the browser's WebCrypto");
    p256_rows<bearssl>(page, "BearSSL, WebAssembly");
    // Every row the program measures: one per operation and backend.
    constexpr int expected_rows = 2 * (1 + 2 + 1 + 3);
    bool const complete = page.every_operation_succeeded && page.rows == expected_rows;
    if (complete) {
        std::printf("browser throughput: ok\n");
    }
    return webcpp::test::exit_status(complete ? 0 : 1);
}
