// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The audio worklet (the foundation's task 4.4; the lane browser): run inside an
// AudioWorkletGlobalScope, which has no WebCrypto, every form of each algorithm of the browser's
// backend reports not_supported as a value: the synchronous and the asynchronous forms of
// from_key for AES-128, AES-192 and AES-256-GCM, of from_secret and generate for Ed25519, X25519
// and P-256, of verify on decoded public keys for Ed25519 (crypto::verify) and P-256
// (basic_public_key<browser>::verify), and random_device's fill, its output zeroed, with no crash,
// no hang and no exception
// escaping into the WebAssembly. run.mjs loads it into Chromium's audio worklet through
// page_worklet.html, and the program prints "browser worklet: ok".

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/ciphers/aes.hpp>
#include <webcpp/crypto/ciphers/gcm.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/random_device.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/test/exit_status.hpp>

#include <webcpp/asio/io_context.hpp>

#include <boost/system/errc.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <utility>

namespace {

namespace asio = webcpp::asio;
namespace crypto = webcpp::crypto;
using crypto::backends::browser;

/** Checks that `code`, a form's error, is not_supported, and prints it; counts a failure. */
void not_supported(int& failures, char const* form, boost::system::error_code code) {
    bool const right = code == make_error_code(boost::system::errc::not_supported);
    std::printf("%s: %s\n", form, code.message().c_str());
    if (!right) {
        ++failures;
        std::printf("browser worklet: %s gave %s, not not_supported\n", form,
                    code.message().c_str());
    }
}

/** A synchronous form's result: its error, or none for a value. */
template <class Result>
boost::system::error_code error_of(Result const& made) {
    return made ? boost::system::error_code{} : made.error();
}

/** An asynchronous form's completion: its error, the loop run until it came. */
template <class Value, class Start>
boost::system::error_code completed(int& failures, asio::io_context& context, Start start) {
    boost::system::error_code seen = make_error_code(boost::system::errc::operation_in_progress);
    int calls = 0;
    start(context.get_executor(), [&seen, &calls](boost::system::error_code code, Value) {
        seen = code;
        ++calls;
    });
    context.restart();
    context.run();  // lint-run: the program's event loop, until the completion
    if (calls != 1) {
        ++failures;
        std::printf("browser worklet: a completion came %d times\n", calls);
    }
    return seen;
}

/** AES-GCM of one key size: from_key, in both forms. */
template <std::size_t KeySize, class Cipher>
void cipher_forms(int& failures, asio::io_context& context) {
    std::array<std::uint8_t, KeySize> const key{};
    std::array<char, 96> form{};
    static_cast<void>(std::snprintf(form.data(), form.size(), "AES-%zu-GCM from_key", KeySize * 8));
    not_supported(failures, form.data(), error_of(Cipher::from_key(key)));
    static_cast<void>(
        std::snprintf(form.data(), form.size(), "AES-%zu-GCM async_from_key", KeySize * 8));
    not_supported(failures, form.data(),
                  completed<Cipher>(failures, context, [&key](auto const& executor, auto handler) {
                      crypto::async_from_key<Cipher>(executor, key, std::move(handler));
                  }));
}

/** random_device's fill: not_supported, the output zeroed. */
void fill_form(int& failures) {
    std::array<std::uint8_t, 64> buffer{};
    buffer.fill(0xa5);
    auto const filled = crypto::random_device{}.fill(buffer);
    not_supported(failures, "random_device fill", error_of(filled));
    if (!std::ranges::all_of(buffer, [](std::uint8_t byte) { return byte == 0; })) {
        ++failures;
        std::printf("browser worklet: random_device fill left its output unzeroed\n");
    }
}

/** A key pair family's from_secret and generate, in both forms. */
template <class Keypair>
void key_pair_forms(int& failures, asio::io_context& context, char const* family) {
    std::array<std::uint8_t, 32> secret{};
    secret.fill(3);
    std::array<char, 96> form{};
    static_cast<void>(std::snprintf(form.data(), form.size(), "%s from_secret", family));
    not_supported(failures, form.data(), error_of(Keypair::from_secret(secret)));
    static_cast<void>(std::snprintf(form.data(), form.size(), "%s generate", family));
    not_supported(failures, form.data(), error_of(Keypair::generate()));
    static_cast<void>(std::snprintf(form.data(), form.size(), "%s async_from_secret", family));
    not_supported(
        failures, form.data(),
        completed<Keypair>(failures, context, [&secret](auto const& executor, auto handler) {
            crypto::async_from_secret<Keypair>(executor, secret, std::move(handler));
        }));
    static_cast<void>(std::snprintf(form.data(), form.size(), "%s async_generate", family));
    not_supported(failures, form.data(),
                  completed<Keypair>(failures, context, [](auto const& executor, auto handler) {
                      crypto::async_generate<Keypair>(executor, std::move(handler));
                  }));
}

/** Bytes of a hex text. */
template <std::size_t Size>
std::array<std::uint8_t, Size> from_hex(char const* text) {
    std::array<std::uint8_t, Size> bytes{};
    auto const nibble = [](char digit) {
        return static_cast<unsigned>(digit <= '9' ? digit - '0' : digit - 'a' + 10);
    };
    for (std::size_t index = 0; index < Size; ++index) {
        bytes[index] = static_cast<std::uint8_t>((nibble(text[(2 * index)]) << 4U) |
                                                 nibble(text[(2 * index) + 1]));
    }
    return bytes;
}

/**
 Verification on decoded public keys, which needs no key pair (final review B, m9): Ed25519's
 crypto::verify on RFC 8032's first case and P-256's basic_public_key<browser>::verify on RFC
 6979's key, each in both forms; their inputs pass the checks before WebCrypto (canonical, the
 policy), so each gives not_supported.
*/
void verify_forms(int& failures, asio::io_context& context) {
    namespace ed25519 = crypto::curves::ed25519;
    namespace p256 = crypto::curves::p256;
    auto const eddsa = crypto::signing_schemes::eddsa;
    auto const canonical = crypto::verification_policies::canonical;
    auto const ed_key = ed25519::public_key::from_bytes(
        from_hex<32>("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"));
    auto const ed_signature = ed25519::signature::from_bytes(from_hex<64>(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e3970"
        "1cf9b46bd25bf5f0595bbe24655141438e7a100b"));
    std::array<std::uint8_t, 0> const empty{};
    if (!ed_key || !ed_signature) {
        ++failures;
        std::printf("browser worklet: RFC 8032's case did not decode\n");
        return;
    }
    not_supported(
        failures, "Ed25519 verify",
        error_of(crypto::verify<browser>(eddsa, canonical, *ed_signature, empty, *ed_key)));
    not_supported(failures, "Ed25519 async_verify",
                  completed<int>(failures, context, [&](auto const& executor, auto handler) {
                      crypto::async_verify<browser>(
                          executor, eddsa, canonical, *ed_signature, empty, *ed_key,
                          [handler = std::move(handler)](boost::system::error_code code) mutable {
                              handler(code, 0);
                          });
                  }));
    auto const ecdsa = crypto::signing_schemes::ecdsa_sha256;
    auto const any_s = crypto::verification_policies::any_s;
    auto const p256_key = p256::basic_public_key<browser>::from_bytes(from_hex<65>(
        "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e9"
        "5628bc64f2f1b20c2d7e9f5177a3c294d4462299"));
    std::array<std::uint8_t, 64> one_one{};
    one_one[31] = 1;
    one_one[63] = 1;
    auto const p256_signature = p256::ecdsa_signature::from_bytes(one_one);
    std::array<std::uint8_t, 6> const sample{'s', 'a', 'm', 'p', 'l', 'e'};
    if (!p256_key || !p256_signature) {
        ++failures;
        std::printf("browser worklet: RFC 6979's key did not decode\n");
        return;
    }
    not_supported(failures, "P-256 verify",
                  error_of(p256_key->verify(ecdsa, any_s, *p256_signature, sample)));
    not_supported(failures, "P-256 async_verify",
                  completed<int>(failures, context, [&](auto const& executor, auto handler) {
                      p256_key->async_verify(
                          executor, ecdsa, any_s, *p256_signature, sample,
                          [handler = std::move(handler)](boost::system::error_code code) mutable {
                              handler(code, 0);
                          });
                  }));
}

}  // namespace

int main() {
    int failures = 0;
    asio::io_context context;
    using crypto::ciphers::gcm;
    cipher_forms<16, gcm<crypto::ciphers::aes128<browser>>>(failures, context);
    cipher_forms<24, gcm<crypto::ciphers::aes192<browser>>>(failures, context);
    cipher_forms<32, gcm<crypto::ciphers::aes256<browser>>>(failures, context);
    fill_form(failures);
    key_pair_forms<crypto::curves::ed25519::basic_keypair<browser>>(failures, context, "Ed25519");
    key_pair_forms<crypto::curves::x25519::basic_keypair<browser>>(failures, context, "X25519");
    key_pair_forms<crypto::curves::p256::basic_keypair<browser>>(failures, context, "P-256");
    verify_forms(failures, context);
    if (failures == 0) {
        std::printf("browser worklet: ok\n");
    }
    return webcpp::test::exit_status(failures == 0 ? 0 : 1);
}
