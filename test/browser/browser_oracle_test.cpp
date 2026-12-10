// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The browser's oracle (design D15, R13; the foundation's task 4.4): every algorithm of the
// browser's backend against every native backend that has it on Emscripten, on Wycheproof's
// vectors and on 200 seeded random inputs each, byte for byte where the algorithm is
// deterministic and by cross-verification where it is not. It runs in node (the ordinary lane and
// the lane asyncify) and in headless Chrome (the lane browser, run.mjs), where the vectors are
// embedded in the program; it prints "browser oracle: ok" when every check held.
// - AES-GCM: every vector of Wycheproof's file, every IV size, on the browser and on BearSSL,
//   each verdict the file's, the IV sizes the library refuses (0 and 257 bytes) refused by both;
//   random keys, nonces of 12, 16 and other sizes, associated data and messages sealed alike byte
//   for byte, each opening the other's. AES-192, a run-time cell (Chrome lacks it), is compared
//   where the browser has it and required in node; an IV size the runtime's own WebCrypto refuses,
//   asked apart from crypto (refused_gcm_nonce), is a printed run-time cell, never 12 or 16 bytes,
//   whose seal and open give the error design D8 maps the refusal to, data zeroed. In node the
//   whole runs again on a WebCrypto made to refuse nonces of fewer than 12 bytes, as Node 26.7.0's
//   does.
// - Ed25519: Wycheproof's verdicts on the browser and libsodium alike, and speccheck's twelve
//   cases (small-order and non-canonical keys and points), embedded at /speccheck; random seeds
//   give the same public key and the same signature on both, each verifying the other's.
// - X25519: Wycheproof's file through the four forms of agree on the browser, each outcome
//   libsodium's (T64: a browser that refuses some peers at import breaks the parity node shows);
//   random key pairs agree on the same secret across the two backends.
// - P-256: Wycheproof's ECDSA P1363 verdicts on the browser and BearSSL alike and the file's,
//   under any_s; random scalars sign on each backend and verify on the other, low S, and agree on
//   the same ECDH secret.

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/ciphers/aes.hpp>
#include <webcpp/crypto/ciphers/gcm.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/secure/secret.hpp>
#include <webcpp/test/exit_status.hpp>

#include <webcpp/asio/io_context.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/json.hpp>
#include <boost/system/errc.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/result.hpp>

#include "../support/browser_completion.hpp"
#include "../support/hex.hpp"
#include "../support/test_data.hpp"
#include "../support/wycheproof_file.hpp"

#include <emscripten/em_asm.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <map>
#include <optional>
#include <random>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace {

namespace asio = webcpp::asio;
namespace crypto = webcpp::crypto;
namespace browser_test = webcpp::test::crypto_browser;
namespace ed25519 = crypto::curves::ed25519;
namespace json = boost::json;
namespace p256 = crypto::curves::p256;
namespace x25519 = crypto::curves::x25519;
using crypto::backends::bearssl;
using crypto::backends::browser;
using crypto::backends::sodium;
using webcpp::test::from_hex;
using webcpp::test::json_text;
using webcpp::test::wycheproof_file;

/** The random inputs of each algorithm. */
constexpr int random_cases = 200;

/** The seeded generator of the random inputs: test data, never a key of a program. */
std::mt19937_64& inputs() {
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp): reproducible
    static std::mt19937_64 generator{0x0b5e'4fe0'2026'1207ULL};
    return generator;
}

/** `size` random bytes. */
std::vector<std::uint8_t> random_bytes(std::size_t size) {
    std::uniform_int_distribution<int> byte(0, 255);
    std::vector<std::uint8_t> bytes(size);
    for (auto& value : bytes) {
        value = static_cast<std::uint8_t>(byte(inputs()));
    }
    return bytes;
}

/** A random size up to `most`. */
std::size_t random_size(std::size_t most) {
    return std::uniform_int_distribution<std::size_t>(0, most)(inputs());
}

/** The bytes of a secret, or none for an error. */
template <std::size_t Size>
std::optional<std::vector<std::uint8_t>> bytes_of(
    boost::system::result<webcpp::secure::secret<Size>> const& made) {
    if (!made) {
        return std::nullopt;
    }
    auto const view = made->bytes();
    return std::vector<std::uint8_t>(view.begin(), view.end());
}

/** A completion's outcome as a result. */
template <class Value>
boost::system::result<Value> as_result(browser_test::completion<Value>& done) {
    if (done.code) {
        return done.code;
    }
    return std::move(*done.value);
}

/** The cases of a Wycheproof file, in every group. */
template <class Each>
void for_each_test(json::value const& document, Each each) {
    for (auto const& group : document.at("testGroups").as_array()) {
        for (auto const& tested : group.at("tests").as_array()) {
            each(group.as_object(), tested.as_object());
        }
    }
}

/** A sealed message: its ciphertext and its tag. */
using sealed_message = std::pair<std::vector<std::uint8_t>, std::vector<std::uint8_t>>;

/** A seal's outcome: the sealed message, or the error. */
using sealed = boost::system::result<sealed_message>;

/** Seals `message` with `Cipher` under `key`. */
template <class Cipher>
sealed sealed_with(std::span<std::uint8_t const> key, std::span<std::uint8_t const> nonce,
                   std::span<std::uint8_t const> associated, std::vector<std::uint8_t> message) {
    auto cipher = Cipher::from_key(key);
    if (!cipher) {
        return cipher.error();
    }
    auto const tag = cipher->seal(nonce, associated, message);
    if (!tag) {
        return tag.error();
    }
    return sealed_message{std::move(message), std::vector<std::uint8_t>(tag->begin(), tag->end())};
}

/** Whether two seals had the same outcome: the same bytes, or the same error. */
bool alike(sealed const& first, sealed const& second) {
    if (first.has_value() != second.has_value()) {
        return false;
    }
    return first ? *first == *second : first.error() == second.error();
}

/** Opens `message` with `Cipher` under `key`: the plaintext, or none. */
template <class Cipher>
std::optional<std::vector<std::uint8_t>> opened_with(std::span<std::uint8_t const> key,
                                                     std::span<std::uint8_t const> nonce,
                                                     std::span<std::uint8_t const> associated,
                                                     sealed_message message) {
    auto cipher = Cipher::from_key(key);
    if (!cipher) {
        return std::nullopt;
    }
    typename Cipher::result_type tag{};
    if (message.second.size() != tag.size()) {
        return std::nullopt;
    }
    std::ranges::copy(message.second, tag.begin());
    if (!cipher->open(nonce, associated, message.first, tag)) {
        return std::nullopt;
    }
    return std::move(message.first);
}

/** Whether every byte is zero. */
bool all_zero(std::span<std::uint8_t const> bytes) {
    return std::ranges::all_of(bytes, [](std::uint8_t byte) { return byte == 0; });
}

/**
 A seal of `message` and an open of `expected` under a nonce whose size the runtime's WebCrypto
 refuses: the refusal's errors, the data zeroed.
*/
template <class Cipher>
void check_refused_nonce(std::span<std::uint8_t const> key, std::span<std::uint8_t const> nonce,
                         std::span<std::uint8_t const> associated,
                         std::vector<std::uint8_t> message, sealed_message expected,
                         browser_test::gcm_nonce_refusal const& refusal) {
    auto cipher = Cipher::from_key(key);
    if (!BOOST_TEST(cipher.has_value())) {
        return;
    }
    BOOST_TEST_EQ(cipher->seal(nonce, associated, message).error(), refusal.seal);
    BOOST_TEST(all_zero(message));
    BOOST_TEST_EQ(cipher->open(nonce, associated, expected.first, expected.second).error(),
                  refusal.open);
    BOOST_TEST(all_zero(expected.first));
}

/** Whether this runs in node, where every key size of AES-GCM is required. */
bool in_node() {
    // clang-format off
    return EM_ASM_INT({
        return typeof process === 'object' && process.versions && process.versions.node ? 1 : 0;
    }) != 0;
    // clang-format on
}

/**
 Whether the browser has the key size's AES-GCM at run time. AES-192 alone is a run-time cell
 (Chrome lacks it), and only outside node: AES-128 and AES-256 are required everywhere.
*/
template <std::size_t KeySize, class BrowserCipher>
bool browser_has() {
    std::array<std::uint8_t, KeySize> const key{};
    auto const made = BrowserCipher::from_key(key);
    if (made) {
        return true;
    }
    bool const refused = made.error() == make_error_code(boost::system::errc::not_supported);
    BOOST_TEST(refused && KeySize == 24 && !in_node());
    return false;
}

/** The nonce sizes, in bytes, of the random cases: trystero's 16, the recommended 12, any other. */
std::size_t random_nonce_size(int index) {
    switch (index % 3) {
        case 0: return 12;
        case 1: return 16;
        default: return std::uniform_int_distribution<std::size_t>(1, 128)(inputs());
    }
}

/** What the Wycheproof vectors of one key size gave. */
struct gcm_tally {
    /** The vectors compared, all of the key size's but those of the IV sizes WebCrypto refused. */
    int compared = 0;
    /** The vectors whose IV size the library refuses, refused alike by both backends. */
    int refused_by_both = 0;
    /** The IV sizes, in bytes, WebCrypto refused, and how many vectors each. */
    std::map<std::size_t, int> browser_refused;
    /** The IV sizes the browser sealed. */
    std::set<std::size_t> browser_sealed;
};

/** One Wycheproof vector of AES-GCM on the browser and BearSSL, counted in `tally`. */
template <class BrowserCipher, class NativeCipher>
void gcm_vector(json::object const& tested, gcm_tally& tally) {
    auto const key = from_hex(json_text(tested.at("key")));
    auto const nonce = from_hex(json_text(tested.at("iv")));
    auto const associated = from_hex(json_text(tested.at("aad")));
    auto const message = from_hex(json_text(tested.at("msg")));
    auto const expected =
        sealed_message{from_hex(json_text(tested.at("ct"))), from_hex(json_text(tested.at("tag")))};
    bool const valid = json_text(tested.at("result")) != "invalid";
    auto const on_browser = sealed_with<BrowserCipher>(key, nonce, associated, message);
    auto const on_bearssl = sealed_with<NativeCipher>(key, nonce, associated, message);
    if (nonce.empty() || nonce.size() > NativeCipher::max_nonce_size) {
        auto const refusal = make_error_code(crypto::error::invalid_nonce_size);
        BOOST_TEST(!on_bearssl && on_bearssl.error() == refusal);
        BOOST_TEST(alike(on_browser, on_bearssl));
        ++tally.compared;
        ++tally.refused_by_both;
        return;
    }
    if (!BOOST_TEST(on_bearssl)) {
        return;
    }
    BOOST_TEST_EQ(*on_bearssl == expected, valid);
    BOOST_TEST_EQ(opened_with<NativeCipher>(key, nonce, associated, expected).has_value(), valid);
    // A run-time cell is the IV size's refusal by the runtime's WebCrypto, which the probe alone
    // shows, never crypto's own failure: any failure the probe does not show (a backend_failure
    // where the runtime seals the size) is no cell and fails (final review B, m10).
    if (auto const refusal = browser_test::refused_gcm_nonce(nonce.size())) {
        check_refused_nonce<BrowserCipher>(key, nonce, associated, message, expected, *refusal);
        ++tally.browser_refused[nonce.size()];
        return;
    }
    ++tally.compared;
    tally.browser_sealed.insert(nonce.size());
    BOOST_TEST(alike(on_browser, on_bearssl));
    BOOST_TEST_EQ(opened_with<BrowserCipher>(key, nonce, associated, expected).has_value(), valid);
}

/**
 One random AES-GCM case of `KeySize`: sealed alike on both backends, each opening the other's,
 unless the runtime's WebCrypto refuses the nonce's size, when the browser's seal and open of
 BearSSL's message give that refusal's errors.
*/
template <std::size_t KeySize, class BrowserCipher, class NativeCipher>
void gcm_random_case(int index) {
    auto const key = random_bytes(KeySize);
    auto const nonce = random_bytes(random_nonce_size(index));
    auto const associated = random_bytes(random_size(32));
    auto const message = random_bytes(random_size(256));
    auto const on_bearssl = sealed_with<NativeCipher>(key, nonce, associated, message);
    if (!BOOST_TEST(on_bearssl)) {
        return;
    }
    if (auto const refusal = browser_test::refused_gcm_nonce(nonce.size())) {
        check_refused_nonce<BrowserCipher>(key, nonce, associated, message, *on_bearssl, *refusal);
        return;
    }
    auto const on_browser = sealed_with<BrowserCipher>(key, nonce, associated, message);
    if (!BOOST_TEST(alike(on_browser, on_bearssl))) {
        return;
    }
    BOOST_TEST(opened_with<BrowserCipher>(key, nonce, associated, *on_bearssl) == message);
    BOOST_TEST(opened_with<NativeCipher>(key, nonce, associated, *on_browser) == message);
}

/**
 AES-GCM of one key size: every Wycheproof vector of the key size, whatever its IV size, on the
 browser and BearSSL, then random cases. Where the library accepts the nonce, BearSSL seals and
 the browser seals alike, unless the runtime's WebCrypto refuses that IV size, a printed run-time
 cell, never for 12 or 16 bytes; where the library refuses it (0 and 257 bytes), both refuse alike.
*/
template <std::size_t KeySize, class BrowserCipher, class NativeCipher>
void gcm_against_bearssl(json::value const& document) {
    auto const of_key_size = [](json::object const& group) {
        return group.at("keySize").as_int64() == static_cast<std::int64_t>(KeySize * 8);
    };
    int in_file = 0;
    for_each_test(document, [&](json::object const& group, json::object const&) {
        in_file += of_key_size(group) ? 1 : 0;
    });
    BOOST_TEST_GT(in_file, 0);
    if (!browser_has<KeySize, BrowserCipher>()) {
        std::printf(
            "AES-%zu-GCM: the browser does not have it, its run-time cell (0 of the "
            "file's %d vectors)\n",
            KeySize * 8, in_file);
        return;
    }
    gcm_tally tally;
    for_each_test(document, [&](json::object const& group, json::object const& tested) {
        if (of_key_size(group)) {
            BOOST_TEST_EQ(group.at("tagSize").as_int64(), 128);
            gcm_vector<BrowserCipher, NativeCipher>(tested, tally);
        }
    });
    for (auto const& [size, vectors] : tally.browser_refused) {
        // A run-time cell is the IV size's, never one vector's.
        BOOST_TEST(!tally.browser_sealed.contains(size));
        std::printf(
            "AES-%zu-GCM: the browser refuses %zu-byte IVs, its run-time cell (%d "
            "vectors)\n",
            KeySize * 8, size, vectors);
    }
    for (int index = 0; index < random_cases; ++index) {
        gcm_random_case<KeySize, BrowserCipher, NativeCipher>(index);
    }
    std::printf(
        "AES-%zu-GCM: %d of the file's %d vectors alike on BearSSL, every IV size it takes (%d "
        "refused by both, IVs of 0 or 257 bytes), and %d random cases (12-, 16-byte and "
        "other nonces)\n",
        KeySize * 8, tally.compared, in_file, tally.refused_by_both, random_cases);
}

void gcm() {
    auto const document = wycheproof_file("/testvectors_v1/aes_gcm_test.json");
    std::string refused;
    for (std::size_t size = 1; size <= 128; ++size) {
        if (browser_test::refused_gcm_nonce(size)) {
            refused += ' ' + std::to_string(size);
        }
    }
    std::printf("AES-GCM: of the nonces of 1 to 128 bytes, WebCrypto refuses those of:%s\n",
                refused.empty() ? " none" : refused.c_str());
    using crypto::ciphers::aes128;
    using crypto::ciphers::aes192;
    using crypto::ciphers::aes256;
    using crypto::ciphers::gcm;
    gcm_against_bearssl<16, gcm<aes128<browser>>, gcm<aes128<bearssl>>>(document);
    gcm_against_bearssl<24, gcm<aes192<browser>>, gcm<aes192<bearssl>>>(document);
    gcm_against_bearssl<32, gcm<aes256<browser>>, gcm<aes256<bearssl>>>(document);
}

/** A signature's verdict under Ed25519 on `Backend`. */
template <class Backend>
bool ed25519_verifies(std::span<std::uint8_t const> key_bytes,
                      std::span<std::uint8_t const> signature_bytes,
                      std::span<std::uint8_t const> message) {
    auto const public_key = ed25519::public_key::from_bytes(key_bytes);
    auto const signature = ed25519::signature::from_bytes(signature_bytes);
    return public_key && signature &&
           crypto::verify<Backend>(crypto::signing_schemes::eddsa,
                                   crypto::verification_policies::canonical, *signature, message,
                                   *public_key)
               .has_value();
}

void ed25519_against_libsodium() {
    auto const document = wycheproof_file("/testvectors_v1/ed25519_test.json");
    int compared = 0;
    for_each_test(document, [&](json::object const& group, json::object const& tested) {
        auto const key_bytes = from_hex(json_text(group.at("publicKey").at("pk")));
        auto const signature_bytes = from_hex(json_text(tested.at("sig")));
        auto const message = from_hex(json_text(tested.at("msg")));
        bool const on_browser = ed25519_verifies<browser>(key_bytes, signature_bytes, message);
        BOOST_TEST_EQ(on_browser, ed25519_verifies<sodium>(key_bytes, signature_bytes, message));
        BOOST_TEST_EQ(on_browser, json_text(tested.at("result")) == "valid");
        ++compared;
    });
    BOOST_TEST_GT(compared, 0);
    for (int index = 0; index < random_cases; ++index) {
        auto const seed = random_bytes(32);
        auto const message = random_bytes(random_size(256));
        auto const on_browser = ed25519::basic_keypair<browser>::from_secret(seed);
        auto const on_sodium = ed25519::basic_keypair<sodium>::from_secret(seed);
        if (!BOOST_TEST(on_browser && on_sodium)) {
            continue;
        }
        auto const browser_key = on_browser->public_key();
        auto const sodium_key = on_sodium->public_key();
        BOOST_TEST(browser_key && sodium_key && *browser_key == *sodium_key);
        auto const browser_signed = on_browser->sign(crypto::signing_schemes::eddsa, message);
        auto const sodium_signed = on_sodium->sign(crypto::signing_schemes::eddsa, message);
        if (!BOOST_TEST(browser_signed && sodium_signed && sodium_key)) {
            continue;
        }
        BOOST_TEST(std::ranges::equal(browser_signed->bytes(), sodium_signed->bytes()));
        BOOST_TEST(ed25519_verifies<sodium>(sodium_key->bytes(), browser_signed->bytes(), message));
        BOOST_TEST(ed25519_verifies<browser>(sodium_key->bytes(), sodium_signed->bytes(), message));
    }
    std::printf("Ed25519: %d vectors and %d random cases alike on libsodium\n", compared,
                random_cases);
}

/** The four forms of agree on the browser: the member, the free form and their async forms. */
std::array<std::optional<std::vector<std::uint8_t>>, 4> agree_four(
    asio::io_context& context, x25519::basic_keypair<browser> const& key_pair,
    x25519::public_key const& peer) {
    using shared = webcpp::secure::secret<32>;
    auto member_async = browser_test::complete<shared>(
        context, [&key_pair, &peer](auto const& executor, auto handler) {
            key_pair.async_agree(executor, peer, std::move(handler));
        });
    auto free_async = browser_test::complete<shared>(
        context, [&key_pair, &peer](auto const& executor, auto handler) {
            crypto::async_agree(executor, key_pair, peer, std::move(handler));
        });
    return {
        bytes_of(key_pair.agree(peer)),
        bytes_of(crypto::agree(key_pair, peer)),
        bytes_of(as_result(member_async)),
        bytes_of(as_result(free_async)),
    };
}

/**
 speccheck's twelve cases of "Taming the many EdDSAs" (final review B, I1): small-order and
 non-canonical public keys and R, a non-canonical S, mixed-order points. The browser's verdict
 under canonical is libsodium's on every case, in every browser and variant the lane runs, Chromium
 included, whose WebCrypto accepts a small-order public key: crypto's own check runs first.
*/
void ed25519_speccheck() {
    boost::system::error_code parse_error;
    auto const document = json::parse(
        webcpp::test::read_file(WEBCPP_TEST_ED25519_SPECCHECK "/cases.json"), parse_error);
    if (!BOOST_TEST(!parse_error) || !BOOST_TEST(document.is_array())) {
        return;
    }
    int compared = 0;
    int accepted = 0;
    for (auto const& tested : document.as_array()) {
        auto const message = from_hex(json_text(tested.at("message")));
        auto const key_bytes = from_hex(json_text(tested.at("pub_key")));
        auto const signature_bytes = from_hex(json_text(tested.at("signature")));
        bool const on_browser = ed25519_verifies<browser>(key_bytes, signature_bytes, message);
        bool const on_sodium = ed25519_verifies<sodium>(key_bytes, signature_bytes, message);
        if (!BOOST_TEST_EQ(on_browser, on_sodium)) {
            std::printf("Ed25519 speccheck case %d: the browser says %d, libsodium %d\n", compared,
                        on_browser ? 1 : 0, on_sodium ? 1 : 0);
        }
        accepted += on_browser ? 1 : 0;
        ++compared;
    }
    BOOST_TEST_EQ(compared, 12);
    std::printf("Ed25519: speccheck's %d cases alike on libsodium (%d accepted)\n", compared,
                accepted);
}

/** One random X25519 case: a key pair on each backend, the two agreeing on one secret. */
void x25519_random_case() {
    auto const on_browser = x25519::basic_keypair<browser>::from_secret(random_bytes(32));
    auto const on_sodium = x25519::basic_keypair<sodium>::from_secret(random_bytes(32));
    if (!BOOST_TEST(on_browser && on_sodium)) {
        return;
    }
    auto const browser_key = on_browser->public_key();
    auto const sodium_key = on_sodium->public_key();
    if (!BOOST_TEST(browser_key && sodium_key)) {
        return;
    }
    auto const agreed = bytes_of(on_browser->agree(*sodium_key));
    BOOST_TEST(agreed.has_value() && agreed == bytes_of(on_sodium->agree(*browser_key)));
}

void x25519_against_libsodium(asio::io_context& context) {
    auto const document = wycheproof_file("/testvectors_v1/x25519_test.json");
    int compared = 0;
    for_each_test(document, [&](json::object const& /*group*/, json::object const& tested) {
        auto const secret = from_hex(json_text(tested.at("private")));
        auto const peer_bytes = from_hex(json_text(tested.at("public")));
        auto const peer = x25519::public_key::from_bytes(peer_bytes);
        auto const on_browser = x25519::basic_keypair<browser>::from_secret(secret);
        auto const on_sodium = x25519::basic_keypair<sodium>::from_secret(secret);
        if (!peer) {
            // A size from_bytes refuses, alike on every backend.
            return;
        }
        if (!BOOST_TEST(on_browser && on_sodium)) {
            return;
        }
        auto const expected = bytes_of(on_sodium->agree(*peer));
        for (auto const& agreed : agree_four(context, *on_browser, *peer)) {
            if (!BOOST_TEST(agreed == expected)) {
                std::printf("X25519 tcId %lld (%s): the browser %s, libsodium %s\n",
                            static_cast<long long>(tested.at("tcId").as_int64()),
                            json_text(tested.at("comment")).c_str(), agreed ? "agreed" : "refused",
                            expected ? "agreed" : "refused");
            }
        }
        ++compared;
    });
    BOOST_TEST_GT(compared, 0);
    for (int index = 0; index < random_cases; ++index) {
        x25519_random_case();
    }
    std::printf(
        "X25519: %d vectors through agree's four forms and %d random cases alike on "
        "libsodium\n",
        compared, random_cases);
}

/** A P1363 signature's verdict under ECDSA P-256 with SHA-256 on `Backend`, any S. */
template <class Backend>
bool p256_verifies(std::span<std::uint8_t const> key_bytes,
                   std::span<std::uint8_t const> signature_bytes,
                   std::span<std::uint8_t const> message) {
    auto const public_key = p256::basic_public_key<Backend>::from_bytes(key_bytes);
    auto const signature = p256::ecdsa_signature::from_bytes(signature_bytes);
    return public_key && signature &&
           crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                          crypto::verification_policies::any_s, *signature, message, *public_key)
               .has_value();
}

/** A random scalar the curve takes: a draw retried below the group order. */
template <class Keypair>
std::pair<std::vector<std::uint8_t>, Keypair> random_p256_key() {
    for (;;) {
        auto scalar = random_bytes(32);
        auto made = Keypair::from_secret(scalar);
        if (made) {
            return {std::move(scalar), std::move(*made)};
        }
    }
}

/**
 One random P-256 case: one scalar on each backend, the same public key, each signature verifying
 on the other low S, and one ECDH secret with a third key pair.
*/
void p256_random_case() {
    auto [scalar, on_bearssl] = random_p256_key<p256::basic_keypair<bearssl>>();
    auto const on_browser = p256::basic_keypair<browser>::from_secret(scalar);
    auto const peer = random_p256_key<p256::basic_keypair<bearssl>>().second;
    if (!BOOST_TEST(on_browser.has_value())) {
        return;
    }
    auto const browser_key = on_browser->public_key();
    auto const bearssl_key = on_bearssl.public_key();
    auto const peer_key = peer.public_key();
    if (!BOOST_TEST(browser_key && bearssl_key && peer_key)) {
        return;
    }
    BOOST_TEST(std::ranges::equal(browser_key->uncompressed(), bearssl_key->uncompressed()));
    auto const message = random_bytes(random_size(256));
    auto const browser_signed = on_browser->sign(crypto::signing_schemes::ecdsa_sha256, message);
    auto const bearssl_signed = on_bearssl.sign(crypto::signing_schemes::ecdsa_sha256, message);
    if (!BOOST_TEST(browser_signed && bearssl_signed)) {
        return;
    }
    BOOST_TEST(browser_signed->is_low_s());
    BOOST_TEST(crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                              crypto::verification_policies::low_s_only, *browser_signed, message,
                              *bearssl_key)
                   .has_value());
    BOOST_TEST(crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                              crypto::verification_policies::low_s_only, *bearssl_signed, message,
                              *browser_key)
                   .has_value());
    auto const browser_peer = p256::basic_public_key<browser>::from_bytes(peer_key->uncompressed());
    if (!BOOST_TEST(browser_peer.has_value())) {
        return;
    }
    auto const agreed = bytes_of(on_browser->agree(*browser_peer));
    BOOST_TEST(agreed.has_value() && agreed == bytes_of(on_bearssl.agree(*peer_key)));
}

void p256_against_bearssl() {
    auto const document = wycheproof_file("/testvectors_v1/ecdsa_secp256r1_sha256_p1363_test.json");
    int in_file = 0;
    int compared = 0;
    for_each_test(document, [&](json::object const& group, json::object const& tested) {
        ++in_file;
        auto const key_bytes = from_hex(json_text(group.at("publicKey").at("uncompressed")));
        auto const signature_bytes = from_hex(json_text(tested.at("sig")));
        auto const message = from_hex(json_text(tested.at("msg")));
        auto const result = json_text(tested.at("result"));
        BOOST_TEST(result == "valid" || result == "invalid");
        if (!p256::ecdsa_signature::from_bytes(signature_bytes)) {
            // A size from_bytes refuses, alike on every backend, and the file's verdict too.
            BOOST_TEST_EQ(result, "invalid");
            return;
        }
        bool const on_browser = p256_verifies<browser>(key_bytes, signature_bytes, message);
        BOOST_TEST_EQ(on_browser, p256_verifies<bearssl>(key_bytes, signature_bytes, message));
        BOOST_TEST_EQ(on_browser, result == "valid");
        ++compared;
    });
    BOOST_TEST_GT(compared, 0);
    for (int index = 0; index < random_cases; ++index) {
        p256_random_case();
    }
    std::printf(
        "P-256: %d of the file's %d vectors alike on BearSSL, each the file's verdict (the "
        "rest signatures of sizes from_bytes refuses, invalid in the file), and %d random "
        "cases\n",
        compared, in_file, random_cases);
}

}  // namespace

int main() {
    asio::io_context context;
    gcm();
    ed25519_against_libsodium();
    ed25519_speccheck();
    x25519_against_libsodium(context);
    p256_against_bearssl();
    if (in_node()) {
        std::printf("AES-GCM again, where WebCrypto refuses nonces of fewer than 12 bytes:\n");
        browser_test::refuse_short_nonces(true);
        gcm();
        browser_test::refuse_short_nonces(false);
    }
    int const failures = boost::report_errors();
    if (failures == 0) {
        std::printf("browser oracle: ok\n");
    }
    return webcpp::test::exit_status(failures);
}
