// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// RFC 9001 (Using TLS to Secure QUIC) Appendix A's sample packet protection, copied from the RFC
// Editor's text (https://www.rfc-editor.org/rfc/rfc9001.txt): section 5.2's initial salt, section
// 5.8's Retry key and nonce, and Appendix A.1 to A.4, each value named by its section. A.5
// (ChaCha20-Poly1305) is not here: its header protection needs raw ChaCha20, which crypto does not
// expose (the change rfc9001-tests, ruling R7).

#ifndef WEBCPP_TEST_CRYPTO_SUPPORT_QUIC_RFC9001_VECTORS_HPP
#define WEBCPP_TEST_CRYPTO_SUPPORT_QUIC_RFC9001_VECTORS_HPP

#include "hex.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace webcpp::test::quic_rfc9001 {

/** Section 5.2: the salt of QUIC version 1's initial secret. */
inline constexpr auto initial_salt = hex<20>("38762cf7f55934b34d179ae6a4c80cadccbb7f0a");

/** Appendix A: the client's chosen Destination Connection ID. */
inline constexpr auto client_destination_connection_id = hex<8>("8394c8f03e515708");

/** A.1: the HkdfLabel of "client in", 32 bytes, an empty context. */
inline constexpr auto label_client_in = hex<19>("00200f746c73313320636c69656e7420696e00");
/** A.1: the HkdfLabel of "server in", 32 bytes, an empty context. */
inline constexpr auto label_server_in = hex<19>("00200f746c7331332073657276657220696e00");
/** A.1: the HkdfLabel of "quic key", 16 bytes, an empty context. */
inline constexpr auto label_quic_key = hex<18>("00100e746c7331332071756963206b657900");
/** A.1: the HkdfLabel of "quic iv", 12 bytes, an empty context. */
inline constexpr auto label_quic_iv = hex<17>("000c0d746c733133207175696320697600");
/** A.1: the HkdfLabel of "quic hp", 16 bytes, an empty context. */
inline constexpr auto label_quic_hp = hex<17>("00100d746c733133207175696320687000");

/** A.1: HKDF-Extract(initial_salt, client_destination_connection_id). */
inline constexpr auto initial_secret =
    hex<32>("7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44");

/** The keys of one direction of A.1. */
struct initial_keys {
    /** HKDF-Expand-Label(initial_secret, "client in" or "server in", "", 32). */
    std::array<std::uint8_t, 32> secret;
    /** HKDF-Expand-Label(secret, "quic key", "", 16), AES-128-GCM's key. */
    std::array<std::uint8_t, 16> key;
    /** HKDF-Expand-Label(secret, "quic iv", "", 12), the nonce's base. */
    std::array<std::uint8_t, 12> iv;
    /** HKDF-Expand-Label(secret, "quic hp", "", 16), the header protection's AES-128 key. */
    std::array<std::uint8_t, 16> hp;
};

/** A.1: the client's Initial keys. */
inline constexpr initial_keys client_keys{
    .secret = hex<32>("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"),
    .key = hex<16>("1f369613dd76d5467730efcbe3b1a22d"),
    .iv = hex<12>("fa044b2f42a3fd3b46fb255c"),
    .hp = hex<16>("9f50449e04a0e810283a1e9933adedd2"),
};

/** A.1: the server's Initial keys. */
inline constexpr initial_keys server_keys{
    .secret = hex<32>("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"),
    .key = hex<16>("cf3a5331653c364c88f0f379b6067e37"),
    .iv = hex<12>("0ac1493ca1905853b0bba03e"),
    .hp = hex<16>("c206b8d9b9f0f37644430b490eeaa314"),
};

/** A.2: the client's payload, its CRYPTO frame and PADDING frames, 1,162 bytes. */
inline constexpr std::size_t client_payload_size = 1162;
/** A.2: the client's packet number. */
inline constexpr std::uint64_t client_packet_number = 2;
/** A.2: the header protection's sample, the first 16 bytes of the protected payload. */
inline constexpr auto client_sample = hex<16>("d1b1c98dd7689fb8ec11d242b123dc9b");
/** A.2: the first 5 bytes of AES-ECB(hp, sample). */
inline constexpr auto client_mask = hex<5>("437b9aec36");

/** A.3: the server's packet number. */
inline constexpr std::uint64_t server_packet_number = 1;
/** A.3: the header protection's sample, from the third protected byte. */
inline constexpr auto server_sample = hex<16>("2cd0991cd25b0aac406a5816b6394100");
/** A.3: the first 5 bytes of AES-ECB(hp, sample). */
inline constexpr auto server_mask = hex<5>("2ec0d8356a");

/** Section 5.8: the Retry integrity tag's AES-128-GCM key. */
inline constexpr auto retry_key = hex<16>("be0c690b9f66575a1d766b54e368c84e");
/** Section 5.8: the Retry integrity tag's nonce. */
inline constexpr auto retry_nonce = hex<12>("461599d35d632bf2239825bb");

/**
 * A.2: the client's CRYPTO frame, which PADDING frames (zero bytes) follow up to
 * `client_payload_size`.
 */
inline constexpr std::string_view client_crypto_frame =
    "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868"
    "04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578"
    "616d706c652e636f6dff01000100000a00080006001d00170018001000070005"
    "04616c706e000500050100000000003300260024001d00209370b2c9caa47fba"
    "baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400"
    "0d0010000e0403050306030203080408050806002d00020101001c0002400100"
    "3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000"
    "75300901100f088394c8f03e51570806048000ffff";

/** A.2: the client's unprotected header, packet number 2 on 4 bytes. */
inline constexpr std::string_view client_header = "c300000001088394c8f03e5157080000449e00000002";

/** A.2: the client's protected packet, 1,200 bytes. */
inline constexpr std::string_view client_packet =
    "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11"
    "d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f399"
    "1c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c"
    "8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df6212"
    "30c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5"
    "457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c208"
    "4dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec"
    "4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7bad1db4ba3"
    "485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db"
    "059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c"
    "7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f8"
    "9937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556"
    "be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c74"
    "68449a13d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663a"
    "c69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00"
    "f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632"
    "291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699dbfe58964"
    "25c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd"
    "14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ff"
    "ef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198"
    "e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009dd"
    "c324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73"
    "203a4a13e96f5432ec0fd4a1ee65accdd5e3904df54c1da510b0ff20dcc0c77f"
    "cb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450e"
    "fc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03ade"
    "a2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e724047"
    "90a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2"
    "162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f4"
    "40591f355e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca0"
    "6948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e"
    "8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0"
    "be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263ff8f09400"
    "54da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab"
    "760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9"
    "f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4"
    "056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd4684064"
    "7e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241"
    "e221af44860018ab0856972e194cd934";

/** A.3: the server's payload, an ACK frame and a CRYPTO frame. */
inline constexpr std::string_view server_payload =
    "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739"
    "88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94"
    "0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00"
    "020304";

/** A.3: the server's unprotected header, packet number 1 on 2 bytes. */
inline constexpr std::string_view server_header = "c1000000010008f067a5502a4262b50040750001";

/** A.3: the server's protected packet. */
inline constexpr std::string_view server_packet =
    "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a"
    "5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3"
    "dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84"
    "022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4"
    "2158407dd074ee";

/** A.4: the Retry packet, its integrity tag the last 16 bytes. */
inline constexpr std::string_view retry_packet =
    "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f"
    "0f2496ba";

}  // namespace webcpp::test::quic_rfc9001

#endif  // WEBCPP_TEST_CRYPTO_SUPPORT_QUIC_RFC9001_VECTORS_HPP
