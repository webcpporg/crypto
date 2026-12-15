// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include "bitcoin_cbc.hpp"

#include <crypto/aes.h>
#include <webcpp/secure/timing_guard.hpp>

namespace webcpp::crypto::unauthenticated_encryption {
static_assert(AES_BLOCKSIZE == aes256_cbc_no_padding::block_size);
static_assert(AES256_KEYSIZE == aes256_cbc_no_padding::key_type::extent);

boost::system::result<void> aes256_cbc_no_padding::encrypt(key_type key, iv_type iv,
                                                           detail::read_bytes input,
                                                           detail::write_bytes output) noexcept {
    secure::timing_guard const timing_scope;
    return detail::apply<AES256CBCEncrypt, &AES256CBCEncrypt::Encrypt>(key, iv, input, output);
}

boost::system::result<void> aes256_cbc_no_padding::decrypt(key_type key, iv_type iv,
                                                           detail::read_bytes input,
                                                           detail::write_bytes output) noexcept {
    secure::timing_guard const timing_scope;
    return detail::apply<AES256CBCDecrypt, &AES256CBCDecrypt::Decrypt>(key, iv, input, output);
}

}  // namespace webcpp::crypto::unauthenticated_encryption
