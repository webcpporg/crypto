// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The Wycheproof files the formats tests read: a file of the submodule, parsed (its parse failure
// counted), and the text of a JSON string. A program that includes this header is built with
// WEBCPP_TEST_WYCHEPROOF, the submodule's directory, and links Boost.JSON.

#ifndef WEBCPP_TEST_CRYPTO_SUPPORT_WYCHEPROOF_FILE_HPP
#define WEBCPP_TEST_CRYPTO_SUPPORT_WYCHEPROOF_FILE_HPP

#include "test_data.hpp"

#include <boost/core/lightweight_test.hpp>
#include <boost/json.hpp>
#include <boost/system/error_code.hpp>

#include <string>
#include <string_view>

namespace webcpp::test {

/** The text of a JSON string. */
inline std::string json_text(boost::json::value const& value) {
    return std::string(std::string_view(value.as_string()));
}

/**
 * The tests of a Wycheproof file, read from the submodule; null when it does not parse, the
 * failure counted.
 *
 * @param path The file's path below the submodule, as `/testvectors_v1/<name>.json`.
 */
inline boost::json::value wycheproof_file(std::string_view path) {
    auto const document_text = read_file(std::string(WEBCPP_TEST_WYCHEPROOF) + std::string(path));
    boost::system::error_code parse_error;
    auto document = boost::json::parse(document_text, parse_error);
    BOOST_TEST(!parse_error);
    return document;
}

}  // namespace webcpp::test

#endif  // WEBCPP_TEST_CRYPTO_SUPPORT_WYCHEPROOF_FILE_HPP
