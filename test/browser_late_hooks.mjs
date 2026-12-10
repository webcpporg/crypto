// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A program's own post-js that assigns Module's hooks, the documented pattern of a page without
// MODULARIZE: it replaces whatever an earlier script put there. crypto's detector,
// src/browser/suspension.js, does not depend on them (review I2).
Module['preRun'] = [];
Module['onRuntimeInitialized'] = () => {};
