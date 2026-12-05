// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * The media key store of a sealed session: AVFoundation writes it itself, so no layer can seal it, and it
 * is kept out of the profile instead. Each open of a sealed profile gives it a new folder only its user can read,
 * outside the profile, removed when the profile process ends; folders a crashed process left are removed at the next
 * start, found by the lock their process held (bp_sealed_process_folder), never by its pid. A licence kept there lives
 * for one open, as in a private window.
 */

#pragma once

#include <wtf/text/WTFString.h>

namespace BP {

// This process's folder, made on the first call (0700, in the user's temporary folder), after removing the folders of
// processes that no longer run. Empty when it cannot be made: the sealed store then gets no media key store at all.
String sealedMediaKeysDirectory();
bool isSealedMediaKeysDirectory(const String&);

} // namespace BP
