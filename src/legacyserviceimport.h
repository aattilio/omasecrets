#pragma once

#include "vaultdocument.h"

namespace omasecrets {

// True when a Secret Service provider other than this daemon currently owns
// the standard name on the session bus. The provider is whatever application
// registered the name, so this detects every backend the same way: Rosec,
// GNOME Keyring, KeepassXC or anything else speaking the public protocol.
[[nodiscard]] bool externalSecretServicePresent();

// Reads every collection of the running Secret Service provider through the
// public org.freedesktop.Secret protocol and imports its items into the
// document. If any collection or item cannot be read, throws so the caller
// can abort without writing a partial migration. Returns the number imported.
[[nodiscard]] int importSecretServiceItems(VaultDocument& document);

}  // namespace omasecrets
