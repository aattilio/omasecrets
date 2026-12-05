#pragma once

#include "vaultdocument.h"

namespace omasecrets {

// True when a Secret Service provider other than this daemon currently owns
// the standard name on the session bus. The provider is whatever application
// registered the name, so this detects every backend the same way: Rosec,
// GNOME Keyring, KeepassXC or anything else speaking the public protocol.
[[nodiscard]] bool externalSecretServicePresent();

// Reads every readable collection of the running Secret Service provider
// through the public org.freedesktop.Secret protocol and imports its items
// into the document. Items the provider refuses to expose stay locked and
// are skipped. Returns the number of imported items.
[[nodiscard]] int importSecretServiceItems(VaultDocument& document);

}  // namespace omasecrets
