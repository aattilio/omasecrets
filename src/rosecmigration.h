#pragma once

#include "legacyvaults.h"
#include "vaultdocument.h"

#include <QByteArrayView>
#include <QVector>

namespace omasecrets {

// Reads Rosec-format vault files, one of the recognized legacy sources, with
// the supplied password and copies their items into a new document without
// changing the legacy files. Omasecrets ships this only as an import format
// reader; nothing in it depends on Rosec being installed or running.
[[nodiscard]] VaultDocument importRosecVaults(
    const QVector<LegacyVaultProvider>& providers, QByteArrayView password);

}  // namespace omasecrets
