#pragma once

#include "legacyvaults.h"
#include "vaultdocument.h"

#include <QByteArrayView>
#include <QVector>

namespace omasecrets {

// Opens every configured local Rosec provider using the supplied password,
// then copies its items into a new document without changing legacy files.
[[nodiscard]] VaultDocument importRosecVaults(
    const QVector<RosecVaultProvider>& providers, QByteArrayView password);

}  // namespace omasecrets
