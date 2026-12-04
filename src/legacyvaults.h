#pragma once

#include <QString>
#include <QVector>

namespace omasecrets {

struct RosecVaultProvider final {
  QString id;
  QString kind;
  QString path;
  QString collection;
};

// Reads local providers from Rosec's TOML config and keeps only private,
// user-owned vault files. Unknown provider types are not treated as local.
[[nodiscard]] QVector<RosecVaultProvider> configuredRosecVaults();
[[nodiscard]] QString primaryRosecVaultPath();

// Prevents first-run initialization from silently creating an empty replacement.
[[nodiscard]] bool hasExistingRosecVaults();

}  // namespace omasecrets
