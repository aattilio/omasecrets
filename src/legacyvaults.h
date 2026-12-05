#pragma once

#include <QString>
#include <QVector>

namespace omasecrets {

struct LegacyVaultProvider final {
  QString id;
  QString kind;
  QString path;
  QString collection;
};

// Lists every recognized legacy vault file the user still owns: vault files
// declared in local provider configuration (Rosec's TOML config is one such
// source) plus the keyring files GNOME Keyring keeps. Unknown formats and
// non-private files are ignored. Omasecrets itself is agnostic: any provider
// owning the standard secrets name is detected the same way.
[[nodiscard]] QVector<LegacyVaultProvider> configuredLegacyVaults();

// The legacy vault file that would be adopted in place, if any.
[[nodiscard]] QString primaryLegacyVaultPath();

// Prevents first-run initialization from silently creating an empty
// replacement while legacy secret storage is still around: vault files,
// GNOME Keyring files, or a running Secret Service provider.
[[nodiscard]] bool hasExistingLegacyVaults();

}  // namespace omasecrets
