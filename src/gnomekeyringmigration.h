#pragma once

#include "vaultdocument.h"

#include <QString>
#include <QVector>

namespace omasecrets {

struct GnomeKeyringSource final {
  QString path;
  QString name;
};

// Lists the binary keyring files GNOME Keyring keeps in the user's keyrings
// directory, owner-only and user-owned only. Control files such as "default"
// are not keyrings and are never listed.
[[nodiscard]] QVector<GnomeKeyringSource> existingGnomeKeyrings();

// Prevents first-run initialization from silently creating an empty
// replacement while GNOME Keyring files are still around.
[[nodiscard]] bool hasExistingGnomeKeyrings();

// Opens every listed keyring file with the supplied password, then copies its
// items into a new document without changing the legacy files.
[[nodiscard]] VaultDocument importGnomeKeyrings(
    const QVector<GnomeKeyringSource>& keyrings, QByteArrayView password);

}  // namespace omasecrets
