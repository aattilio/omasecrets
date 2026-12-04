#pragma once

#include <QByteArray>
#include <QByteArrayView>
#include <QString>

#include <optional>

namespace omasecrets {

class VaultFile final {
 public:
  // Reads only a regular, user-owned, owner-only vault file. A missing file
  // returns std::nullopt; malformed or unsafe filesystem state throws.
  [[nodiscard]] static std::optional<QByteArray> read(const QString& path);

  // Copies existing encrypted bytes to a new owner-only file and verifies the
  // copy before a legacy vault is adopted in place.
  [[nodiscard]] static bool backup(const QString& sourcePath,
                                   const QString& backupPath);

  // Writes ciphertext through a mode-0600 temporary file and atomic rename.
  static void write(const QString& path, QByteArrayView ciphertext);
};

}  // namespace omasecrets
