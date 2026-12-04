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

  // Writes ciphertext through a mode-0600 temporary file and atomic rename.
  static void write(const QString& path, QByteArrayView ciphertext);
};

}  // namespace omasecrets
