#pragma once

#include "securebytes.h"
#include "vaultcipher.h"

#include <QString>

#include <optional>

namespace omasecrets {

class VaultSession final {
 public:
  explicit VaultSession(QString path);
  ~VaultSession();

  VaultSession(const VaultSession&) = delete;
  VaultSession& operator=(const VaultSession&) = delete;

  [[nodiscard]] bool exists() const;
  [[nodiscard]] bool nativeFormatExists() const;
  [[nodiscard]] const QString& path() const;
  [[nodiscard]] bool unlocked() const;
  [[nodiscard]] QByteArrayView document() const;

  void create(SecureBytes password, SecureBytes initialDocument);
  void adoptExisting(SecureBytes password, SecureBytes initialDocument);
  [[nodiscard]] bool unlock(SecureBytes password);
  void replaceDocument(SecureBytes document);
  void lock() noexcept;

 private:
  QString m_path;
  std::optional<VaultKey> m_key;
  SecureBytes m_document;
};

}  // namespace omasecrets
