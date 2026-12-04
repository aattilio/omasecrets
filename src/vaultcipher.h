#pragma once

#include "securebytes.h"

#include <QByteArray>
#include <QByteArrayView>

#include <optional>
#include <array>

namespace omasecrets {

class VaultKey final {
 public:
  VaultKey(const VaultKey&) = delete;
  VaultKey& operator=(const VaultKey&) = delete;
  VaultKey(VaultKey&&) noexcept = default;
  VaultKey& operator=(VaultKey&&) noexcept = default;

 private:
  VaultKey(SecureBytes material, std::array<unsigned char, 16> salt,
           quint32 opsLimit, quint64 memLimit);

  SecureBytes m_material;
  std::array<unsigned char, 16> m_salt{};
  quint32 m_opsLimit = 0;
  quint64 m_memLimit = 0;
  friend class VaultCipher;
};

struct SealedVault {
  QByteArray ciphertext;
  VaultKey key;
};

struct OpenedVault {
  SecureBytes plaintext;
  VaultKey key;
};

class VaultCipher final {
 public:
  [[nodiscard]] static bool isNativeCiphertext(QByteArrayView ciphertext);

  // The decrypted document key remains in locked-session memory and is erased
  // when its VaultKey is destroyed. Password and plaintext are views owned by
  // the caller and must be cleared after use.
  [[nodiscard]] static SealedVault seal(QByteArrayView password,
                                        QByteArrayView plaintext);

  // Invalid formats throw; an authentication failure returns std::nullopt.
  [[nodiscard]] static std::optional<OpenedVault> open(
      QByteArrayView password, QByteArrayView ciphertext);

  // Re-encrypts the document with a fresh XChaCha20 nonce, without retaining
  // the password or deriving a new key for every item update.
  [[nodiscard]] static QByteArray reseal(const VaultKey& key,
                                         QByteArrayView plaintext);
};

}  // namespace omasecrets
