#pragma once

#include "securebytes.h"

#include <QByteArray>
#include <QByteArrayView>

#include <optional>

namespace omasecrets {

class VaultCipher final {
 public:
  // Returns a versioned ciphertext blob. The password and plaintext are views
  // and remain the caller's responsibility to clear after use.
  [[nodiscard]] static QByteArray seal(QByteArrayView password,
                                       QByteArrayView plaintext);

  // Invalid formats throw; an authentication failure returns std::nullopt.
  [[nodiscard]] static std::optional<SecureBytes> open(
      QByteArrayView password, QByteArrayView ciphertext);
};

}  // namespace omasecrets
