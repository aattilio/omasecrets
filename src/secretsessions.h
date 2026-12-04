#pragma once

#include <QByteArray>
#include <QHash>
#include <QString>

#include <memory>

namespace omasecrets {

// Secret Service sessions are scoped to the D-Bus connection that opened them.
// The standard plain and DH/AES transfer algorithms are supported.
class SecretSessions final {
 public:
  [[nodiscard]] QString open(const QString& algorithm, const QByteArray& input,
                             const QString& uniqueBusName, QByteArray* output);
  [[nodiscard]] bool valid(const QString& path,
                           const QString& uniqueBusName) const;
  [[nodiscard]] QByteArray encrypt(const QString& path,
                                   const QString& uniqueBusName,
                                   const QByteArray& plaintext,
                                   QByteArray* parameters) const;
  [[nodiscard]] QByteArray decrypt(const QString& path,
                                   const QString& uniqueBusName,
                                   const QByteArray& parameters,
                                   const QByteArray& ciphertext) const;
  [[nodiscard]] bool close(const QString& path,
                           const QString& uniqueBusName);
  [[nodiscard]] QStringList paths() const;
  void closeOwner(const QString& uniqueBusName);

 private:
  struct Session;
  QHash<QString, std::shared_ptr<Session>> m_sessions;
};

}  // namespace omasecrets
