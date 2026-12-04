#pragma once

#include <QString>

#include <QHash>

namespace omasecrets {

// Secret Service sessions are scoped to the D-Bus connection that opened them.
// The initial implementation supports the required `plain` algorithm; other
// algorithms must be explicitly rejected until implemented.
class SecretSessions final {
 public:
  [[nodiscard]] QString open(const QString& algorithm,
                             const QString& uniqueBusName);
  [[nodiscard]] bool valid(const QString& path,
                           const QString& uniqueBusName) const;
  [[nodiscard]] bool close(const QString& path,
                           const QString& uniqueBusName);
  [[nodiscard]] QStringList paths() const;
  void closeOwner(const QString& uniqueBusName);

 private:
  QHash<QString, QString> m_ownersByPath;
};

}  // namespace omasecrets
