#include "secretsessions.h"

#include <QUuid>

#include <stdexcept>

namespace omasecrets {

QString SecretSessions::open(const QString& algorithm,
                             const QString& uniqueBusName) {
  if (uniqueBusName.isEmpty() || !uniqueBusName.startsWith(QLatin1Char(':'))) {
    throw std::invalid_argument("Secret Service session requires an authenticated D-Bus caller");
  }
  if (algorithm != QStringLiteral("plain")) {
    throw std::invalid_argument("unsupported Secret Service session algorithm");
  }
  const QString path = QStringLiteral("/org/freedesktop/secrets/session/s%1")
                           .arg(QUuid::createUuid().toString(QUuid::Id128));
  m_ownersByPath.insert(path, uniqueBusName);
  return path;
}

bool SecretSessions::valid(const QString& path,
                           const QString& uniqueBusName) const {
  return m_ownersByPath.value(path) == uniqueBusName &&
         m_ownersByPath.contains(path);
}

bool SecretSessions::close(const QString& path,
                           const QString& uniqueBusName) {
  if (!valid(path, uniqueBusName)) return false;
  m_ownersByPath.remove(path);
  return true;
}

QStringList SecretSessions::paths() const {
  return m_ownersByPath.keys();
}

void SecretSessions::closeOwner(const QString& uniqueBusName) {
  for (auto it = m_ownersByPath.begin(); it != m_ownersByPath.end();) {
    if (it.value() == uniqueBusName) it = m_ownersByPath.erase(it);
    else ++it;
  }
}

}  // namespace omasecrets
