#pragma once

#include <QByteArray>
#include <QDBusArgument>
#include <QDBusObjectPath>
#include <QString>
#include <QMetaType>

namespace omasecrets {

struct SecretValue final {
  QDBusObjectPath session;
  QByteArray parameters;
  QByteArray value;
  QString contentType;
};

QDBusArgument& operator<<(QDBusArgument& argument, const SecretValue& secret);
const QDBusArgument& operator>>(const QDBusArgument& argument, SecretValue& secret);

}  // namespace omasecrets

Q_DECLARE_METATYPE(omasecrets::SecretValue)
