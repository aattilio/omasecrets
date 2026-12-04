#include "secretservice.h"

#include <QCoreApplication>
#include <QDBusConnection>
#include <QDBusError>
#include <QDebug>

int main(int argc, char* argv[]) {
  QCoreApplication app(argc, argv);
  QCoreApplication::setApplicationName(QStringLiteral("omasecretsd"));

  auto bus = QDBusConnection::sessionBus();
  if (!bus.isConnected()) {
    qCritical().noquote() << "omasecretsd: cannot connect to the session bus";
    return 1;
  }
  if (!bus.registerService(QStringLiteral("org.freedesktop.secrets"))) {
    qCritical().noquote() << "omasecretsd: cannot own org.freedesktop.secrets:"
                          << bus.lastError().message();
    return 1;
  }

  omasecrets::SecretService service;
  if (!bus.registerVirtualObject(QStringLiteral("/org/freedesktop/secrets"),
                                 &service, QDBusConnection::SubPath)) {
    qCritical().noquote() << "omasecretsd: cannot register Secret Service object:"
                          << bus.lastError().message();
    return 1;
  }
  bus.connect(QStringLiteral("org.freedesktop.DBus"),
              QStringLiteral("/org/freedesktop/DBus"),
              QStringLiteral("org.freedesktop.DBus"),
              QStringLiteral("NameOwnerChanged"), &service,
              SLOT(onNameOwnerChanged(QString,QString,QString)));
  return app.exec();
}
