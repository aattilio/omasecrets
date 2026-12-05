#include "secretservice.h"
#include "legacyserviceimport.h"
#include "secretvalue.h"
#include "vaultlocation.h"

#include <QCoreApplication>
#include <QDBusConnection>
#include <QDBusError>
#include <QDBusMetaType>
#include <QDebug>
#include <QStandardPaths>

#include <csignal>

int main(int argc, char* argv[]) {
  std::signal(SIGPIPE, SIG_IGN);
  qDBusRegisterMetaType<omasecrets::SecretValue>();
  qDBusRegisterMetaType<QMap<QDBusObjectPath, omasecrets::SecretValue>>();
  qDBusRegisterMetaType<QMap<QString, QString>>();
  qDBusRegisterMetaType<QVariantMap>();
  qDBusRegisterMetaType<QList<QDBusObjectPath>>();
  QCoreApplication app(argc, argv);
  QCoreApplication::setApplicationName(QStringLiteral("omasecretsd"));

  auto bus = QDBusConnection::sessionBus();
  if (!bus.isConnected()) {
    qCritical().noquote() << "omasecretsd: cannot connect to the session bus";
    return 1;
  }
  if (!bus.registerService(QStringLiteral("org.omarchy.SecretsDaemon"))) {
    qCritical().noquote() << "omasecretsd: cannot own its activation name:"
                          << bus.lastError().message();
    return 1;
  }
  const bool externalServiceAtStartup =
      omasecrets::externalSecretServicePresent();
  if (!externalServiceAtStartup &&
      !bus.registerService(QStringLiteral("org.freedesktop.secrets"))) {
    qCritical().noquote() << "omasecretsd: cannot own org.freedesktop.secrets:"
                          << bus.lastError().message();
    return 1;
  }
  if (!bus.registerService(QStringLiteral("org.freedesktop.impl.portal.desktop.omasecrets"))) {
    qCritical().noquote() << "omasecretsd: cannot own portal backend service name:"
                          << bus.lastError().message();
    return 1;
  }

  const QString dataDirectory = QStandardPaths::writableLocation(
      QStandardPaths::GenericDataLocation) + QStringLiteral("/omarchy");
  if (dataDirectory.isEmpty()) {
    qCritical().noquote() << "omasecretsd: cannot resolve the user data directory";
    return 1;
  }
  const QString vaultPath = omasecrets::preferredVaultPath();
  omasecrets::SecretService service(std::move(vaultPath),
                                    externalServiceAtStartup);
  if (!bus.registerVirtualObject(QStringLiteral("/org/freedesktop/secrets"),
                                 &service, QDBusConnection::SubPath)) {
    qCritical().noquote() << "omasecretsd: cannot register Secret Service object:"
                          << bus.lastError().message();
    return 1;
  }
  if (!bus.registerVirtualObject(QStringLiteral("/org/freedesktop/portal/desktop"),
                                 &service, QDBusConnection::SingleNode)) {
    qCritical().noquote() << "omasecretsd: cannot register Secret portal object:"
                          << bus.lastError().message();
    return 1;
  }
  if (!bus.connect(QStringLiteral("org.freedesktop.DBus"),
                   QStringLiteral("/org/freedesktop/DBus"),
                   QStringLiteral("org.freedesktop.DBus"),
                   QStringLiteral("NameOwnerChanged"), &service,
                   SLOT(onNameOwnerChanged(QString,QString,QString)))) {
    qCritical().noquote() << "omasecretsd: cannot subscribe to D-Bus name changes:"
                          << bus.lastError().message();
    return 1;
  }
  // Close the race where the external provider releases the standard name
  // after startup detection but before the NameOwnerChanged subscription.
  service.claimServiceNameIfAvailable();
  auto systemBus = QDBusConnection::systemBus();
  if (!systemBus.isConnected() ||
      !systemBus.connect(QStringLiteral("org.freedesktop.login1"),
                         QStringLiteral("/org/freedesktop/login1"),
                         QStringLiteral("org.freedesktop.login1.Manager"),
                         QStringLiteral("PrepareForSleep"), &service,
                         SLOT(onPrepareForSleep(bool)))) {
    qCritical().noquote() << "omasecretsd: cannot subscribe to suspend notifications";
    return 1;
  }
  return app.exec();
}
