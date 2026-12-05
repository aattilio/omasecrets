#include "legacyserviceimport.h"

#include "securebytes.h"

#include <QByteArray>
#include <QScopeGuard>
#include <QtDBus/QDBusArgument>
#include <QtDBus/QDBusConnection>
#include <QtDBus/QDBusConnectionInterface>
#include <QtDBus/QDBusMetaType>
#include <QtDBus/QDBusMessage>
#include <QtDBus/QDBusObjectPath>
#include <QtDBus/QDBusVariant>
#include <QString>
#include <QStringList>
#include <QVariant>
#include <QVariantMap>
#include <QMetaType>

#include <sodium.h>

#include <stdexcept>
#include <string>

namespace omasecrets {
namespace {

constexpr char kServiceName[] = "org.freedesktop.secrets";
constexpr char kRootPath[] = "/org/freedesktop/secrets";
constexpr char kServiceInterface[] = "org.freedesktop.Secret.Service";
constexpr char kCollectionInterface[] = "org.freedesktop.Secret.Collection";
constexpr char kItemInterface[] = "org.freedesktop.Secret.Item";
constexpr char kPropertiesInterface[] = "org.freedesktop.DBus.Properties";

QVariant readProperty(const QString& path, const char* interface,
                      const char* name) {
  auto request = QDBusMessage::createMethodCall(
      QString::fromLatin1(kServiceName), path, QString::fromLatin1(kPropertiesInterface),
      QStringLiteral("Get"));
  request << QString::fromLatin1(interface) << QString::fromLatin1(name);
  const auto reply = QDBusConnection::sessionBus().call(request);
  if (reply.type() != QDBusMessage::ReplyMessage || reply.arguments().isEmpty()) {
    throw std::runtime_error("the running secret service did not answer");
  }
  return reply.arguments().at(0).value<QDBusVariant>().variant();
}

QStringList objectPathList(const QVariant& value) {
  QStringList paths;
  const QVariant unwrapped = value.metaType() == QMetaType::fromType<QDBusVariant>()
                                 ? value.value<QDBusVariant>().variant()
                                 : value;
  if (unwrapped.metaType() == QMetaType::fromType<QDBusArgument>()) {
    const QDBusArgument argument = unwrapped.value<QDBusArgument>();
    argument.beginArray();
    while (!argument.atEnd()) {
      paths.append(argument.asVariant().value<QDBusObjectPath>().path());
    }
    argument.endArray();
    return paths;
  }
  for (const QVariant& entry : unwrapped.toList()) {
    paths.append(entry.value<QDBusObjectPath>().path());
  }
  return paths;
}

QString readStringProperty(const QString& path, const char* interface,
                           const char* name) {
  try {
    return readProperty(path, interface, name).toString();
  } catch (const std::exception&) {
    return {};
  }
}

quint64 readTimeProperty(const QString& path, const char* name) {
  try {
    return readProperty(path, kItemInterface, name).toUInt();
  } catch (const std::exception&) {
    return 0;
  }
}

QMap<QString, QString> readAttributes(const QString& path) {
  QVariant value;
  try {
    value = readProperty(path, kItemInterface, "Attributes");
  } catch (const std::exception&) {
    throw std::runtime_error("a running secret service item's attributes could not be read");
  }
  if (value.metaType() == QMetaType::fromType<QDBusArgument>()) {
    return qdbus_cast<QMap<QString, QString>>(value.value<QDBusArgument>());
  }
  if (value.metaType() != QMetaType::fromType<QVariantMap>()) {
    throw std::runtime_error("a running secret service item's attributes have an invalid type");
  }
  QMap<QString, QString> attributes;
  const QVariantMap map = value.toMap();
  for (auto entry = map.cbegin(); entry != map.cend(); ++entry)
    attributes.insert(entry.key(), entry.value().toString());
  return attributes;
}

// Extracts the (session, parameters, value, contentType) secret structure.
QByteArray secretValue(const QVariant& secret, QString& contentType) {
  const QDBusArgument argument = secret.value<QDBusArgument>();
  argument.beginStructure();
  const QDBusObjectPath session = qdbus_cast<QDBusObjectPath>(argument);
  QByteArray parameters;
  argument >> parameters;
  QByteArray value;
  argument >> value;
  contentType = qdbus_cast<QString>(argument);
  argument.endStructure();
  return value;
}

}  // namespace

bool externalSecretServicePresent() {
  // Environments that scope detection explicitly (test suites, embedded
  // daemons sharing a bus) can turn it off; production leaves it unset.
  const QByteArray ignored = qgetenv("OMASECRETS_IGNORE_RUNNING_SERVICE");
  if (!ignored.isEmpty() && ignored != "0") return false;
  auto* interface = QDBusConnection::sessionBus().interface();
  if (!interface || !interface->isServiceRegistered(QString::fromLatin1(kServiceName))) {
    return false;
  }
  const QDBusReply<QString> owner =
      interface->serviceOwner(QString::fromLatin1(kServiceName));
  if (!owner.isValid()) return false;
  return owner.value() != QDBusConnection::sessionBus().baseService();
}

int importSecretServiceItems(VaultDocument& document) {
  if (!externalSecretServicePresent()) return 0;

  // A plain session keeps the provider from encrypting secrets for transport;
  // the daemon moves the plain bytes straight into the encrypted vault.
  auto openSession = QDBusMessage::createMethodCall(
      QString::fromLatin1(kServiceName), QString::fromLatin1(kRootPath),
      QString::fromLatin1(kServiceInterface), QStringLiteral("OpenSession"));
  openSession << QStringLiteral("plain")
              << QVariant::fromValue(QDBusVariant(QVariant(QStringLiteral(""))));
  const auto opened = QDBusConnection::sessionBus().call(openSession);
  if (opened.type() != QDBusMessage::ReplyMessage || opened.arguments().size() < 2) {
    throw std::runtime_error("the running secret service could not open a migration session");
  }
  const QString sessionPath =
      opened.arguments().at(1).value<QDBusObjectPath>().path();
  if (sessionPath.isEmpty() || sessionPath == QStringLiteral("/")) {
    throw std::runtime_error("the running secret service returned an invalid migration session");
  }
  const auto closeSession = qScopeGuard([sessionPath] {
    auto close = QDBusMessage::createMethodCall(
        QString::fromLatin1(kServiceName), sessionPath,
        QStringLiteral("org.freedesktop.Secret.Session"), QStringLiteral("Close"));
    static_cast<void>(QDBusConnection::sessionBus().call(close));
  });

  QStringList collections;
  try {
    collections = objectPathList(
        readProperty(QString::fromLatin1(kRootPath), kServiceInterface, "Collections"));
  } catch (const std::exception&) {
    throw std::runtime_error("the running secret service collections could not be read");
  }

  int imported = 0;
  for (const QString& collectionPath : collections) {
    const QString label =
        readStringProperty(collectionPath, kCollectionInterface, "Label");
    const QString docCollection = document.createCollection(
        label.isEmpty() ? QStringLiteral("Imported") : label);

    QStringList itemPaths;
    try {
      itemPaths = objectPathList(
          readProperty(collectionPath, kCollectionInterface, "Items"));
    } catch (const std::exception&) {
      throw std::runtime_error("a running secret service collection could not be read");
    }

    // Locked items make a bulk GetSecrets fail on some providers, so fall
    // back to one call per item and keep everything the provider exposes.
    auto secrets = QDBusMessage::createMethodCall(
        QString::fromLatin1(kServiceName), QString::fromLatin1(kRootPath),
        QString::fromLatin1(kServiceInterface), QStringLiteral("GetSecrets"));
    QList<QVariant> itemVariants;
    for (const QString& itemPath : itemPaths) {
      itemVariants.append(QVariant::fromValue(QDBusObjectPath(itemPath)));
    }
    secrets << itemVariants << QVariant::fromValue(QDBusObjectPath(sessionPath));
    auto reply = QDBusConnection::sessionBus().call(secrets);
    QVariantMap secretsByPath;
    if (reply.type() == QDBusMessage::ReplyMessage && !reply.arguments().isEmpty()) {
      const QDBusArgument entries =
          reply.arguments().first().value<QDBusArgument>();
      entries.beginMap();
      while (!entries.atEnd()) {
        entries.beginMapEntry();
        const QDBusObjectPath path = qdbus_cast<QDBusObjectPath>(entries);
        const QVariant secret = entries.asVariant();
        entries.endMapEntry();
        secretsByPath.insert(path.path(), secret);
      }
      entries.endMap();
    } else {
      for (const QString& itemPath : itemPaths) {
        auto single = QDBusMessage::createMethodCall(
            QString::fromLatin1(kServiceName), itemPath,
            QString::fromLatin1(kItemInterface), QStringLiteral("GetSecret"));
        single << QVariant::fromValue(QDBusObjectPath(sessionPath));
        auto itemReply = QDBusConnection::sessionBus().call(single);
        if (itemReply.type() == QDBusMessage::ReplyMessage &&
            !itemReply.arguments().isEmpty()) {
          secretsByPath.insert(itemPath, itemReply.arguments().first());
        }
      }
    }

    if (secretsByPath.size() != itemPaths.size()) {
      throw std::runtime_error("not every running secret service item could be unlocked");
    }

    for (const QString& itemPath : itemPaths) {
      QString contentType;
      QByteArray value;
      try {
        value = secretValue(secretsByPath.value(itemPath), contentType);
      } catch (const std::exception&) {
        throw std::runtime_error("a running secret service item could not be read");
      }
      SecureBytes secret(static_cast<qsizetype>(value.size()));
      std::copy(value.cbegin(), value.cend(), secret.data());
      if (!value.isEmpty()) {
        sodium_memzero(value.data(), static_cast<size_t>(value.size()));
      }
      const QString itemLabel =
          readStringProperty(itemPath, kItemInterface, "Label");
      document.importItem(docCollection, itemLabel, readAttributes(itemPath),
                          contentType.isEmpty() ? QStringLiteral("text/plain")
                                                : contentType,
                          std::move(secret), readTimeProperty(itemPath, "Created"),
                          readTimeProperty(itemPath, "Modified"));
      ++imported;
    }
  }
  return imported;
}

}  // namespace omasecrets
