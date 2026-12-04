#include "secretservice.h"

#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusObjectPath>
#include <QDBusVariant>

#include <stdexcept>

namespace omasecrets {
namespace {

constexpr char kRootPath[] = "/org/freedesktop/secrets";
constexpr char kSessionPrefix[] = "/org/freedesktop/secrets/session/";
constexpr char kServiceInterface[] = "org.freedesktop.Secret.Service";
constexpr char kSessionInterface[] = "org.freedesktop.Secret.Session";

QString serviceIntrospection() {
  return QStringLiteral(
      "<node>"
      "<interface name='org.freedesktop.Secret.Service'>"
      "<method name='OpenSession'>"
      "<arg name='algorithm' type='s' direction='in'/>"
      "<arg name='input' type='v' direction='in'/>"
      "<arg name='output' type='v' direction='out'/>"
      "<arg name='result' type='o' direction='out'/>"
      "</method>"
      "</interface>"
      "<node name='session'/>"
      "</node>");
}

QString sessionIntrospection() {
  return QStringLiteral(
      "<node>"
      "<interface name='org.freedesktop.Secret.Session'>"
      "<method name='Close'/>"
      "</interface>"
      "</node>");
}

QString sessionContainerIntrospection(const QStringList& paths) {
  QString xml = QStringLiteral("<node>");
  const QString prefix = QLatin1String(kSessionPrefix);
  for (const auto& path : paths) {
    if (path.startsWith(prefix)) {
      xml += QStringLiteral("<node name='%1'/>").arg(path.mid(prefix.size()));
    }
  }
  xml += QStringLiteral("</node>");
  return xml;
}

bool sendError(const QDBusMessage& message, const QDBusConnection& connection,
               const QString& name, const QString& text) {
  static_cast<void>(connection.send(message.createErrorReply(name, text)));
  return true;
}

}  // namespace

SecretService::SecretService(QObject* parent) : QDBusVirtualObject(parent) {}

QString SecretService::introspect(const QString& path) const {
  if (path == QLatin1String(kRootPath)) return serviceIntrospection();
  if (path == QLatin1String("/org/freedesktop/secrets/session")) {
    return sessionContainerIntrospection(m_sessions.paths());
  }
  if (path.startsWith(QLatin1String(kSessionPrefix)) &&
      path.mid(static_cast<qsizetype>(sizeof(kSessionPrefix) - 1))
          .indexOf(QLatin1Char('/')) < 0) {
    return sessionIntrospection();
  }
  return QStringLiteral("<node/>");
}

bool SecretService::handleMessage(const QDBusMessage& message,
                                  const QDBusConnection& connection) {
  const QString caller = message.service();
  if (!caller.startsWith(QLatin1Char(':'))) {
    return sendError(message, connection,
                     QStringLiteral("org.freedesktop.DBus.Error.AccessDenied"),
                     QStringLiteral("Secret Service requires an authenticated bus caller"));
  }

  if (message.path() == QLatin1String(kRootPath) &&
      message.interface() == QLatin1String(kServiceInterface) &&
      message.member() == QStringLiteral("OpenSession")) {
    const auto arguments = message.arguments();
    if (arguments.size() != 2 || !arguments.at(0).canConvert<QString>()) {
      return sendError(message, connection,
                       QStringLiteral("org.freedesktop.DBus.Error.InvalidArgs"),
                       QStringLiteral("OpenSession expects an algorithm and input variant"));
    }
    QVariant input = arguments.at(1);
    if (input.metaType() == QMetaType::fromType<QDBusVariant>()) {
      input = input.value<QDBusVariant>().variant();
    }
    try {
      const auto path = m_sessions.open(arguments.at(0).toString(), caller);
      const QList<QVariant> output{
          QVariant::fromValue(QDBusVariant(input)),
          QVariant::fromValue(QDBusObjectPath(path))};
      static_cast<void>(connection.send(message.createReply(output)));
      return true;
    } catch (const std::invalid_argument& error) {
      return sendError(message, connection,
                       QStringLiteral("org.freedesktop.Secret.Error.NotSupported"),
                       QString::fromUtf8(error.what()));
    }
  }

  if (message.interface() == QLatin1String(kSessionInterface) &&
      message.member() == QStringLiteral("Close") &&
      message.path().startsWith(QLatin1String(kSessionPrefix))) {
    if (!m_sessions.close(message.path(), caller)) {
      return sendError(message, connection,
                       QStringLiteral("org.freedesktop.Secret.Error.NoSession"),
                       QStringLiteral("session does not belong to this caller"));
    }
    static_cast<void>(connection.send(message.createReply()));
    return true;
  }

  return false;
}

void SecretService::onNameOwnerChanged(const QString& name,
                                      const QString& oldOwner,
                                      const QString& newOwner) {
  Q_UNUSED(name);
  if (!oldOwner.isEmpty() && newOwner.isEmpty()) {
    m_sessions.closeOwner(oldOwner);
  }
}

}  // namespace omasecrets
