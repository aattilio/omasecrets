#include "unlockcontroller.h"

#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusPendingCall>
#include <QVariantMap>

#include <sodium.h>

#include <utility>

namespace omasecrets {
namespace {

constexpr char kService[] = "org.omarchy.SecretsDaemon";
constexpr char kPath[] = "/org/freedesktop/secrets";
constexpr char kInterface[] = "org.omarchy.Secrets1";
constexpr char kUnlockService[] = "org.omarchy.SecretsUnlock";
constexpr char kUnlockPath[] = "/org/omarchy/SecretsUnlock";

void wipe(QByteArray& value) {
  if (!value.isEmpty()) {
    sodium_memzero(value.data(), static_cast<size_t>(value.size()));
    value.clear();
  }
}

void wipe(QString& value) {
  if (!value.isEmpty()) {
    sodium_memzero(value.data(), static_cast<size_t>(value.size()) * sizeof(QChar));
    value.clear();
  }
}

QDBusMessage call(const QString& method, const QList<QVariant>& arguments = {}) {
  auto request = QDBusMessage::createMethodCall(
      QLatin1String(kService), QLatin1String(kPath), QLatin1String(kInterface), method);
  request.setArguments(arguments);
  return QDBusConnection::sessionBus().call(request, QDBus::Block, 30000);
}

}  // namespace

UnlockController::UnlockController(QObject* parent) : QObject(parent) {}

QString UnlockController::error() const { return m_error; }

void UnlockController::setWindow(QWindow* window) { m_window = window; }

void UnlockController::Present() {
  if (!m_window) return;
  m_window->setVisible(true);
  m_window->raise();
  m_window->requestActivate();
}

void UnlockController::cancel() {
  auto request = QDBusMessage::createMethodCall(
      QLatin1String(kService), QLatin1String(kPath), QLatin1String(kInterface),
      QStringLiteral("CancelUnlock"));
  static_cast<void>(QDBusConnection::sessionBus().asyncCall(request));
}

void UnlockController::setError(QString error) {
  if (m_error == error) return;
  m_error = std::move(error);
  emit errorChanged();
}

QVariantMap UnlockController::status() {
  const auto reply = call(QStringLiteral("Status"));
  if (reply.type() == QDBusMessage::ErrorMessage || reply.arguments().size() != 4) {
    setError(QStringLiteral("Omasecrets could not be contacted."));
    return {{QStringLiteral("ok"), false}};
  }
  m_initialized = reply.arguments().at(0).toBool();
  const bool unlocked = reply.arguments().at(1).toBool();
  m_hasLegacyVault = reply.arguments().at(2).toBool();
  m_hasLegacyKeyrings = reply.arguments().at(3).toBool();
  setError({});
  return {{QStringLiteral("ok"), true},
          {QStringLiteral("initialized"), m_initialized},
          {QStringLiteral("legacyVault"), m_hasLegacyVault},
          {QStringLiteral("legacyKeyrings"), m_hasLegacyKeyrings},
          {QStringLiteral("unlocked"), unlocked}};
}

bool UnlockController::submit(QString password, QString confirmation) {
  QByteArray passwordBytes = password.toUtf8();
  QByteArray confirmationBytes = confirmation.toUtf8();
  wipe(password);
  wipe(confirmation);

  if (passwordBytes.isEmpty() || passwordBytes.size() > 1024) {
    wipe(passwordBytes);
    wipe(confirmationBytes);
    setError(QStringLiteral("Enter a password of up to 1024 bytes."));
    return false;
  }
  if (!m_initialized && !m_hasLegacyVault && !m_hasLegacyKeyrings &&
      (passwordBytes.size() != confirmationBytes.size() ||
       sodium_memcmp(passwordBytes.constData(), confirmationBytes.constData(),
                     static_cast<size_t>(passwordBytes.size())) != 0)) {
    wipe(passwordBytes);
    wipe(confirmationBytes);
    setError(QStringLiteral("The passwords do not match."));
    return false;
  }
  wipe(confirmationBytes);

  const QString method = m_initialized ? QStringLiteral("Unlock")
                           : (m_hasLegacyVault || m_hasLegacyKeyrings)
                                 ? QStringLiteral("ImportLegacy")
                                 : QStringLiteral("Initialize");
  const auto reply = call(method,
                          {QVariant::fromValue(passwordBytes)});
  wipe(passwordBytes);
  if (reply.type() == QDBusMessage::ErrorMessage) {
    setError(method == QStringLiteral("ImportLegacy")
                 ? QStringLiteral("The password was not accepted or the stored data could not be opened. Existing files are unchanged.")
                 : reply.errorMessage());
    return false;
  }
  if (reply.arguments().size() != 1 || !reply.arguments().at(0).toBool()) {
    setError(m_initialized ? QStringLiteral("That password did not unlock your saved secrets.")
              : (m_hasLegacyVault || m_hasLegacyKeyrings)
                    ? QStringLiteral("The password was not accepted or the stored data could not be opened. Existing files are unchanged.")
                    : QStringLiteral("Your saved secrets could not be initialized."));
    return false;
  }
  setError({});
  return true;
}

}  // namespace omasecrets
