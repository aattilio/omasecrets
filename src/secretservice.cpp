#include "secretservice.h"

#include "securebytes.h"
#include "gnomekeyringmigration.h"
#include "legacyserviceimport.h"
#include "legacyvaults.h"
#include "rosecmigration.h"
#include "secretvalue.h"
#include "vaultfile.h"
#include "vaultlocation.h"

#include <QDBusConnection>
#include <QDBusConnectionInterface>
#include <QDBusMessage>
#include <QDBusObjectPath>
#include <QDBusReply>
#include <QDBusUnixFileDescriptor>
#include <QDBusVariant>
#include <QUuid>

#include <sodium.h>

#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdexcept>
#include <utility>
#include <unistd.h>

namespace omasecrets {
namespace {

constexpr char kRootPath[] = "/org/freedesktop/secrets";
constexpr char kPortalPath[] = "/org/freedesktop/portal/desktop";
constexpr char kPortalRequestPrefix[] = "/org/freedesktop/portal/desktop/request/";
constexpr char kPortalRequestInterface[] = "org.freedesktop.impl.portal.Request";
constexpr char kAliasPrefix[] = "/org/freedesktop/secrets/aliases/";
constexpr char kPromptContainerPath[] = "/org/freedesktop/secrets/prompt";
constexpr char kPromptPrefix[] = "/org/freedesktop/secrets/prompt/";
constexpr char kSessionPrefix[] = "/org/freedesktop/secrets/session/";
constexpr char kServiceInterface[] = "org.freedesktop.Secret.Service";
constexpr char kSessionInterface[] = "org.freedesktop.Secret.Session";
constexpr qsizetype kMaxPendingPrompts = 32;
constexpr qsizetype kMaxPendingSearches = 64;
constexpr qsizetype kMaxPendingRequests = 64;
constexpr int kPortalSecretWriteTimeoutMs = 250;

// The portal supplies this descriptor. A full pipe must not stall D-Bus
// dispatch, and a pipe without a reader must not deliver SIGPIPE to the daemon.
bool writePortalSecret(int descriptor, QByteArrayView secret) noexcept {
  const int originalFlags = ::fcntl(descriptor, F_GETFL);
  if (originalFlags < 0) return false;

  sigset_t blockedSignals;
  sigset_t originalSignalMask;
  sigset_t pendingSignals;
  if (::sigemptyset(&blockedSignals) != 0 ||
      ::sigaddset(&blockedSignals, SIGPIPE) != 0 ||
      ::pthread_sigmask(SIG_BLOCK, &blockedSignals, &originalSignalMask) != 0) {
    return false;
  }
  if (::sigpending(&pendingSignals) != 0) {
    static_cast<void>(::pthread_sigmask(SIG_SETMASK, &originalSignalMask, nullptr));
    return false;
  }
  const bool sigpipeWasPending = ::sigismember(&pendingSignals, SIGPIPE) == 1;
  const bool changeNonblocking = (originalFlags & O_NONBLOCK) == 0;
  // File status flags are shared with the caller's duplicate, so restore the
  // original blocking mode after the bounded write.
  if (changeNonblocking && ::fcntl(descriptor, F_SETFL, originalFlags | O_NONBLOCK) < 0) {
    static_cast<void>(::pthread_sigmask(SIG_SETMASK, &originalSignalMask, nullptr));
    return false;
  }

  QElapsedTimer elapsed;
  elapsed.start();
  size_t written = 0;
  bool brokenPipe = false;
  while (written < static_cast<size_t>(secret.size())) {
    if (elapsed.elapsed() >= kPortalSecretWriteTimeoutMs) break;

    const auto count = ::write(descriptor, secret.data() + written,
                               static_cast<size_t>(secret.size()) - written);
    if (count > 0) {
      written += static_cast<size_t>(count);
      continue;
    }
    if (count < 0 && errno == EINTR) continue;
    if (count < 0 && errno == EPIPE) {
      brokenPipe = true;
      break;
    }
    if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      const auto remaining = kPortalSecretWriteTimeoutMs - elapsed.elapsed();
      if (remaining <= 0) break;

      pollfd writable{descriptor, POLLOUT, 0};
      int pollResult;
      do {
        pollResult = ::poll(&writable, 1, remaining);
      } while (pollResult < 0 && errno == EINTR &&
               elapsed.elapsed() < kPortalSecretWriteTimeoutMs);
      if (pollResult <= 0 || (writable.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) break;
      continue;
    }
    break;
  }

  if (changeNonblocking) {
    const int currentFlags = ::fcntl(descriptor, F_GETFL);
    if (currentFlags < 0 ||
        ::fcntl(descriptor, F_SETFL, currentFlags & ~O_NONBLOCK) < 0) {
      written = 0;
    }
  }

  if (brokenPipe && !sigpipeWasPending) {
    sigset_t pendingAfterWrite;
    if (::sigpending(&pendingAfterWrite) == 0 &&
        ::sigismember(&pendingAfterWrite, SIGPIPE) == 1) {
      const timespec noWait{};
      static_cast<void>(::sigtimedwait(&blockedSignals, nullptr, &noWait));
    }
  }
  if (::pthread_sigmask(SIG_SETMASK, &originalSignalMask, nullptr) != 0) return false;
  return written == static_cast<size_t>(secret.size());
}

QString serviceIntrospection() {
  return QStringLiteral(
      "<node>"
      "<interface name='org.omarchy.Secrets1'>"
      "<method name='Status'>"
      "<arg name='initialized' type='b' direction='out'/>"
      "<arg name='unlocked' type='b' direction='out'/>"
      "<arg name='legacyVault' type='b' direction='out'/>"
      "<arg name='legacyKeyrings' type='b' direction='out'/>"
      "</method>"
      "<method name='Initialize'>"
      "<arg name='password' type='ay' direction='in'/>"
      "<arg name='created' type='b' direction='out'/>"
      "</method>"
      "<method name='ImportLegacy'>"
      "<arg name='password' type='ay' direction='in'/>"
      "<arg name='imported' type='b' direction='out'/>"
      "</method>"
      "<method name='ImportRosec'>"
      "<arg name='password' type='ay' direction='in'/>"
      "<arg name='imported' type='b' direction='out'/>"
      "</method>"
      "<method name='ImportGnomeKeyring'>"
      "<arg name='password' type='ay' direction='in'/>"
      "<arg name='imported' type='b' direction='out'/>"
      "</method>"
      "<method name='Unlock'>"
      "<arg name='password' type='ay' direction='in'/>"
      "<arg name='unlocked' type='b' direction='out'/>"
      "</method>"
      "<method name='CancelUnlock'/>"
      "<method name='Lock'/>"
      "</interface>"
      "<interface name='org.freedesktop.Secret.Service'>"
      "<method name='OpenSession'>"
      "<arg name='algorithm' type='s' direction='in'/>"
      "<arg name='input' type='v' direction='in'/>"
      "<arg name='output' type='v' direction='out'/>"
      "<arg name='result' type='o' direction='out'/>"
      "</method>"
      "<method name='SearchItems'>"
      "<arg name='attributes' type='a{ss}' direction='in'/>"
      "<arg name='unlocked' type='ao' direction='out'/>"
      "<arg name='locked' type='ao' direction='out'/>"
      "</method>"
      "<method name='Unlock'><arg name='objects' type='ao' direction='in'/>"
      "<arg name='unlocked' type='ao' direction='out'/><arg name='prompt' type='o' direction='out'/></method>"
      "<method name='Lock'><arg name='objects' type='ao' direction='in'/>"
      "<arg name='locked' type='ao' direction='out'/><arg name='prompt' type='o' direction='out'/></method>"
      "<method name='ReadAlias'>"
      "<arg name='name' type='s' direction='in'/>"
      "<arg name='collection' type='o' direction='out'/>"
      "</method>"
      "<method name='SetAlias'>"
      "<arg name='name' type='s' direction='in'/>"
      "<arg name='collection' type='o' direction='in'/>"
      "</method>"
      "<method name='CreateCollection'>"
      "<arg name='properties' type='a{sv}' direction='in'/>"
      "<arg name='alias' type='s' direction='in'/>"
      "<arg name='collection' type='o' direction='out'/>"
      "<arg name='prompt' type='o' direction='out'/>"
      "</method>"
      "<method name='GetSecrets'>"
      "<arg name='items' type='ao' direction='in'/>"
      "<arg name='session' type='o' direction='in'/>"
      "<arg name='secrets' type='a{o(oayays)}' direction='out'/>"
      "</method>"
      "<signal name='CollectionCreated'><arg name='collection' type='o'/></signal>"
      "<signal name='CollectionDeleted'><arg name='collection' type='o'/></signal>"
      "<property name='Collections' type='ao' access='read'/>"
      "</interface>"
      "<interface name='org.freedesktop.DBus.Properties'>"
      "<method name='Get'><arg name='interface' type='s' direction='in'/>"
      "<arg name='property' type='s' direction='in'/>"
      "<arg name='value' type='v' direction='out'/></method>"
      "<method name='GetAll'><arg name='interface' type='s' direction='in'/>"
      "<arg name='properties' type='a{sv}' direction='out'/></method>"
      "</interface>"
      "<node name='session'/><node name='collection'/><node name='aliases'/><node name='prompt'/>"
      "</node>");
}

QString promptIntrospection() {
  return QStringLiteral(
      "<node><interface name='org.freedesktop.Secret.Prompt'>"
      "<method name='Prompt'><arg name='window-id' type='s' direction='in'/></method>"
      "<method name='Dismiss'/><signal name='Completed'>"
      "<arg name='dismissed' type='b'/><arg name='result' type='v'/></signal>"
      "</interface></node>");
}

QString portalIntrospection() {
  return QStringLiteral(
      "<node><interface name='org.freedesktop.impl.portal.Secret'>"
      "<method name='RetrieveSecret'>"
      "<arg name='handle' type='o' direction='in'/><arg name='app_id' type='s' direction='in'/>"
      "<arg name='fd' type='h' direction='in'/><arg name='options' type='a{sv}' direction='in'/>"
      "<arg name='response' type='u' direction='out'/><arg name='results' type='a{sv}' direction='out'/>"
      "</method><property name='version' type='u' access='read'/>"
      "</interface><interface name='org.freedesktop.DBus.Properties'>"
      "<method name='Get'><arg name='interface' type='s' direction='in'/>"
      "<arg name='property' type='s' direction='in'/><arg name='value' type='v' direction='out'/></method>"
      "<method name='GetAll'><arg name='interface' type='s' direction='in'/>"
      "<arg name='properties' type='a{sv}' direction='out'/></method>"
      "</interface></node>");
}

QString portalRequestIntrospection() {
  return QStringLiteral(
      "<node><interface name='org.freedesktop.impl.portal.Request'>"
      "<method name='Close'/><signal name='Created'/>"
      "<property name='version' type='u' access='read'/>"
      "</interface></node>");
}

QString collectionIntrospection(const QStringList& items) {
  QString xml = QStringLiteral(
      "<node><interface name='org.freedesktop.Secret.Collection'>"
      "<method name='Delete'><arg name='prompt' type='o' direction='out'/></method>"
      "<method name='SearchItems'><arg name='attributes' type='a{ss}' direction='in'/>"
      "<arg name='results' type='ao' direction='out'/></method>"
      "<method name='CreateItem'><arg name='properties' type='a{sv}' direction='in'/>"
      "<arg name='secret' type='(oayays)' direction='in'/>"
      "<arg name='replace' type='b' direction='in'/>"
      "<arg name='item' type='o' direction='out'/>"
      "<arg name='prompt' type='o' direction='out'/></method>"
      "<signal name='ItemCreated'><arg name='item' type='o'/></signal>"
      "<signal name='ItemChanged'><arg name='item' type='o'/></signal>"
      "<signal name='ItemDeleted'><arg name='item' type='o'/></signal>"
      "<property name='Items' type='ao' access='read'/>"
      "<property name='Label' type='s' access='readwrite'/>"
      "<property name='Locked' type='b' access='read'/>"
      "<property name='Created' type='t' access='read'/>"
      "<property name='Modified' type='t' access='read'/>"
      "</interface><interface name='org.freedesktop.DBus.Properties'>"
      "<method name='Get'><arg name='interface' type='s' direction='in'/>"
      "<arg name='property' type='s' direction='in'/><arg name='value' type='v' direction='out'/></method>"
      "<method name='Set'><arg name='interface' type='s' direction='in'/>"
      "<arg name='property' type='s' direction='in'/><arg name='value' type='v' direction='in'/></method>"
      "<method name='GetAll'><arg name='interface' type='s' direction='in'/>"
      "<arg name='properties' type='a{sv}' direction='out'/></method>"
      "</interface>");
  const QString prefix = QStringLiteral("/org/freedesktop/secrets/collection/");
  for (const auto& path : items) {
    if (path.startsWith(prefix)) {
      const auto relative = path.mid(prefix.size());
      if (relative.contains(QLatin1Char('/'))) {
        xml += QStringLiteral("<node name='%1'/>").arg(relative.section(QLatin1Char('/'), -1));
      }
    }
  }
  xml += QStringLiteral("</node>");
  return xml;
}

QString itemIntrospection() {
  return QStringLiteral(
      "<node><interface name='org.freedesktop.Secret.Item'>"
      "<method name='Delete'><arg name='prompt' type='o' direction='out'/></method>"
      "<method name='GetSecret'><arg name='session' type='o' direction='in'/>"
      "<arg name='secret' type='(oayays)' direction='out'/></method>"
      "<method name='SetSecret'><arg name='secret' type='(oayays)' direction='in'/></method>"
      "<signal name='ItemChanged'/>"
      "<property name='Locked' type='b' access='read'/>"
      "<property name='Attributes' type='a{ss}' access='readwrite'/>"
      "<property name='Label' type='s' access='readwrite'/>"
      "<property name='Created' type='t' access='read'/>"
      "<property name='Modified' type='t' access='read'/>"
      "</interface><interface name='org.freedesktop.DBus.Properties'>"
      "<method name='Get'><arg name='interface' type='s' direction='in'/>"
      "<arg name='property' type='s' direction='in'/><arg name='value' type='v' direction='out'/></method>"
      "<method name='Set'><arg name='interface' type='s' direction='in'/>"
      "<arg name='property' type='s' direction='in'/><arg name='value' type='v' direction='in'/></method>"
      "<method name='GetAll'><arg name='interface' type='s' direction='in'/>"
      "<arg name='properties' type='a{sv}' direction='out'/></method>"
      "</interface></node>");
}

QVariant unwrappedVariant(QVariant value) {
  if (value.metaType() == QMetaType::fromType<QDBusVariant>()) {
    return value.value<QDBusVariant>().variant();
  }
  return value;
}

template <typename Map>
bool isDbusMap(const QVariant& value) {
  return value.canConvert<Map>() ||
         value.metaType() == QMetaType::fromType<QDBusArgument>();
}

template <typename Map>
Map dbusMap(const QVariant& value) {
  if (value.metaType() == QMetaType::fromType<QDBusArgument>()) {
    return qdbus_cast<Map>(value.value<QDBusArgument>());
  }
  return value.value<Map>();
}

template <typename Value>
bool isDbusValue(const QVariant& value) {
  return value.canConvert<Value>() ||
         value.metaType() == QMetaType::fromType<QDBusArgument>();
}

template <typename Value>
Value dbusValue(const QVariant& value) {
  if (value.metaType() == QMetaType::fromType<QDBusArgument>()) {
    return qdbus_cast<Value>(value.value<QDBusArgument>());
  }
  return value.value<Value>();
}

QList<QDBusObjectPath> objectPaths(const QStringList& paths) {
  QList<QDBusObjectPath> result;
  result.reserve(paths.size());
  for (const auto& path : paths) result.append(QDBusObjectPath(path));
  return result;
}

QString collectionPathForItem(const QString& itemPath) {
  const auto separator = itemPath.lastIndexOf(QLatin1Char('/'));
  return separator <= 0 ? QString{} : itemPath.left(separator);
}

SecureBytes copySecret(const SecureBytes& source) {
  SecureBytes copy(source.size());
  if (!source.isEmpty()) {
    const auto view = source.view();
    std::copy(view.begin(), view.end(), copy.data());
  }
  return copy;
}

void wipeSecretValue(SecretValue& secret) {
  if (!secret.value.isEmpty()) {
    sodium_memzero(secret.value.data(), static_cast<size_t>(secret.value.size()));
  }
  if (!secret.parameters.isEmpty()) {
    sodium_memzero(secret.parameters.data(), static_cast<size_t>(secret.parameters.size()));
  }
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

bool isUnlockUiCaller(const QDBusMessage& message,
                      const QDBusConnection& connection) {
  auto* interface = connection.interface();
  if (!interface) return false;
  const auto owner = interface->serviceOwner(QStringLiteral("org.omarchy.SecretsUnlock"));
  return owner.isValid() && owner.value() == message.service();
}

}  // namespace

SecretService::SecretService(QString vaultPath, bool externalServiceAtStartup,
                             QObject* parent)
    : QDBusVirtualObject(parent),
      m_vault(std::move(vaultPath)),
      m_externalServiceAtStartup(externalServiceAtStartup) {
  m_unlockClock.start();
}

bool SecretService::initializeVault(QByteArray password) {
  if (password.isEmpty() || password.size() > 1024) {
    if (!password.isEmpty()) {
      sodium_memzero(password.data(), static_cast<size_t>(password.size()));
    }
    return false;
  }
  SecureBytes securePassword(password.size());
  std::copy(password.cbegin(), password.cend(), securePassword.data());
  sodium_memzero(password.data(), static_cast<size_t>(password.size()));
  if (hasExistingLegacyVaults() || m_externalServiceAtStartup) return false;
  if (m_vault.exists()) return false;
  auto document = VaultDocument::empty();
  auto encoded = document.serialize();
  m_vault.create(std::move(securePassword), std::move(encoded));
  m_document.emplace(std::move(document));
  return true;
}

bool SecretService::importRosecVault(QByteArray password) {
  if (password.isEmpty() || password.size() > 1024) {
    if (!password.isEmpty()) sodium_memzero(password.data(), static_cast<size_t>(password.size()));
    return false;
  }
  bool nativeVaultExists = false;
  try {
    nativeVaultExists = m_vault.nativeFormatExists();
  } catch (...) {
    sodium_memzero(password.data(), static_cast<size_t>(password.size()));
    throw;
  }
  if (nativeVaultExists) {
    sodium_memzero(password.data(), static_cast<size_t>(password.size()));
    return false;
  }
  const qint64 now = m_unlockClock.elapsed();
  if (now < m_nextUnlockAttemptMs) {
    sodium_memzero(password.data(), static_cast<size_t>(password.size()));
    return false;
  }
  SecureBytes securePassword(password.size());
  std::copy(password.cbegin(), password.cend(), securePassword.data());
  sodium_memzero(password.data(), static_cast<size_t>(password.size()));
  const auto providers = configuredLegacyVaults();
  const auto primaryPath = primaryLegacyVaultPath();
  if (primaryPath.isEmpty() || primaryPath != m_vault.path()) {
    throw std::runtime_error("the existing vault could not be adopted in place");
  }
  VaultDocument document = [&] {
    try {
      return omasecrets::importRosecVaults(providers, securePassword.view());
    } catch (...) {
      m_failedUnlockAttempts = std::min(m_failedUnlockAttempts + 1, 7);
      const qint64 failedAt = m_unlockClock.elapsed();
      const qint64 delayMs = std::min<qint64>(
          60'000, 1'000LL << std::min(m_failedUnlockAttempts - 1, 6));
      m_nextUnlockAttemptMs = failedAt + delayMs;
      throw;
    }
  }();
  const auto keyrings = existingGnomeKeyrings();
  if (!keyrings.isEmpty()) {
    document.mergeFrom(omasecrets::importGnomeKeyrings(keyrings, securePassword.view()));
  }
  static_cast<void>(omasecrets::importSecretServiceItems(document));
  const auto backupPath = m_vault.path() + QStringLiteral(".rosec-original-") +
                          QUuid::createUuid().toString(QUuid::Id128) + QStringLiteral(".vault");
  if (!VaultFile::backup(m_vault.path(), backupPath)) {
    throw std::runtime_error("the original vault could not be backed up");
  }
  rememberVaultPath(m_vault.path());
  SecureBytes vaultPassword(securePassword.size());
  std::copy(securePassword.view().cbegin(), securePassword.view().cend(), vaultPassword.data());
  auto encoded = document.serialize();
  m_vault.adoptExisting(std::move(vaultPassword), std::move(encoded));
  m_document.emplace(std::move(document));
  m_failedUnlockAttempts = 0;
  m_nextUnlockAttemptMs = 0;
  emitLockStateChanged(false);
  return true;
}

bool SecretService::importGnomeKeyringVault(QByteArray password) {
  if (password.isEmpty() || password.size() > 1024) {
    if (!password.isEmpty()) sodium_memzero(password.data(), static_cast<size_t>(password.size()));
    return false;
  }
  // A vault already in place is never replaced by an import; the GNOME
  // Keyring files themselves are only ever read.
  if (m_vault.exists()) {
    sodium_memzero(password.data(), static_cast<size_t>(password.size()));
    return false;
  }
  const qint64 now = m_unlockClock.elapsed();
  if (now < m_nextUnlockAttemptMs) {
    sodium_memzero(password.data(), static_cast<size_t>(password.size()));
    return false;
  }
  SecureBytes securePassword(password.size());
  std::copy(password.cbegin(), password.cend(), securePassword.data());
  sodium_memzero(password.data(), static_cast<size_t>(password.size()));
  const auto keyrings = existingGnomeKeyrings();
  VaultDocument document = [&] {
    try {
      return omasecrets::importGnomeKeyrings(keyrings, securePassword.view());
    } catch (...) {
      m_failedUnlockAttempts = std::min(m_failedUnlockAttempts + 1, 7);
      const qint64 failedAt = m_unlockClock.elapsed();
      const qint64 delayMs = std::min<qint64>(
          60'000, 1'000LL << std::min(m_failedUnlockAttempts - 1, 6));
      m_nextUnlockAttemptMs = failedAt + delayMs;
      throw;
    }
  }();
  static_cast<void>(omasecrets::importSecretServiceItems(document));
  SecureBytes vaultPassword(securePassword.size());
  std::copy(securePassword.view().cbegin(), securePassword.view().cend(), vaultPassword.data());
  auto encoded = document.serialize();
  m_vault.create(std::move(vaultPassword), std::move(encoded));
  m_document.emplace(std::move(document));
  m_failedUnlockAttempts = 0;
  m_nextUnlockAttemptMs = 0;
  emitLockStateChanged(false);
  return true;
}

bool SecretService::importLegacyVault(QByteArray password) {
  // Prefer encrypted keyring files when present. A stale legacy-provider
  // configuration must not send the user's keyring password to an unrelated
  // vault importer or block migration after that provider is uninstalled.
  if (!existingGnomeKeyrings().isEmpty()) {
    return importGnomeKeyringVault(std::move(password));
  }
  if (!configuredLegacyVaults().isEmpty()) {
    return importRosecVault(std::move(password));
  }
  return importRunningServiceVault(std::move(password));
}

bool SecretService::importRunningServiceVault(QByteArray password) {
  if (password.isEmpty() || password.size() > 1024) {
    if (!password.isEmpty()) sodium_memzero(password.data(), static_cast<size_t>(password.size()));
    return false;
  }
  if (m_vault.exists()) {
    sodium_memzero(password.data(), static_cast<size_t>(password.size()));
    return false;
  }
  const qint64 now = m_unlockClock.elapsed();
  if (now < m_nextUnlockAttemptMs) {
    sodium_memzero(password.data(), static_cast<size_t>(password.size()));
    return false;
  }
  SecureBytes securePassword(password.size());
  std::copy(password.cbegin(), password.cend(), securePassword.data());
  sodium_memzero(password.data(), static_cast<size_t>(password.size()));
  VaultDocument document = VaultDocument::empty();
  const int imported = omasecrets::importSecretServiceItems(document);
  if (imported == 0) {
    return false;
  }
  SecureBytes vaultPassword(securePassword.size());
  std::copy(securePassword.view().cbegin(), securePassword.view().cend(), vaultPassword.data());
  auto encoded = document.serialize();
  m_vault.create(std::move(vaultPassword), std::move(encoded));
  m_document.emplace(std::move(document));
  m_failedUnlockAttempts = 0;
  m_nextUnlockAttemptMs = 0;
  rememberVaultPath(m_vault.path());
  emitLockStateChanged(false);
  return true;
}

bool SecretService::unlockVault(QByteArray password) {
  if (m_vault.unlocked()) {
    if (!password.isEmpty()) {
      sodium_memzero(password.data(), static_cast<size_t>(password.size()));
    }
    return true;
  }
  if (password.isEmpty() || password.size() > 1024) {
    if (!password.isEmpty()) {
      sodium_memzero(password.data(), static_cast<size_t>(password.size()));
    }
    return false;
  }
  const qint64 now = m_unlockClock.elapsed();
  if (now < m_nextUnlockAttemptMs) {
    sodium_memzero(password.data(), static_cast<size_t>(password.size()));
    return false;
  }
  SecureBytes securePassword(password.size());
  std::copy(password.cbegin(), password.cend(), securePassword.data());
  sodium_memzero(password.data(), static_cast<size_t>(password.size()));
  if (!m_vault.unlock(std::move(securePassword))) {
    m_failedUnlockAttempts = std::min(m_failedUnlockAttempts + 1, 7);
    const qint64 delayMs = std::min<qint64>(
        60'000, 1'000LL << std::min(m_failedUnlockAttempts - 1, 6));
    m_nextUnlockAttemptMs = now + delayMs;
    return false;
  }
  m_failedUnlockAttempts = 0;
  m_nextUnlockAttemptMs = 0;
  try {
    m_document.emplace(VaultDocument::parse(m_vault.document()));
  } catch (...) {
    m_vault.lock();
    if (m_document) m_document->clearSecrets();
    return false;
  }
  emitLockStateChanged(false);
  return true;
}

void SecretService::persistDocument() {
  if (!m_vault.unlocked() || !m_document) {
    throw std::logic_error("vault is locked");
  }
  try {
    auto encoded = m_document->serialize();
    m_vault.replaceDocument(std::move(encoded));
  } catch (...) {
    try {
      m_document.emplace(VaultDocument::parse(m_vault.document()));
    } catch (...) {
      lockVault();
    }
    throw;
  }
}

void SecretService::lockVault() noexcept {
  const bool wasUnlocked = m_vault.unlocked();
  if (m_document) m_document->clearSecrets();
  m_vault.lock();
  if (wasUnlocked) {
    try {
      emitLockStateChanged(true);
    } catch (...) {
    }
  }
}

QString SecretService::createUnlockPrompt(const QString& owner,
                                          QStringList objectPaths) {
  if (m_prompts.size() >= kMaxPendingPrompts) return {};
  const QString path = QLatin1String(kPromptPrefix) +
                       QUuid::createUuid().toString(QUuid::Id128);
  m_prompts.insert(path, PendingPrompt{owner, std::move(objectPaths)});
  return path;
}

void SecretService::completePrompt(const QDBusConnection& connection,
                                   const QString& path, bool dismissed,
                                   const QList<QDBusObjectPath>& unlocked) {
  if (!m_prompts.contains(path)) return;
  auto signal = QDBusMessage::createSignal(path,
      QStringLiteral("org.freedesktop.Secret.Prompt"), QStringLiteral("Completed"));
  signal << QVariant(dismissed)
         << QVariant::fromValue(QDBusVariant(QVariant::fromValue(unlocked)));
  static_cast<void>(connection.send(signal));
  m_prompts.remove(path);
}

void SecretService::completeUnlockPrompts(const QDBusConnection& connection) {
  if (!m_document || !m_vault.unlocked()) return;
  const auto pendingPaths = m_prompts.keys();
  for (const auto& promptPath : pendingPaths) {
    const auto prompt = m_prompts.value(promptPath);
    QList<QDBusObjectPath> unlocked;
    for (const auto& objectPath : prompt.objectPaths) {
      if (m_document->collection(objectPath) || m_document->item(objectPath)) {
        unlocked.append(QDBusObjectPath(objectPath));
      }
    }
    completePrompt(connection, promptPath, false, unlocked);
  }
}

void SecretService::completePendingSearches() {
  if (!m_document || !m_vault.unlocked()) return;
  const auto pending = std::exchange(m_pendingSearches, {});
  for (const auto& search : pending) {
    const auto paths = m_document->search(search.attributes);
    QList<QDBusObjectPath> unlockedItems;
    for (const auto& path : paths) unlockedItems.append(QDBusObjectPath(path));
    const QList<QVariant> output{QVariant::fromValue(unlockedItems),
                                 QVariant::fromValue(QList<QDBusObjectPath>{})};
    static_cast<void>(search.connection.send(search.message.createReply(output)));
  }
}

void SecretService::failPendingSearches() {
  const auto pending = std::exchange(m_pendingSearches, {});
  for (const auto& search : pending) {
    static_cast<void>(search.connection.send(search.message.createErrorReply(
        QStringLiteral("org.freedesktop.Secret.Error.IsLocked"),
        QStringLiteral("the vault unlock was cancelled"))));
  }
}

void SecretService::completePendingRequests() {
  if (!m_document || !m_vault.unlocked()) return;
  const auto pending = std::exchange(m_pendingRequests, {});
  for (const auto& request : pending) {
    static_cast<void>(handleMessage(request.message, request.connection));
  }
}

void SecretService::failPendingRequests() {
  const auto pending = std::exchange(m_pendingRequests, {});
  for (const auto& request : pending) {
    if (request.message.interface() == QStringLiteral("org.freedesktop.impl.portal.Secret") &&
        request.message.member() == QStringLiteral("RetrieveSecret")) {
      const QList<QVariant> output{QVariant::fromValue(quint32(1)),
                                   QVariant::fromValue(QVariantMap{})};
      static_cast<void>(request.connection.send(request.message.createReply(output)));
      continue;
    }
    static_cast<void>(request.connection.send(request.message.createErrorReply(
        QStringLiteral("org.freedesktop.Secret.Error.IsLocked"),
        QStringLiteral("the vault unlock was cancelled"))));
  }
}


void SecretService::presentUnlockUi() {
  if (qEnvironmentVariableIsSet("OMASECRETS_TEST_DISABLE_UNLOCK_UI")) return;
  auto request = QDBusMessage::createMethodCall(
      QStringLiteral("org.omarchy.SecretsUnlock"),
      QStringLiteral("/org/omarchy/SecretsUnlock"),
      QStringLiteral("org.omarchy.SecretsUnlock"), QStringLiteral("Present"));
  static_cast<void>(QDBusConnection::sessionBus().asyncCall(request));
}

void SecretService::emitLockStateChanged(bool locked) {
  if (!m_document) return;
  const auto bus = QDBusConnection::sessionBus();
  const QVariantMap changed{{QStringLiteral("Locked"), locked}};
  const auto emitChanged = [&bus, &changed](const QString& path,
                                            const QString& interface) {
    auto signal = QDBusMessage::createSignal(
        path, QStringLiteral("org.freedesktop.DBus.Properties"),
        QStringLiteral("PropertiesChanged"));
    signal << interface << changed << QStringList{};
    static_cast<void>(bus.send(signal));
  };
  for (const auto& collection : m_document->collections()) {
    emitChanged(collection, QStringLiteral("org.freedesktop.Secret.Collection"));
  }
  for (const auto& item : m_document->itemPaths()) {
    emitChanged(item, QStringLiteral("org.freedesktop.Secret.Item"));
  }
}

QString SecretService::introspect(const QString& path) const {
  if (path == QLatin1String(kPortalPath)) return portalIntrospection();
  if (path.startsWith(QLatin1String(kPortalRequestPrefix))) {
    for (const auto& request : m_pendingRequests) {
      if (request.handle == path) return portalRequestIntrospection();
    }
  }
  if (path == QLatin1String(kRootPath)) return serviceIntrospection();
  if (path.startsWith(QLatin1String(kAliasPrefix)) &&
      path.mid(static_cast<qsizetype>(sizeof(kAliasPrefix) - 1))
          .indexOf(QLatin1Char('/')) < 0 && m_document) {
    const auto collection = m_document->collectionForAlias(
        path.mid(static_cast<qsizetype>(sizeof(kAliasPrefix) - 1)));
    if (!collection.isEmpty()) {
      return collectionIntrospection(m_document->itemPaths(collection));
    }
  }
  if (path == QLatin1String(kPromptContainerPath)) {
    QString xml = QStringLiteral("<node>");
    for (auto it = m_prompts.cbegin(); it != m_prompts.cend(); ++it) {
      xml += QStringLiteral("<node name='%1'/>").arg(it.key().section(QLatin1Char('/'), -1));
    }
    xml += QStringLiteral("</node>");
    return xml;
  }
  if (path.startsWith(QLatin1String(kPromptPrefix)) && m_prompts.contains(path)) {
    return promptIntrospection();
  }
  if (path == QLatin1String("/org/freedesktop/secrets/session")) {
    return sessionContainerIntrospection(m_sessions.paths());
  }
  if (path.startsWith(QLatin1String(kSessionPrefix)) &&
      path.mid(static_cast<qsizetype>(sizeof(kSessionPrefix) - 1))
          .indexOf(QLatin1Char('/')) < 0) {
    return sessionIntrospection();
  }
  if (m_document && m_document->collection(path)) {
    return collectionIntrospection(m_document->itemPaths(path));
  }
  if (m_document && m_document->item(path)) return itemIntrospection();
  return QStringLiteral("<node/>");
}

bool SecretService::handleMessage(const QDBusMessage& message,
                                  const QDBusConnection& connection) {
  QString objectPath = message.path();
  if (message.path().startsWith(QLatin1String(kAliasPrefix)) &&
      message.path().mid(static_cast<qsizetype>(sizeof(kAliasPrefix) - 1))
          .indexOf(QLatin1Char('/')) < 0 && m_document) {
    objectPath = m_document->collectionForAlias(
        message.path().mid(static_cast<qsizetype>(sizeof(kAliasPrefix) - 1)));
    if (objectPath.isEmpty()) {
      return sendError(message, connection,
                       QStringLiteral("org.freedesktop.Secret.Error.NoSuchObject"),
                       QStringLiteral("the collection alias does not exist"));
    }
  } else if (message.path().startsWith(QLatin1String(kAliasPrefix))) {
    return sendError(message, connection,
                     QStringLiteral("org.freedesktop.Secret.Error.NoSuchObject"),
                     QStringLiteral("the collection alias does not exist"));
  }
  const QString caller = message.service();
  if (!caller.startsWith(QLatin1Char(':'))) {
    return sendError(message, connection,
                     QStringLiteral("org.freedesktop.DBus.Error.AccessDenied"),
                     QStringLiteral("Secret Service requires an authenticated bus caller"));
  }

  if (message.interface() == QLatin1String(kPortalRequestInterface) &&
      message.member() == QStringLiteral("Close") &&
      message.path().startsWith(QLatin1String(kPortalRequestPrefix)) &&
      message.arguments().isEmpty()) {
    auto request = std::find_if(m_pendingRequests.begin(), m_pendingRequests.end(),
                                [&message](const PendingRequest& pending) {
      return pending.handle == message.path();
    });
    if (request == m_pendingRequests.end()) {
      return sendError(message, connection,
                       QStringLiteral("org.freedesktop.DBus.Error.UnknownObject"),
                       QStringLiteral("portal request does not exist"));
    }
    if (request->owner != caller) {
      return sendError(message, connection,
                       QStringLiteral("org.freedesktop.DBus.Error.AccessDenied"),
                       QStringLiteral("portal request belongs to another caller"));
    }
    const auto pending = *request;
    m_pendingRequests.erase(request);
    static_cast<void>(connection.send(message.createReply()));
    const QList<QVariant> output{QVariant::fromValue(quint32(1)),
                                 QVariant::fromValue(QVariantMap{})};
    static_cast<void>(pending.connection.send(pending.message.createReply(output)));
    return true;
  }

  if (message.interface() == QStringLiteral("org.freedesktop.Secret.Prompt") &&
      message.path().startsWith(QLatin1String(kPromptPrefix))) {
    auto prompt = m_prompts.constFind(message.path());
    if (prompt == m_prompts.cend()) {
      return sendError(message, connection,
                       QStringLiteral("org.freedesktop.Secret.Error.NoSuchObject"),
                       QStringLiteral("prompt does not exist"));
    }
    if (prompt->owner != caller) {
      return sendError(message, connection,
                       QStringLiteral("org.freedesktop.DBus.Error.AccessDenied"),
                       QStringLiteral("prompt belongs to another caller"));
    }
    if (message.member() == QStringLiteral("Prompt") &&
        message.arguments().size() == 1 && message.arguments().at(0).canConvert<QString>()) {
      static_cast<void>(connection.send(message.createReply()));
      if (m_vault.unlocked() && m_document) {
        QList<QDBusObjectPath> unlocked;
        for (const auto& objectPath : prompt->objectPaths) {
          if (m_document->collection(objectPath) || m_document->item(objectPath)) {
            unlocked.append(QDBusObjectPath(objectPath));
          }
        }
        completePrompt(connection, message.path(), false, unlocked);
      } else {
        presentUnlockUi();
      }
      return true;
    }
    if (message.member() == QStringLiteral("Dismiss") &&
        message.arguments().isEmpty()) {
      static_cast<void>(connection.send(message.createReply()));
      completePrompt(connection, message.path(), true, {});
      return true;
    }
  }

  if (message.path() == QLatin1String(kPortalPath) &&
      message.interface() == QStringLiteral("org.freedesktop.impl.portal.Secret") &&
      message.member() == QStringLiteral("RetrieveSecret")) {
    const auto arguments = message.arguments();
    if (arguments.size() != 4 || !arguments.at(0).canConvert<QDBusObjectPath>() ||
        !arguments.at(1).canConvert<QString>() ||
        !arguments.at(2).canConvert<QDBusUnixFileDescriptor>() ||
        !isDbusMap<QVariantMap>(arguments.at(3))) {
      return sendError(message, connection, QStringLiteral("org.freedesktop.DBus.Error.InvalidArgs"),
                       QStringLiteral("RetrieveSecret expects request, app id, fd, and options"));
    }
    const auto* busInterface = connection.interface();
    const auto portalOwner = busInterface
        ? busInterface->serviceOwner(QStringLiteral("org.freedesktop.portal.Desktop"))
        : QDBusReply<QString>{};
    if (!portalOwner.isValid() || portalOwner.value() != caller) {
      return sendError(message, connection, QStringLiteral("org.freedesktop.DBus.Error.AccessDenied"),
                       QStringLiteral("only the XDG portal broker may request application secrets"));
    }
    const QString appId = arguments.at(1).toString();
    const QString requestHandle = arguments.at(0).value<QDBusObjectPath>().path();
    const auto descriptor = arguments.at(2).value<QDBusUnixFileDescriptor>();
    if (appId.isEmpty() || appId.size() > 255 || !descriptor.isValid() ||
        !requestHandle.startsWith(QLatin1String(kPortalRequestPrefix))) {
      return sendError(message, connection, QStringLiteral("org.freedesktop.DBus.Error.InvalidArgs"),
                       QStringLiteral("application id or secret descriptor is invalid"));
    }

    if (!m_vault.unlocked() || !m_document) {
      if (m_pendingRequests.size() >= kMaxPendingRequests) {
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.Secret.Error.Failed"),
                         QStringLiteral("too many first-use requests are pending"));
      }
      m_pendingRequests.append(PendingRequest{connection, message, requestHandle, caller});
      const auto created = QDBusMessage::createSignal(
          requestHandle, QLatin1String(kPortalRequestInterface), QStringLiteral("Created"));
      static_cast<void>(connection.send(created));
      presentUnlockUi();
      return true;
    }
    uint response = 2;
    QVariantMap results;
    if (m_vault.unlocked() && m_document) {
      try {
        bool created = false;
        auto secret = m_document->portalSecret(appId, &created);
        if (created) persistDocument();
        if (writePortalSecret(descriptor.fileDescriptor(), secret.view())) response = 0;
      } catch (...) {
        response = 2;
      }
    }
    const QList<QVariant> output{QVariant::fromValue(response), QVariant::fromValue(results)};
    static_cast<void>(connection.send(message.createReply(output)));
    return true;
  }

  if (message.interface() == QStringLiteral("org.freedesktop.DBus.Properties")) {
    const auto arguments = message.arguments();
    if (arguments.isEmpty() || !arguments.at(0).canConvert<QString>()) {
      return sendError(message, connection,
                       QStringLiteral("org.freedesktop.DBus.Error.InvalidArgs"),
                       QStringLiteral("property access expects an interface name"));
    }
    const QString targetInterface = arguments.at(0).toString();
    QVariantMap properties;
    if (message.path() == QLatin1String(kRootPath) &&
        targetInterface == QLatin1String(kServiceInterface)) {
      properties.insert(QStringLiteral("Collections"),
          QVariant::fromValue(objectPaths(m_document ? m_document->collections() : QStringList{})));
    } else if (targetInterface == QStringLiteral("org.freedesktop.Secret.Collection") &&
               m_document) {
      if (const auto* collection = m_document->collection(objectPath)) {
        properties.insert(QStringLiteral("Items"), QVariant::fromValue(
            objectPaths(m_document->itemPaths(objectPath))));
        properties.insert(QStringLiteral("Label"), collection->label);
        properties.insert(QStringLiteral("Locked"), !m_vault.unlocked());
        properties.insert(QStringLiteral("Created"), QVariant::fromValue(collection->created));
        properties.insert(QStringLiteral("Modified"), QVariant::fromValue(collection->modified));
      }
    } else if (targetInterface == QStringLiteral("org.freedesktop.Secret.Item") &&
               m_document) {
      if (const auto* item = m_document->item(objectPath)) {
        properties.insert(QStringLiteral("Locked"), !m_vault.unlocked());
        properties.insert(QStringLiteral("Attributes"), QVariant::fromValue(item->attributes));
        properties.insert(QStringLiteral("Label"), item->label);
        properties.insert(QStringLiteral("Created"), QVariant::fromValue(item->created));
        properties.insert(QStringLiteral("Modified"), QVariant::fromValue(item->modified));
      }
    } else if (message.path() == QLatin1String(kPortalPath) &&
               targetInterface == QStringLiteral("org.freedesktop.impl.portal.Secret")) {
      properties.insert(QStringLiteral("version"), QVariant::fromValue(uint{1}));
    } else if (message.path().startsWith(QLatin1String(kPortalRequestPrefix)) &&
               targetInterface == QLatin1String(kPortalRequestInterface)) {
      const auto request = std::find_if(m_pendingRequests.cbegin(), m_pendingRequests.cend(),
                                        [&message](const PendingRequest& pending) {
        return pending.handle == message.path();
      });
      if (request != m_pendingRequests.cend()) {
        properties.insert(QStringLiteral("version"), QVariant::fromValue(uint{2}));
      }
    }
    if (message.member() == QStringLiteral("GetAll") && arguments.size() == 1) {
      if (properties.isEmpty() &&
          !(message.path() == QLatin1String(kRootPath) &&
            targetInterface == QLatin1String(kServiceInterface))) {
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.DBus.Error.UnknownInterface"),
                         QStringLiteral("unknown Secret Service object interface"));
      }
      static_cast<void>(connection.send(message.createReply(QVariant::fromValue(properties))));
      return true;
    }
    if (message.member() == QStringLiteral("Get") && arguments.size() == 2) {
      const auto property = properties.constFind(arguments.at(1).toString());
      if (property == properties.cend()) {
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.DBus.Error.UnknownProperty"),
                         QStringLiteral("unknown Secret Service property"));
      }
      const QList<QVariant> output{QVariant::fromValue(QDBusVariant(property.value()))};
      static_cast<void>(connection.send(message.createReply(output)));
      return true;
    }
    if (message.member() == QStringLiteral("Set") && arguments.size() == 3 &&
        targetInterface == QStringLiteral("org.freedesktop.Secret.Collection") &&
        arguments.at(1).toString() == QStringLiteral("Label")) {
      if (!m_vault.unlocked() || !m_document) {
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.Secret.Error.IsLocked"),
                         QStringLiteral("the vault is locked"));
      }
      const auto value = unwrappedVariant(arguments.at(2));
      if (!value.canConvert<QString>()) {
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.DBus.Error.InvalidArgs"),
                         QStringLiteral("collection label must be a string"));
      }
      try {
        m_document->setCollectionLabel(objectPath, value.toString());
        persistDocument();
      } catch (...) {
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.Secret.Error.Failed"),
                         QStringLiteral("collection label could not be saved"));
      }
      static_cast<void>(connection.send(message.createReply()));
      return true;
    }
    if (message.member() == QStringLiteral("Set") && arguments.size() == 3 &&
        targetInterface == QStringLiteral("org.freedesktop.Secret.Item") && m_document) {
      if (!m_vault.unlocked()) return sendError(message, connection,
          QStringLiteral("org.freedesktop.Secret.Error.IsLocked"), QStringLiteral("the vault is locked"));
      const auto* current = m_document->item(objectPath);
      if (!current) return sendError(message, connection,
          QStringLiteral("org.freedesktop.Secret.Error.NoSuchObject"), QStringLiteral("item does not exist"));
      const QString propertyName = arguments.at(1).toString();
      const auto value = unwrappedVariant(arguments.at(2));
      auto attributes = current->attributes;
      auto label = current->label;
      if (propertyName == QStringLiteral("Label") && value.canConvert<QString>()) {
        label = value.toString();
      } else if (propertyName == QStringLiteral("Attributes") &&
                 isDbusMap<QMap<QString, QString>>(value)) {
        attributes = dbusMap<QMap<QString, QString>>(value);
      } else {
        return sendError(message, connection, QStringLiteral("org.freedesktop.DBus.Error.InvalidArgs"),
                         QStringLiteral("unsupported item property value"));
      }
      auto secret = copySecret(current->secret);
      const auto contentType = current->contentType;
      try {
        m_document->updateItem(objectPath, label, attributes, contentType, std::move(secret));
        persistDocument();
      } catch (...) {
        return sendError(message, connection, QStringLiteral("org.freedesktop.Secret.Error.Failed"),
                         QStringLiteral("item property could not be saved"));
      }
      static_cast<void>(connection.send(message.createReply()));
      auto signal = QDBusMessage::createSignal(collectionPathForItem(objectPath),
          QStringLiteral("org.freedesktop.Secret.Collection"), QStringLiteral("ItemChanged"));
      signal << QDBusObjectPath(objectPath);
      static_cast<void>(connection.send(signal));
      return true;
    }
  }

  if (message.path() == QLatin1String(kRootPath) &&
      message.interface() == QStringLiteral("org.omarchy.Secrets1")) {
    const auto arguments = message.arguments();
    if (message.member() == QStringLiteral("Status") && arguments.isEmpty()) {
      try {
        const QList<QVariant> state{QVariant(m_vault.nativeFormatExists()), QVariant(m_vault.unlocked()),
                                    QVariant((!configuredLegacyVaults().isEmpty() ||
                                              m_externalServiceAtStartup) &&
                                             !m_vault.nativeFormatExists()),
                                    QVariant(hasExistingGnomeKeyrings() &&
                                             !m_vault.exists())};
        static_cast<void>(connection.send(message.createReply(state)));
      } catch (...) {
        return sendError(message, connection,
                         QStringLiteral("org.omarchy.Secrets.Error.Failed"),
                         QStringLiteral("vault status is unavailable"));
      }
      return true;
    }
    if (message.member() == QStringLiteral("Initialize") ||
        message.member() == QStringLiteral("ImportLegacy") ||
        message.member() == QStringLiteral("ImportRosec") ||
        message.member() == QStringLiteral("ImportGnomeKeyring") ||
        message.member() == QStringLiteral("Unlock")) {
      if (arguments.size() != 1 || !arguments.at(0).canConvert<QByteArray>()) {
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.DBus.Error.InvalidArgs"),
                         QStringLiteral("expected one password byte array"));
      }
      QByteArray password = arguments.at(0).toByteArray();
      bool result = false;
      const QString member = message.member();
      try {
        result = member == QStringLiteral("Initialize")
                     ? initializeVault(std::move(password))
                     : member == QStringLiteral("ImportLegacy")
                           ? importLegacyVault(std::move(password))
                           : member == QStringLiteral("ImportRosec")
                                 ? importRosecVault(std::move(password))
                           : member == QStringLiteral("ImportGnomeKeyring")
                                 ? importGnomeKeyringVault(std::move(password))
                                 : unlockVault(std::move(password));
      } catch (const std::exception& error) {
        return sendError(message, connection,
                         QStringLiteral("org.omarchy.Secrets.Error.Failed"),
                         QString::fromUtf8(error.what()));
      } catch (...) {
        return sendError(message, connection,
                         QStringLiteral("org.omarchy.Secrets.Error.Failed"),
                         QStringLiteral("vault operation failed"));
      }
      if (result) {
        claimServiceNameIfAvailable();
        completeUnlockPrompts(connection);
        completePendingSearches();
        completePendingRequests();
      }
      static_cast<void>(connection.send(message.createReply(QVariant(result))));
      return true;
    }
    if (message.member() == QStringLiteral("Lock") && arguments.isEmpty()) {
      lockVault();
      const auto prompts = m_prompts.keys();
      for (const auto& promptPath : prompts) {
        completePrompt(connection, promptPath, true, {});
      }
      failPendingSearches();
      failPendingRequests();
      static_cast<void>(connection.send(message.createReply()));
      return true;
    }
    if (message.member() == QStringLiteral("CancelUnlock") && arguments.isEmpty()) {
      if (!isUnlockUiCaller(message, connection)) {
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.DBus.Error.AccessDenied"),
                         QStringLiteral("only the unlock window may cancel pending prompts"));
      }
      const auto prompts = m_prompts.keys();
      for (const auto& promptPath : prompts) {
        completePrompt(connection, promptPath, true, {});
      }
      failPendingSearches();
      failPendingRequests();
      static_cast<void>(connection.send(message.createReply()));
      return true;
    }
  }

  if (message.path() == QLatin1String(kRootPath) &&
      message.interface() == QLatin1String(kServiceInterface)) {
    const auto arguments = message.arguments();
    if (message.member() == QStringLiteral("SearchItems")) {
      if (arguments.size() != 1 ||
          !isDbusMap<QMap<QString, QString>>(arguments.at(0))) {
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.DBus.Error.InvalidArgs"),
                         QStringLiteral("SearchItems expects a string attribute map"));
      }
      const auto attributes = dbusMap<QMap<QString, QString>>(arguments.at(0));
      if (!m_vault.unlocked()) {
        try {
          static_cast<void>(m_vault.exists());
        } catch (...) {
          return sendError(message, connection,
                           QStringLiteral("org.freedesktop.Secret.Error.Failed"),
                           QStringLiteral("the vault could not be read"));
        }
        if (m_pendingSearches.size() >= kMaxPendingSearches) {
          return sendError(message, connection,
                           QStringLiteral("org.freedesktop.Secret.Error.Failed"),
                           QStringLiteral("too many locked lookups are pending"));
        }
        m_pendingSearches.append(PendingSearch{connection, message, attributes});
        presentUnlockUi();
        return true;
      }
      QStringList paths;
      if (m_document) paths = m_document->search(attributes);
      QList<QDBusObjectPath> unlockedItems;
      QList<QDBusObjectPath> lockedItems;
      auto& destination = m_vault.unlocked() ? unlockedItems : lockedItems;
      for (const auto& path : paths) destination.append(QDBusObjectPath(path));
      const QList<QVariant> output{QVariant::fromValue(unlockedItems),
                                   QVariant::fromValue(lockedItems)};
      static_cast<void>(connection.send(message.createReply(output)));
      return true;
    }
    if (message.member() == QStringLiteral("Unlock") ||
        message.member() == QStringLiteral("Lock")) {
      if (arguments.size() != 1 ||
          !isDbusValue<QList<QDBusObjectPath>>(arguments.at(0))) {
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.DBus.Error.InvalidArgs"),
                         QStringLiteral("Lock and Unlock expect object paths"));
      }
      const auto requested = dbusValue<QList<QDBusObjectPath>>(arguments.at(0));
      if (requested.size() > 10'000) {
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.Secret.Error.Invalid"),
                         QStringLiteral("too many objects in one lock operation"));
      }
      QList<QDBusObjectPath> changed;
      QDBusObjectPath prompt(QStringLiteral("/"));
      if (message.member() == QStringLiteral("Unlock")) {
        if (m_vault.unlocked() && m_document) {
          for (const auto& object : requested) {
            if (m_document->collection(object.path()) || m_document->item(object.path())) {
              changed.append(object);
            }
          }
        } else if (!requested.isEmpty()) {
          QStringList objectPaths;
          objectPaths.reserve(requested.size());
          for (const auto& object : requested) objectPaths.append(object.path());
          const auto promptPath = createUnlockPrompt(caller, std::move(objectPaths));
          if (promptPath.isEmpty()) {
            return sendError(message, connection,
                             QStringLiteral("org.freedesktop.Secret.Error.Failed"),
                             QStringLiteral("too many prompts are pending"));
          }
          prompt = QDBusObjectPath(promptPath);
        }
      } else if (m_vault.unlocked() && m_document) {
        bool foundObject = false;
        for (const auto& object : requested) {
          if (m_document->collection(object.path()) || m_document->item(object.path())) {
            foundObject = true;
            break;
          }
        }
        if (foundObject) {
          changed = objectPaths(m_document->collections() + m_document->itemPaths());
          lockVault();
        }
      }
      const QList<QVariant> output{QVariant::fromValue(changed),
                                   QVariant::fromValue(prompt)};
      static_cast<void>(connection.send(message.createReply(output)));
      return true;
    }
    if (message.member() == QStringLiteral("ReadAlias")) {
      if (arguments.size() != 1 || !arguments.at(0).canConvert<QString>()) {
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.DBus.Error.InvalidArgs"),
                         QStringLiteral("ReadAlias expects an alias name"));
      }
      const QString path = m_document
                               ? m_document->collectionForAlias(arguments.at(0).toString())
                               : QString{};
      const QList<QVariant> output{
          QVariant::fromValue(QDBusObjectPath(path.isEmpty() ? QStringLiteral("/") : path))};
      static_cast<void>(connection.send(message.createReply(output)));
      return true;
    }
    if (message.member() == QStringLiteral("SetAlias")) {
      if (arguments.size() != 2 || !arguments.at(0).canConvert<QString>() ||
          !arguments.at(1).canConvert<QDBusObjectPath>()) {
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.DBus.Error.InvalidArgs"),
                         QStringLiteral("SetAlias expects an alias name and collection path"));
      }
      if (!m_vault.unlocked() || !m_document) {
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.Secret.Error.IsLocked"),
                         QStringLiteral("the vault is locked"));
      }
      try {
        const QString alias = arguments.at(0).toString();
        const QString collection = arguments.at(1).value<QDBusObjectPath>().path();
        if (collection == QStringLiteral("/")) {
          m_document->removeAlias(alias);
        } else {
          m_document->setAlias(alias, collection);
        }
        persistDocument();
      } catch (const std::invalid_argument& error) {
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.Secret.Error.NoSuchObject"),
                         QString::fromUtf8(error.what()));
      } catch (...) {
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.Secret.Error.Failed"),
                         QStringLiteral("the alias could not be saved"));
      }
      static_cast<void>(connection.send(message.createReply()));
      return true;
    }
    if (message.member() == QStringLiteral("GetSecrets")) {
      if (arguments.size() != 2 || !isDbusValue<QList<QDBusObjectPath>>(arguments.at(0)) ||
          !arguments.at(1).canConvert<QDBusObjectPath>()) {
        return sendError(message, connection, QStringLiteral("org.freedesktop.DBus.Error.InvalidArgs"),
                         QStringLiteral("GetSecrets expects item paths and a session"));
      }
      const auto sessionPath = arguments.at(1).value<QDBusObjectPath>().path();
      if (!m_sessions.valid(sessionPath, caller)) return sendError(message, connection,
          QStringLiteral("org.freedesktop.Secret.Error.NoSession"), QStringLiteral("session is invalid"));
      if (!m_vault.unlocked() || !m_document) return sendError(message, connection,
          QStringLiteral("org.freedesktop.Secret.Error.IsLocked"), QStringLiteral("the vault is locked"));
      QMap<QDBusObjectPath, SecretValue> secrets;
      QList<SecretValue> wipeAfterSend;
      try {
        for (const auto& objectPath : dbusValue<QList<QDBusObjectPath>>(arguments.at(0))) {
          const auto* item = m_document->item(objectPath.path());
          if (!item) continue;
          const auto bytes = item->secret.view();
          QByteArray plaintext(reinterpret_cast<const char*>(bytes.data()),
                               static_cast<qsizetype>(bytes.size()));
          QByteArray parameters;
          QByteArray ciphertext;
          try {
            ciphertext = m_sessions.encrypt(sessionPath, caller, plaintext,
                                            &parameters);
          } catch (...) {
            if (!plaintext.isEmpty()) {
              sodium_memzero(plaintext.data(), static_cast<size_t>(plaintext.size()));
            }
            throw;
          }
          if (!plaintext.isEmpty()) {
            sodium_memzero(plaintext.data(), static_cast<size_t>(plaintext.size()));
          }
          SecretValue secret{QDBusObjectPath(sessionPath), std::move(parameters),
                             std::move(ciphertext), item->contentType};
          wipeAfterSend.append(secret);
          secrets.insert(objectPath, std::move(secret));
        }
      } catch (const std::exception& error) {
        for (auto& secret : wipeAfterSend) wipeSecretValue(secret);
        for (auto it = secrets.begin(); it != secrets.end(); ++it) wipeSecretValue(it.value());
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.Secret.Error.Failed"),
                         QString::fromUtf8(error.what()));
      }
      static_cast<void>(connection.send(message.createReply(QVariant::fromValue(secrets))));
      for (auto& secret : wipeAfterSend) wipeSecretValue(secret);
      for (auto it = secrets.begin(); it != secrets.end(); ++it) wipeSecretValue(it.value());
      return true;
    }
    if (message.member() == QStringLiteral("CreateCollection")) {
      if (arguments.size() != 2 || !isDbusMap<QVariantMap>(arguments.at(0)) ||
          !arguments.at(1).canConvert<QString>()) {
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.DBus.Error.InvalidArgs"),
                         QStringLiteral("CreateCollection expects properties and an alias"));
      }
      if (!m_vault.unlocked() || !m_document) {
        if (m_pendingRequests.size() >= kMaxPendingRequests) {
          return sendError(message, connection,
                           QStringLiteral("org.freedesktop.Secret.Error.Failed"),
                           QStringLiteral("too many first-use requests are pending"));
        }
        m_pendingRequests.append(PendingRequest{connection, message, {}, {}});
        presentUnlockUi();
        return true;
      }
      const auto properties = dbusMap<QVariantMap>(arguments.at(0));
      const QString alias = arguments.at(1).toString();
      const QString existing = alias.isEmpty() ? QString{} : m_document->collectionForAlias(alias);
      if (!existing.isEmpty()) {
        const QList<QVariant> output{
            QVariant::fromValue(QDBusObjectPath(existing)),
            QVariant::fromValue(QDBusObjectPath(QStringLiteral("/")))};
        static_cast<void>(connection.send(message.createReply(output)));
        return true;
      }
      const auto labelValue = unwrappedVariant(properties.value(
          QStringLiteral("org.freedesktop.Secret.Collection.Label")));
      const QString label = labelValue.toString().isEmpty()
                                ? QStringLiteral("Collection")
                                : labelValue.toString();
      QString path;
      try {
        path = m_document->createCollection(label);
        if (!alias.isEmpty()) m_document->setAlias(alias, path);
        persistDocument();
      } catch (const std::invalid_argument& error) {
        try {
          m_document.emplace(VaultDocument::parse(m_vault.document()));
        } catch (...) {
          lockVault();
        }
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.Secret.Error.Invalid"),
                         QString::fromUtf8(error.what()));
      } catch (...) {
        try {
          m_document.emplace(VaultDocument::parse(m_vault.document()));
        } catch (...) {
          lockVault();
        }
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.Secret.Error.Failed"),
                         QStringLiteral("collection could not be saved"));
      }
      const QList<QVariant> output{
          QVariant::fromValue(QDBusObjectPath(path)),
          QVariant::fromValue(QDBusObjectPath(QStringLiteral("/")))};
      static_cast<void>(connection.send(message.createReply(output)));
      auto signal = QDBusMessage::createSignal(QLatin1String(kRootPath),
                                               QLatin1String(kServiceInterface),
                                               QStringLiteral("CollectionCreated"));
      signal << QDBusObjectPath(path);
      static_cast<void>(connection.send(signal));
      return true;
    }
  }

  if (message.interface() == QStringLiteral("org.freedesktop.Secret.Item") && m_document) {
    const auto arguments = message.arguments();
    const auto* item = m_document->item(message.path());
    if (!item) return sendError(message, connection,
        QStringLiteral("org.freedesktop.Secret.Error.NoSuchObject"), QStringLiteral("item does not exist"));
    if (message.member() == QStringLiteral("GetSecret")) {
      if (arguments.size() != 1 || !arguments.at(0).canConvert<QDBusObjectPath>())
        return sendError(message, connection, QStringLiteral("org.freedesktop.DBus.Error.InvalidArgs"),
                         QStringLiteral("GetSecret expects a session path"));
      const auto sessionPath = arguments.at(0).value<QDBusObjectPath>().path();
      if (!m_sessions.valid(sessionPath, caller)) return sendError(message, connection,
          QStringLiteral("org.freedesktop.Secret.Error.NoSession"), QStringLiteral("session is invalid"));
      if (!m_vault.unlocked()) return sendError(message, connection,
          QStringLiteral("org.freedesktop.Secret.Error.IsLocked"), QStringLiteral("the vault is locked"));
      const auto bytes = item->secret.view();
      QByteArray plaintext(reinterpret_cast<const char*>(bytes.data()),
                           static_cast<qsizetype>(bytes.size()));
      QByteArray parameters;
      QByteArray ciphertext;
      try {
        ciphertext = m_sessions.encrypt(sessionPath, caller, plaintext,
                                        &parameters);
      } catch (const std::exception& error) {
        if (!plaintext.isEmpty()) {
          sodium_memzero(plaintext.data(), static_cast<size_t>(plaintext.size()));
        }
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.Secret.Error.Failed"),
                         QString::fromUtf8(error.what()));
      }
      if (!plaintext.isEmpty()) {
        sodium_memzero(plaintext.data(), static_cast<size_t>(plaintext.size()));
      }
      SecretValue secret{QDBusObjectPath(sessionPath), std::move(parameters),
                         std::move(ciphertext), item->contentType};
      const bool sent = connection.send(message.createReply(QVariant::fromValue(secret)));
      wipeSecretValue(secret);
      return sent;
    }
    if (message.member() == QStringLiteral("SetSecret")) {
      if (arguments.size() != 1 || !isDbusValue<SecretValue>(arguments.at(0))) return sendError(message,
          connection, QStringLiteral("org.freedesktop.DBus.Error.InvalidArgs"), QStringLiteral("SetSecret expects a secret value"));
      if (!m_vault.unlocked()) return sendError(message, connection,
          QStringLiteral("org.freedesktop.Secret.Error.IsLocked"), QStringLiteral("the vault is locked"));
      auto secret = dbusValue<SecretValue>(arguments.at(0));
      if (!m_sessions.valid(secret.session.path(), caller)) {
        wipeSecretValue(secret);
        return sendError(message, connection, QStringLiteral("org.freedesktop.Secret.Error.NoSession"), QStringLiteral("session is invalid"));
      }
      QByteArray plaintext;
      try {
        plaintext = m_sessions.decrypt(secret.session.path(), caller,
                                       secret.parameters, secret.value);
      } catch (const std::exception& error) {
        wipeSecretValue(secret);
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.Secret.Error.Invalid"),
                         QString::fromUtf8(error.what()));
      }
      SecureBytes value(plaintext.size());
      if (!plaintext.isEmpty()) {
        std::copy(plaintext.cbegin(), plaintext.cend(), value.data());
        sodium_memzero(plaintext.data(), static_cast<size_t>(plaintext.size()));
      }
      wipeSecretValue(secret);
      const auto label = item->label;
      const auto attributes = item->attributes;
      const auto itemContentType = secret.contentType;
      try {
        m_document->updateItem(message.path(), label, attributes, itemContentType, std::move(value));
        persistDocument();
      } catch (...) {
        return sendError(message, connection, QStringLiteral("org.freedesktop.Secret.Error.Failed"), QStringLiteral("secret could not be saved"));
      }
      static_cast<void>(connection.send(message.createReply()));
      auto signal = QDBusMessage::createSignal(collectionPathForItem(message.path()),
          QStringLiteral("org.freedesktop.Secret.Collection"), QStringLiteral("ItemChanged"));
      signal << QDBusObjectPath(message.path());
      static_cast<void>(connection.send(signal));
      return true;
    }
    if (message.member() == QStringLiteral("Delete") && arguments.isEmpty()) {
      if (!m_vault.unlocked()) return sendError(message, connection,
          QStringLiteral("org.freedesktop.Secret.Error.IsLocked"), QStringLiteral("the vault is locked"));
      const auto parent = collectionPathForItem(message.path());
      if (!m_document->deleteItem(message.path())) return sendError(message, connection,
          QStringLiteral("org.freedesktop.Secret.Error.NoSuchObject"), QStringLiteral("item could not be deleted"));
      try { persistDocument(); } catch (...) { return sendError(message, connection,
          QStringLiteral("org.freedesktop.Secret.Error.Failed"), QStringLiteral("item could not be saved")); }
      const QList<QVariant> output{QVariant::fromValue(QDBusObjectPath(QStringLiteral("/")))};
      static_cast<void>(connection.send(message.createReply(output)));
      auto signal = QDBusMessage::createSignal(parent, QStringLiteral("org.freedesktop.Secret.Collection"), QStringLiteral("ItemDeleted"));
      signal << QDBusObjectPath(message.path());
      static_cast<void>(connection.send(signal));
      return true;
    }
  }

  if (message.interface() == QStringLiteral("org.freedesktop.Secret.Collection") &&
      m_document && m_document->collection(objectPath)) {
    const auto arguments = message.arguments();
    if (message.member() == QStringLiteral("SearchItems")) {
      if (arguments.size() != 1 ||
          !isDbusMap<QMap<QString, QString>>(arguments.at(0))) {
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.DBus.Error.InvalidArgs"),
                         QStringLiteral("SearchItems expects a string attribute map"));
      }
      const auto matches = m_document->search(
          dbusMap<QMap<QString, QString>>(arguments.at(0)), objectPath);
      const QList<QVariant> output{QVariant::fromValue(objectPaths(matches))};
      static_cast<void>(connection.send(message.createReply(output)));
      return true;
    }
    if (message.member() == QStringLiteral("CreateItem")) {
      if (arguments.size() != 3 || !isDbusMap<QVariantMap>(arguments.at(0)) ||
          !isDbusValue<SecretValue>(arguments.at(1)) || !arguments.at(2).canConvert<bool>()) {
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.DBus.Error.InvalidArgs"),
                         QStringLiteral("CreateItem expects properties, a secret, and replace"));
      }
      if (!m_vault.unlocked()) {
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.Secret.Error.IsLocked"),
                         QStringLiteral("the vault is locked"));
      }
      auto properties = dbusMap<QVariantMap>(arguments.at(0));
      auto secret = dbusValue<SecretValue>(arguments.at(1));
      if (!m_sessions.valid(secret.session.path(), caller)) {
        if (!secret.value.isEmpty()) {
          sodium_memzero(secret.value.data(), static_cast<size_t>(secret.value.size()));
        }
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.Secret.Error.NoSession"),
                         QStringLiteral("the secret transfer session is invalid"));
      }
      const auto labelValue = unwrappedVariant(properties.value(
          QStringLiteral("org.freedesktop.Secret.Item.Label")));
      const QString label = labelValue.toString().isEmpty()
                                ? QStringLiteral("Secret")
                                : labelValue.toString();
      const auto attributesValue = unwrappedVariant(properties.value(
          QStringLiteral("org.freedesktop.Secret.Item.Attributes")));
      QMap<QString, QString> attributes;
      if (!attributesValue.isValid()) {
        attributes = {};
      } else if (isDbusMap<QMap<QString, QString>>(attributesValue)) {
        attributes = dbusMap<QMap<QString, QString>>(attributesValue);
      } else {
        if (!secret.value.isEmpty()) {
          sodium_memzero(secret.value.data(), static_cast<size_t>(secret.value.size()));
        }
        sodium_memzero(secret.parameters.data(), static_cast<size_t>(secret.parameters.size()));
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.DBus.Error.InvalidArgs"),
                         QStringLiteral("item attributes must be a string map"));
      }
      QByteArray plaintext;
      try {
        plaintext = m_sessions.decrypt(secret.session.path(), caller,
                                       secret.parameters, secret.value);
      } catch (const std::exception& error) {
        wipeSecretValue(secret);
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.Secret.Error.Invalid"),
                         QString::fromUtf8(error.what()));
      }
      SecureBytes value(plaintext.size());
      if (!plaintext.isEmpty()) {
        std::copy(plaintext.cbegin(), plaintext.cend(), value.data());
        sodium_memzero(plaintext.data(), static_cast<size_t>(plaintext.size()));
      }
      sodium_memzero(secret.parameters.data(), static_cast<size_t>(secret.parameters.size()));

      QString itemPath;
      const bool replace = arguments.at(2).toBool();
      try {
        if (replace) {
          const auto matches = m_document->search(attributes, objectPath);
          for (const auto& candidatePath : matches) {
            const auto* candidate = m_document->item(candidatePath);
            if (candidate && candidate->attributes == attributes) {
              itemPath = candidatePath;
              break;
            }
          }
        }
        if (itemPath.isEmpty()) {
          itemPath = m_document->createItem(objectPath, label, attributes,
                                            secret.contentType, std::move(value));
        } else {
          m_document->updateItem(itemPath, label, attributes,
                                 secret.contentType, std::move(value));
        }
        persistDocument();
      } catch (const std::invalid_argument& error) {
        try {
          m_document.emplace(VaultDocument::parse(m_vault.document()));
        } catch (...) {
          lockVault();
        }
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.Secret.Error.Invalid"),
                         QString::fromUtf8(error.what()));
      } catch (...) {
        try {
          m_document.emplace(VaultDocument::parse(m_vault.document()));
        } catch (...) {
          lockVault();
        }
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.Secret.Error.Failed"),
                         QStringLiteral("item could not be saved"));
      }
      const QList<QVariant> output{
          QVariant::fromValue(QDBusObjectPath(itemPath)),
          QVariant::fromValue(QDBusObjectPath(QStringLiteral("/")))};
      static_cast<void>(connection.send(message.createReply(output)));
      auto signal = QDBusMessage::createSignal(objectPath,
          QStringLiteral("org.freedesktop.Secret.Collection"),
          replace ? QStringLiteral("ItemChanged") : QStringLiteral("ItemCreated"));
      signal << QDBusObjectPath(itemPath);
      static_cast<void>(connection.send(signal));
      return true;
    }
    if (message.member() == QStringLiteral("Delete") && arguments.isEmpty()) {
      if (!m_vault.unlocked()) {
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.Secret.Error.IsLocked"),
                         QStringLiteral("the vault is locked"));
      }
      if (!m_document->deleteCollection(objectPath)) {
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.Secret.Error.NoSuchObject"),
                         QStringLiteral("collection does not exist or cannot be deleted"));
      }
      try {
        persistDocument();
      } catch (...) {
        return sendError(message, connection,
                         QStringLiteral("org.freedesktop.Secret.Error.Failed"),
                         QStringLiteral("collection could not be deleted"));
      }
      const QList<QVariant> output{
          QVariant::fromValue(QDBusObjectPath(QStringLiteral("/")))};
      static_cast<void>(connection.send(message.createReply(output)));
      auto signal = QDBusMessage::createSignal(QLatin1String(kRootPath),
                                               QLatin1String(kServiceInterface),
                                               QStringLiteral("CollectionDeleted"));
      signal << QDBusObjectPath(objectPath);
      static_cast<void>(connection.send(signal));
      return true;
    }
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
      const QString algorithm = arguments.at(0).toString();
      QByteArray sessionInput;
      QByteArray sessionOutput;
      QVariant outputValue;
      if (algorithm == QStringLiteral("plain")) {
        if (input.metaType() != QMetaType::fromType<QString>() ||
            !input.toString().isEmpty()) {
          throw std::invalid_argument("plain Secret Service sessions require an empty string input");
        }
        outputValue = QString{};
      } else if (algorithm == QStringLiteral(
                     "dh-ietf1024-sha256-aes128-cbc-pkcs7")) {
        if (input.metaType() != QMetaType::fromType<QByteArray>()) {
          throw std::invalid_argument("DH Secret Service sessions require a byte array input");
        }
        sessionInput = input.toByteArray();
      } else {
        throw std::invalid_argument("unsupported Secret Service session algorithm");
      }
      const auto path = m_sessions.open(algorithm, sessionInput, caller,
                                       &sessionOutput);
      if (algorithm != QStringLiteral("plain")) outputValue = sessionOutput;
      const QList<QVariant> output{
          QVariant::fromValue(QDBusVariant(outputValue)),
          QVariant::fromValue(QDBusObjectPath(path))};
      static_cast<void>(connection.send(message.createReply(output)));
      return true;
    } catch (const std::invalid_argument& error) {
      return sendError(message, connection,
                       QStringLiteral("org.freedesktop.Secret.Error.NotSupported"),
                       QString::fromUtf8(error.what()));
    } catch (const std::exception& error) {
      return sendError(message, connection,
                       QStringLiteral("org.freedesktop.Secret.Error.Failed"),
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
  if (name == QStringLiteral("org.freedesktop.secrets") &&
      !oldOwner.isEmpty() && newOwner.isEmpty()) {
    claimServiceNameIfAvailable();
  }
  if (!oldOwner.isEmpty() && newOwner.isEmpty()) {
    m_sessions.closeOwner(oldOwner);
    if (name == oldOwner) {
      for (auto it = m_pendingSearches.begin(); it != m_pendingSearches.end();) {
        if (it->message.service() == oldOwner) it = m_pendingSearches.erase(it);
        else ++it;
      }
      for (auto it = m_pendingRequests.begin(); it != m_pendingRequests.end();) {
        if (it->message.service() == oldOwner) it = m_pendingRequests.erase(it);
        else ++it;
      }
      for (auto it = m_prompts.begin(); it != m_prompts.end();) {
        if (it->owner == oldOwner) it = m_prompts.erase(it);
        else ++it;
      }
    }
  }
}

void SecretService::claimServiceNameIfAvailable() {
  try {
    if (!m_vault.exists()) return;
  } catch (...) {
    return;
  }
  auto* busInterface = QDBusConnection::sessionBus().interface();
  if (!busInterface) return;
  const QString name = QStringLiteral("org.freedesktop.secrets");
  if (busInterface->isServiceRegistered(name)) return;
  static_cast<void>(busInterface->registerService(
      name, QDBusConnectionInterface::DontQueueService,
      QDBusConnectionInterface::DontAllowReplacement));
}

void SecretService::onPrepareForSleep(bool goingToSleep) {
  if (goingToSleep) lockVault();
}

}  // namespace omasecrets
