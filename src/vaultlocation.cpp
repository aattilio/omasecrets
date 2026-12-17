#include "vaultlocation.h"

#include "gnomekeyringmigration.h"
#include "legacyvaults.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QSaveFile>
#include <QStandardPaths>

#include <stdexcept>
#include <sys/types.h>
#include <unistd.h>

namespace omasecrets {
namespace {

QString pointerPath() {
  return QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation) +
         QStringLiteral("/omarchy/secrets-vault-path");
}

bool userOwnedNotWritableByOthers(const QFileInfo& info) {
  constexpr auto otherWrite = QFile::WriteGroup | QFile::ExeGroup |
                              QFile::WriteOther | QFile::ExeOther;
  return info.isFile() && !info.isSymLink() && info.ownerId() == ::geteuid() &&
         (info.permissions() & otherWrite) == 0;
}

QString readRememberedPath() {
  const QFileInfo info(pointerPath());
  if (!info.exists()) return {};
  if (!userOwnedNotWritableByOthers(info) || info.size() > 4096) {
    throw std::runtime_error("saved Omasecrets vault location is unsafe");
  }
  QFile file(info.absoluteFilePath());
  if (!file.open(QIODevice::ReadOnly)) {
    throw std::runtime_error("saved Omasecrets vault location cannot be read");
  }
  QByteArray encodedPath = file.readAll();
  if (encodedPath.endsWith('\n')) encodedPath.chop(1);
  const QString path = QString::fromUtf8(encodedPath);
  if (encodedPath.isEmpty() || encodedPath.contains('\n') || encodedPath.contains('\r') ||
      encodedPath.contains('\0') || path.toUtf8() != encodedPath ||
      !QDir::isAbsolutePath(path)) {
    throw std::runtime_error("saved Omasecrets vault location is invalid");
  }
  return path;
}

}  // namespace

QString defaultVaultPath() {
  return QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation) +
         QStringLiteral("/omarchy/secrets.vault");
}

QString preferredVaultPath() {
  const auto remembered = readRememberedPath();
  if (!remembered.isEmpty()) return remembered;
  const auto defaultPath = defaultVaultPath();
  // Keep an existing Omasecrets vault stable, and give GNOME Keyring imports
  // their own destination even when an unrelated legacy provider config is
  // still present after that application has been removed.
  if (QFileInfo::exists(defaultPath) || !existingGnomeKeyrings().isEmpty()) {
    return defaultPath;
  }
  const auto legacy = primaryLegacyVaultPath();
  return legacy.isEmpty() ? defaultPath : legacy;
}

void rememberVaultPath(const QString& path) {
  if (path.isEmpty() || !QDir::isAbsolutePath(path) || path.contains(QChar::Null) ||
      path.contains(QLatin1Char('\n')) || path.contains(QLatin1Char('\r'))) {
    throw std::invalid_argument("Omasecrets vault path is invalid");
  }
  const QFileInfo directoryInfo(pointerPath());
  const QString directory = directoryInfo.absolutePath();
  if (!QDir().mkpath(directory)) {
    throw std::runtime_error("Omasecrets configuration directory cannot be created");
  }
  QSaveFile file(pointerPath());
  file.setDirectWriteFallback(false);
  const QByteArray encodedPath = path.toUtf8() + '\n';
  if (!file.open(QIODevice::WriteOnly) || file.write(encodedPath) != encodedPath.size() ||
      !file.commit()) {
    throw std::runtime_error("Omasecrets vault location could not be saved");
  }
  if (!QFile::setPermissions(pointerPath(), QFile::ReadOwner | QFile::WriteOwner)) {
    throw std::runtime_error("Omasecrets vault location permissions could not be secured");
  }
}

}  // namespace omasecrets
