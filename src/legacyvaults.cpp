#include "legacyvaults.h"

#include "gnomekeyringmigration.h"
#include "legacyserviceimport.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QStringList>
#include <QSet>

#include <sys/types.h>
#include <unistd.h>

namespace omasecrets {
namespace {

bool isPrivateUserFile(const QFileInfo& info) {
  constexpr auto sharedPermissions =
      QFile::ReadGroup | QFile::WriteGroup | QFile::ExeGroup |
      QFile::ReadOther | QFile::WriteOther | QFile::ExeOther;
  return info.isFile() && !info.isSymLink() && info.ownerId() == ::geteuid() &&
         (info.permissions() & sharedPermissions) == 0;
}

QString configPath() {
  return QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation) +
         QStringLiteral("/rosec/config.toml");
}

QString parseString(const QString& line, const QString& key) {
  const QRegularExpression expression(
      QStringLiteral(R"re(^%1\s*=\s*"([^"\\]*)"\s*(?:#.*)?$)re").arg(key));
  const auto match = expression.match(line);
  return match.hasMatch() ? match.captured(1) : QString{};
}

QString resolveVaultPath(QString path) {
  const auto home = QStandardPaths::writableLocation(QStandardPaths::HomeLocation);
  if (path.startsWith(QStringLiteral("~/"))) path = home + path.mid(1);
  if (!QDir::isAbsolutePath(path) || !path.endsWith(QStringLiteral(".vault"))) return {};
  return QDir::cleanPath(path);
}

bool parseQuotedList(const QString& text, QStringList& entries) {
  qsizetype offset = 0;
  while (offset < text.size()) {
    while (offset < text.size() && text.at(offset).isSpace()) ++offset;
    if (offset == text.size()) return true;
    if (text.at(offset) != QLatin1Char('"')) return false;
    const qsizetype start = ++offset;
    while (offset < text.size() && text.at(offset) != QLatin1Char('"')) {
      if (text.at(offset) == QLatin1Char('\\')) return false;
      ++offset;
    }
    if (offset == text.size()) return false;
    entries.append(text.mid(start, offset - start));
    ++offset;
    while (offset < text.size() && text.at(offset).isSpace()) ++offset;
    if (offset == text.size()) return true;
    if (text.at(offset) != QLatin1Char(',')) return false;
    ++offset;
  }
  return true;
}

bool includedConfigHasProviders(const QString& path, int depth, int& reads,
                               QSet<QString>& visited) {
  if (depth > 16 || ++reads > 128) return true;
  const QFileInfo info(path);
  const QString canonical = info.canonicalFilePath();
  if (canonical.isEmpty() || visited.contains(canonical) || !isPrivateUserFile(info)) {
    return true;
  }
  visited.insert(canonical);
  QFile file(canonical);
  if (!file.open(QIODevice::ReadOnly) || file.size() > 1024 * 1024) return true;
  const QString contents = QString::fromUtf8(file.readAll());
  const QRegularExpression includeLine(
      QStringLiteral(R"re(^include\s*=\s*\[(.*)\]\s*(?:#.*)?$)re"));
  for (const QString& rawLine : contents.split(QLatin1Char('\n'))) {
    const auto line = rawLine.trimmed();
    if (line.startsWith(QStringLiteral("[[provider]]")) ||
        line.startsWith(QStringLiteral("[[vault]]")) ||
        line.startsWith(QStringLiteral("[[backend]]"))) {
      return true;
    }
    if (!line.startsWith(QStringLiteral("include"))) continue;
    const auto match = includeLine.match(line);
    if (!match.hasMatch()) return true;
    QStringList names;
    if (!parseQuotedList(match.captured(1), names)) return true;
    for (const QString& name : names) {
      const QFileInfo includeInfo(name);
      const QString included = includeInfo.isAbsolute()
                                   ? includeInfo.filePath()
                                   : QDir(info.absolutePath()).filePath(name);
      if (includedConfigHasProviders(included, depth + 1, reads, visited)) return true;
    }
  }
  visited.remove(canonical);
  return false;
}

}  // namespace

QVector<LegacyVaultProvider> configuredLegacyVaults() {
  const QFileInfo configInfo(configPath());
  if (!isPrivateUserFile(configInfo)) return {};

  QFile config(configInfo.absoluteFilePath());
  if (!config.open(QIODevice::ReadOnly) || config.size() > 1024 * 1024) return {};
  const QString contents = QString::fromUtf8(config.readAll());
  int includeReads = 0;
  QSet<QString> visitedIncludes;
  const QRegularExpression includeLine(
      QStringLiteral(R"re(^include\s*=\s*\[(.*)\]\s*(?:#.*)?$)re"));
  for (const QString& rawLine : contents.split(QLatin1Char('\n'))) {
    const auto line = rawLine.trimmed();
    if (!line.startsWith(QStringLiteral("include"))) continue;
    const auto match = includeLine.match(line);
    if (!match.hasMatch()) return {{QString{}, QStringLiteral("invalid"), {}, {}}};
    QStringList names;
    if (!parseQuotedList(match.captured(1), names)) {
      return {{QString{}, QStringLiteral("invalid"), {}, {}}};
    }
    for (const QString& name : names) {
      const QFileInfo includeInfo(name);
      const QString included = includeInfo.isAbsolute()
                                   ? includeInfo.filePath()
                                   : QDir(configInfo.absolutePath()).filePath(name);
      if (includedConfigHasProviders(included, 1, includeReads, visitedIncludes)) {
        return {{QString{}, QStringLiteral("invalid"), {}, {}}};
      }
    }
  }

  QVector<LegacyVaultProvider> providers;
  LegacyVaultProvider current;
  QString kind;
  bool insideProvider = false;
  enum class Section { Other, Provider, ProviderOptions, Collection };
  Section section = Section::Other;
  const auto finishProvider = [&] {
    if (!insideProvider) return;
    current.kind = current.id.isEmpty() || kind.isEmpty()
                       ? QStringLiteral("invalid") : kind;
    if (current.kind == QStringLiteral("local")) {
      current.path = resolveVaultPath(current.path);
      if (current.path.isEmpty()) current.kind = QStringLiteral("invalid");
    }
    if (current.collection.isEmpty()) current.collection = current.id;
    providers.append(current);
    insideProvider = false;
  };

  for (const QString& rawLine : contents.split(QLatin1Char('\n'))) {
    const auto line = rawLine.trimmed();
    if (line.startsWith(QLatin1Char('[')) && line.endsWith(QLatin1Char(']'))) {
      if (line == QStringLiteral("[[provider]]")) {
        finishProvider();
        current = {};
        kind.clear();
        insideProvider = true;
        section = Section::Provider;
      } else if (line == QStringLiteral("[provider.options]") && insideProvider) {
        section = Section::ProviderOptions;
      } else if (line == QStringLiteral("[provider.autolock]") && insideProvider) {
        section = Section::Other;
      } else if (line == QStringLiteral("[[collection]]")) {
        finishProvider();
        current = {};
        kind.clear();
        section = Section::Collection;
      } else if (line.startsWith(QStringLiteral("[["))) {
        finishProvider();
        providers.append({{}, QStringLiteral("invalid"), {}, {}});
        current = {};
        kind.clear();
        section = Section::Other;
      } else {
        finishProvider();
        current = {};
        kind.clear();
        section = Section::Other;
      }
      continue;
    }
    if (line.startsWith(QLatin1Char('#'))) continue;
    if (section != Section::Provider && section != Section::ProviderOptions) continue;
    const auto id = parseString(line, QStringLiteral("id"));
    const auto providerKind = parseString(line, QStringLiteral("kind"));
    const auto path = parseString(line, QStringLiteral("path"));
    const auto collection = parseString(line, QStringLiteral("collection"));
    if (section == Section::Provider && !id.isEmpty()) current.id = id;
    if (section == Section::Provider && !providerKind.isEmpty()) kind = providerKind;
    if (!path.isEmpty()) current.path = path;
    if (!collection.isEmpty()) current.collection = collection;
  }
  finishProvider();
  return providers;
}

bool hasExistingLegacyVaults() {
  // A remaining provider config is itself evidence of a store that needs
  // careful adoption. If it cannot be parsed safely, block empty
  // initialization. Keyring files and any running Secret Service provider
  // count the same way: legacy storage that must be imported, not skipped.
  return QFileInfo::exists(configPath()) || !configuredLegacyVaults().isEmpty() ||
         hasExistingGnomeKeyrings() || externalSecretServicePresent();
}

QString primaryLegacyVaultPath() {
  const auto providers = configuredLegacyVaults();
  for (const auto& provider : providers) {
    if (provider.kind == QStringLiteral("local") &&
        provider.id == QStringLiteral("default_keyring") && !provider.path.isEmpty()) {
      return provider.path;
    }
  }
  return providers.size() == 1 && providers.constFirst().kind == QStringLiteral("local")
             ? providers.constFirst().path : QString{};
}

}  // namespace omasecrets
