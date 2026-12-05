#include "legacyvaults.h"
#include "rosecmigration.h"
#include "secretservice.h"
#include "vaultcipher.h"
#include "vaultdocument.h"
#include "vaultfile.h"
#include "vaultlocation.h"
#include "vaultsession.h"

#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusPendingCallWatcher>
#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QScopeGuard>
#include <QTemporaryDir>
#include <QTimer>
#include <QtTest>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <sodium.h>

#include <algorithm>
#include <array>
#include <memory>
#include <stdexcept>
#include <unistd.h>

namespace {

constexpr auto kSecretInterface = "org.omarchy.Secrets1";
constexpr auto kRootPath = "/org/freedesktop/secrets";
const QByteArray kPassword("fixture master password");

class ScopedEnvironment final {
 public:
  ScopedEnvironment(const char* name, const QByteArray& value)
      : m_name(name), m_wasSet(qEnvironmentVariableIsSet(name)),
        m_previous(m_wasSet ? qgetenv(name) : QByteArray()) {
    qputenv(name, value);
  }
  ~ScopedEnvironment() {
    if (m_wasSet) qputenv(m_name.constData(), m_previous);
    else qunsetenv(m_name.constData());
  }

 private:
  QByteArray m_name;
  bool m_wasSet;
  QByteArray m_previous;
};

QByteArray hmac(QByteArrayView key, QByteArrayView data) {
  QByteArray output(EVP_MAX_MD_SIZE, Qt::Uninitialized);
  unsigned int outputSize = 0;
  if (!HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
            reinterpret_cast<const unsigned char*>(data.data()),
            static_cast<size_t>(data.size()),
            reinterpret_cast<unsigned char*>(output.data()), &outputSize)) {
    throw std::runtime_error("test HMAC failed");
  }
  output.resize(static_cast<qsizetype>(outputSize));
  return output;
}

QByteArray deriveMacKey(QByteArrayView key) {
  const QByteArray salt("rosec-vault-mac-v1");
  const QByteArray pseudoRandomKey = hmac(key, salt);
  QByteArray info("mac key");
  info.append('\x01');
  return hmac(pseudoRandomKey, info);
}

QByteArray encryptGcm(QByteArrayView key, QByteArrayView plaintext,
                      QByteArrayView aad) {
  constexpr qsizetype nonceSize = 12;
  constexpr qsizetype tagSize = 16;
  QByteArray output(nonceSize + plaintext.size() + tagSize, Qt::Uninitialized);
  randombytes_buf(output.data(), nonceSize);
  EVP_CIPHER_CTX* context = EVP_CIPHER_CTX_new();
  if (!context) throw std::runtime_error("test AES-GCM initialization failed");
  int written = 0;
  int total = 0;
  bool ok = EVP_EncryptInit_ex(context, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
            EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_SET_IVLEN, nonceSize, nullptr) == 1 &&
            EVP_EncryptInit_ex(context, nullptr, nullptr,
                reinterpret_cast<const unsigned char*>(key.data()),
                reinterpret_cast<const unsigned char*>(output.constData())) == 1;
  if (ok && !aad.isEmpty()) {
    ok = EVP_EncryptUpdate(context, nullptr, &written,
        reinterpret_cast<const unsigned char*>(aad.data()), static_cast<int>(aad.size())) == 1;
  }
  if (ok && !plaintext.isEmpty()) {
    ok = EVP_EncryptUpdate(context,
        reinterpret_cast<unsigned char*>(output.data() + nonceSize), &written,
        reinterpret_cast<const unsigned char*>(plaintext.data()),
        static_cast<int>(plaintext.size())) == 1;
    total = written;
  }
  if (ok) {
    ok = EVP_EncryptFinal_ex(context,
        reinterpret_cast<unsigned char*>(output.data() + nonceSize + total), &written) == 1;
    total += written;
  }
  if (ok) {
    ok = EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_GET_TAG, tagSize,
                             output.data() + nonceSize + total) == 1;
  }
  EVP_CIPHER_CTX_free(context);
  if (!ok) throw std::runtime_error("test AES-GCM encryption failed");
  output.resize(nonceSize + total + tagSize);
  return output;
}

QByteArray encryptCbc(QByteArrayView key, QByteArrayView plaintext) {
  constexpr qsizetype ivSize = 16;
  QByteArray output(ivSize + plaintext.size() + EVP_MAX_BLOCK_LENGTH, Qt::Uninitialized);
  randombytes_buf(output.data(), ivSize);
  EVP_CIPHER_CTX* context = EVP_CIPHER_CTX_new();
  if (!context) throw std::runtime_error("test AES-CBC initialization failed");
  int written = 0;
  int total = 0;
  bool ok = EVP_EncryptInit_ex(context, EVP_aes_256_cbc(), nullptr,
      reinterpret_cast<const unsigned char*>(key.data()),
      reinterpret_cast<const unsigned char*>(output.constData())) == 1;
  if (ok && !plaintext.isEmpty()) {
    ok = EVP_EncryptUpdate(context,
        reinterpret_cast<unsigned char*>(output.data() + ivSize), &written,
        reinterpret_cast<const unsigned char*>(plaintext.data()),
        static_cast<int>(plaintext.size())) == 1;
    total = written;
  }
  if (ok) {
    ok = EVP_EncryptFinal_ex(context,
        reinterpret_cast<unsigned char*>(output.data() + ivSize + total), &written) == 1;
    total += written;
  }
  EVP_CIPHER_CTX_free(context);
  if (!ok) throw std::runtime_error("test AES-CBC encryption failed");
  output.resize(ivSize + total);
  return output;
}

QByteArray rosecFixture(quint32 version, const QByteArray& password,
                        const QString& provider, const QByteArray& secret) {
  if (sodium_init() < 0) throw std::runtime_error("libsodium initialization failed");
  std::array<unsigned char, 32> vaultKey{};
  std::array<unsigned char, 16> salt{};
  randombytes_buf(vaultKey.data(), vaultKey.size());
  randombytes_buf(salt.data(), salt.size());

  QByteArray wrappingKey(32, Qt::Uninitialized);
  if (PKCS5_PBKDF2_HMAC(password.constData(), password.size(), salt.data(),
          static_cast<int>(salt.size()), 1, EVP_sha256(), wrappingKey.size(),
          reinterpret_cast<unsigned char*>(wrappingKey.data())) != 1) {
    throw std::runtime_error("test PBKDF2 failed");
  }

  const QByteArray wrapperAad("rosec-vault-key-v2");
  const QByteArray wrappedKey = encryptGcm(
      wrappingKey, QByteArrayView(reinterpret_cast<const char*>(vaultKey.data()),
                                  static_cast<qsizetype>(vaultKey.size())),
      wrapperAad);
  QJsonObject kdf{{QStringLiteral("algorithm"), QStringLiteral("pbkdf2_sha256")},
                  {QStringLiteral("iterations"), 1},
                  {QStringLiteral("salt"), QString::fromLatin1(QByteArray(
                       reinterpret_cast<const char*>(salt.data()),
                       static_cast<qsizetype>(salt.size())).toBase64())}};
  QJsonObject wrapper{{QStringLiteral("wrap_version"), 2},
                      {QStringLiteral("wrapped_vault_key"),
                       QString::fromLatin1(wrappedKey.toBase64())},
                      {QStringLiteral("kdf"), kdf}};

  QJsonObject item{{QStringLiteral("label"), provider + QStringLiteral(" item")},
                   {QStringLiteral("attributes"), QJsonObject{
                       {QStringLiteral("provider"), provider}}},
                   {QStringLiteral("content_types"), QJsonObject{
                       {QStringLiteral("secret"), QStringLiteral("text/plain")}}},
                   {QStringLiteral("secrets"), QJsonObject{
                       {QStringLiteral("secret"), QString::fromLatin1(secret.toBase64())}}},
                   {QStringLiteral("created"), 1},
                   {QStringLiteral("modified"), 2}};
  const QByteArray plaintext = QJsonDocument(QJsonObject{
      {QStringLiteral("items"), QJsonArray{item}}}).toJson(QJsonDocument::Compact);
  const QByteArray key(reinterpret_cast<const char*>(vaultKey.data()),
                       static_cast<qsizetype>(vaultKey.size()));

  QByteArray encryptedData;
  QByteArray dataHmac;
  if (version == 4) {
    encryptedData = encryptGcm(key, plaintext, QByteArrayView("rosec-vault-data-v4", 19));
  } else {
    encryptedData = encryptCbc(key, plaintext);
    QByteArray macInput;
    if (version == 3) macInput.append("rosec-vault-v3\0", 15);
    macInput.append(encryptedData);
    dataHmac = hmac(deriveMacKey(key), macInput);
  }

  QJsonObject root{{QStringLiteral("version"), static_cast<int>(version)},
                   {QStringLiteral("wrapping_entries"), QJsonArray{wrapper}},
                   {QStringLiteral("encrypted_data"),
                    QString::fromLatin1(encryptedData.toBase64())}};
  if (version < 4) root.insert(QStringLiteral("hmac"), QString::fromLatin1(dataHmac.toBase64()));
  return QJsonDocument(root).toJson(QJsonDocument::Compact);
}

bool writePrivateFile(const QString& path, QByteArrayView bytes) {
  QFile file(path);
  if (!file.open(QIODevice::WriteOnly) || file.write(bytes.data(), bytes.size()) != bytes.size()) {
    return false;
  }
  file.close();
  return QFile::setPermissions(path, QFile::ReadOwner | QFile::WriteOwner);
}

QString configFor(const QStringList& paths, const QStringList& ids) {
  QString config;
  for (qsizetype index = 0; index < paths.size(); ++index) {
    config += QStringLiteral("[[provider]]\nid = \"%1\"\nkind = \"local\"\n")
                  .arg(ids.at(index));
    config += QStringLiteral("[provider.options]\npath = \"%1\"\n\n").arg(paths.at(index));
  }
  return config;
}

bool writeRosecConfig(const QString& configHome, const QStringList& paths,
                      const QStringList& ids) {
  const QString directory = configHome + QStringLiteral("/rosec");
  if (!QDir().mkpath(directory)) return false;
  const QByteArray contents = configFor(paths, ids).toUtf8();
  return writePrivateFile(directory + QStringLiteral("/config.toml"), contents);
}

class SecretServiceHarness final {
 public:
  explicit SecretServiceHarness(const QString& vaultPath)
      : m_serviceName(QStringLiteral("org.omarchy.secretstest.p%1.instance%2")
                          .arg(::getpid()).arg(++s_instance)),
        m_service(vaultPath, false), m_server(QDBusConnection::sessionBus()),
        m_clientName(QStringLiteral("omasecrets-test-client-%1-%2")
                         .arg(::getpid()).arg(s_instance)),
        m_client(QDBusConnection::connectToBus(QDBusConnection::SessionBus,
                                                m_clientName)) {
    if (!m_server.isConnected()) {
      m_error = QStringLiteral("test server bus disconnected: %1").arg(m_server.lastError().message());
    } else if (!m_client.isConnected()) {
      m_error = QStringLiteral("test client bus disconnected: %1").arg(m_client.lastError().message());
    } else if (!m_server.registerService(m_serviceName)) {
      m_error = QStringLiteral("could not register test service name: %1")
                    .arg(m_server.lastError().message());
    } else if (!m_server.registerVirtualObject(QLatin1String(kRootPath), &m_service,
                                               QDBusConnection::SubPath)) {
      m_error = QStringLiteral("could not register test object path: %1")
                    .arg(m_server.lastError().message());
    }
  }

  ~SecretServiceHarness() {
    if (m_server.isConnected()) {
      m_server.unregisterObject(QLatin1String(kRootPath), QDBusConnection::UnregisterTree);
      m_server.unregisterService(m_serviceName);
    }
    QDBusConnection::disconnectFromBus(m_clientName);
  }

  QString error() const { return m_error; }

  QDBusMessage call(const QString& interface, const QString& method,
                    const QVariantList& arguments = {}) {
    if (!m_error.isEmpty()) return {};
    auto request = QDBusMessage::createMethodCall(
        m_serviceName, QLatin1String(kRootPath), interface, method);
    request.setArguments(arguments);
    QDBusPendingCallWatcher watcher(m_client.asyncCall(request, 30000));
    QEventLoop loop;
    QTimer timeout;
    timeout.setSingleShot(true);
    QObject::connect(&watcher, &QDBusPendingCallWatcher::finished,
                     &loop, &QEventLoop::quit);
    QObject::connect(&timeout, &QTimer::timeout, &loop, &QEventLoop::quit);
    timeout.start(30000);
    if (!watcher.isFinished()) loop.exec();
    if (!watcher.isFinished()) {
      return QDBusMessage::createError(QStringLiteral("org.omarchy.SecretsTest.Timeout"),
                                       QStringLiteral("test D-Bus call timed out"));
    }
    return watcher.reply();
  }

 private:
  static inline int s_instance = 0;
  QString m_serviceName;
  omasecrets::SecretService m_service;
  QDBusConnection m_server;
  QString m_clientName;
  QDBusConnection m_client;
  QString m_error;
};

QStringList backupNames(const QString& directory, const QString& vaultFileName) {
  return QDir(directory).entryList(
      {vaultFileName + QStringLiteral(".rosec-original-*.vault")}, QDir::Files);
}

}  // namespace

using namespace omasecrets;

class VaultMigrationTests final : public QObject {
  Q_OBJECT

 private slots:
  void existingXdgRosecConfigBlocksEmptyInitialization() {
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    const QString configHome = temporary.path() + QStringLiteral("/config");
    const QString first = temporary.path() + QStringLiteral("/first.vault");
    const QString second = temporary.path() + QStringLiteral("/second.vault");
    const QString third = temporary.path() + QStringLiteral("/third.vault");
    ScopedEnvironment configEnv("XDG_CONFIG_HOME", configHome.toUtf8());
    QVERIFY(writeRosecConfig(configHome, {first, second, third},
                             {QStringLiteral("default_keyring"), QStringLiteral("work"),
                              QStringLiteral("personal")}));

    QCOMPARE(configuredLegacyVaults().size(), 3);
    QVERIFY(hasExistingLegacyVaults());
    QCOMPARE(primaryLegacyVaultPath(), first);
    QCOMPARE(preferredVaultPath(), first);

    SecretServiceHarness service(first);
    QVERIFY2(service.error().isEmpty(), qPrintable(service.error()));
    const auto status = service.call(QLatin1String(kSecretInterface), QStringLiteral("Status"));
    QVERIFY2(status.type() != QDBusMessage::ErrorMessage, qPrintable(status.errorMessage()));
    QCOMPARE(status.arguments().size(), 3);
    QVERIFY(!status.arguments().at(0).toBool());
    QVERIFY(!status.arguments().at(1).toBool());
    QVERIFY(status.arguments().at(2).toBool());

    const auto initialized = service.call(QLatin1String(kSecretInterface),
                                          QStringLiteral("Initialize"), {kPassword});
    QVERIFY2(initialized.type() != QDBusMessage::ErrorMessage,
             qPrintable(initialized.errorMessage()));
    QCOMPARE(initialized.arguments().size(), 1);
    QVERIFY(!initialized.arguments().first().toBool());
    QVERIFY(!QFileInfo::exists(first));
  }

  void importsThreeVaultVersionsInPlaceAndKeepsOnePassword() {
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    const QString configHome = temporary.path() + QStringLiteral("/config");
    const QString first = temporary.path() + QStringLiteral("/primary.vault");
    const QString second = temporary.path() + QStringLiteral("/work.vault");
    const QString third = temporary.path() + QStringLiteral("/personal.vault");
    ScopedEnvironment configEnv("XDG_CONFIG_HOME", configHome.toUtf8());

    const QList<QPair<quint32, QString>> fixtureData{
        {2, QStringLiteral("default_keyring")},
        {3, QStringLiteral("work")},
        {4, QStringLiteral("personal")}};
    const QStringList paths{first, second, third};
    const QStringList ids{QStringLiteral("default_keyring"), QStringLiteral("work"),
                          QStringLiteral("personal")};
    QList<QByteArray> originalFiles;
    for (qsizetype index = 0; index < fixtureData.size(); ++index) {
      const auto [version, provider] = fixtureData.at(index);
      const QByteArray secret = QByteArray("secret-for-") + provider.toUtf8();
      const QByteArray fixture = rosecFixture(version, kPassword, provider, secret);
      QVERIFY(writePrivateFile(paths.at(index), fixture));
      originalFiles << fixture;
    }
    QVERIFY(writeRosecConfig(configHome, paths, ids));

    SecretServiceHarness service(first);
    QVERIFY2(service.error().isEmpty(), qPrintable(service.error()));
    const auto imported = service.call(QLatin1String(kSecretInterface),
                                       QStringLiteral("ImportRosec"), {kPassword});
    QVERIFY2(imported.type() != QDBusMessage::ErrorMessage, qPrintable(imported.errorMessage()));
    QCOMPARE(imported.arguments().size(), 1);
    QVERIFY(imported.arguments().first().toBool());

    const auto primaryAfter = VaultFile::read(first);
    QVERIFY(primaryAfter.has_value());
    QVERIFY(VaultCipher::isNativeCiphertext(*primaryAfter));
    QCOMPARE(backupNames(temporary.path(), QFileInfo(first).fileName()).size(), 1);
    const QString backup = QDir(temporary.path()).filePath(
        backupNames(temporary.path(), QFileInfo(first).fileName()).first());
    QCOMPARE(VaultFile::read(backup).value(), originalFiles.first());
    QCOMPARE(VaultFile::read(second).value(), originalFiles.at(1));
    QCOMPARE(VaultFile::read(third).value(), originalFiles.at(2));
    QCOMPARE(preferredVaultPath(), first);

    const auto status = service.call(QLatin1String(kSecretInterface), QStringLiteral("Status"));
    QVERIFY2(status.type() != QDBusMessage::ErrorMessage, qPrintable(status.errorMessage()));
    QVERIFY(status.arguments().at(0).toBool());
    QVERIFY(status.arguments().at(1).toBool());
    QVERIFY(!status.arguments().at(2).toBool());

    VaultSession adopted(first);
    SecureBytes password(kPassword.size());
    std::copy(kPassword.cbegin(), kPassword.cend(), password.data());
    QVERIFY(adopted.unlock(std::move(password)));
    VaultDocument document = VaultDocument::parse(adopted.document());
    QCOMPARE(document.collectionForAlias(QStringLiteral("login")),
             QStringLiteral("/org/freedesktop/secrets/collection/default"));
    for (qsizetype index = 0; index < fixtureData.size(); ++index) {
      const auto [version, provider] = fixtureData.at(index);
      Q_UNUSED(version);
      const auto matches = document.search({{QStringLiteral("provider"), provider}});
      QCOMPARE(matches.size(), 1);
      const SecretItem* item = document.item(matches.first());
      QVERIFY(item);
      QCOMPARE(QByteArray(item->secret.view().data(), item->secret.size()),
               QByteArray("secret-for-") + provider.toUtf8());
      if (provider != QStringLiteral("default_keyring")) {
        const QString alias = provider;
        QVERIFY(!document.collectionForAlias(alias).isEmpty());
      }
    }

    const auto locked = service.call(QLatin1String(kSecretInterface), QStringLiteral("Lock"));
    QVERIFY2(locked.type() != QDBusMessage::ErrorMessage, qPrintable(locked.errorMessage()));
    const auto unlocked = service.call(QLatin1String(kSecretInterface),
                                       QStringLiteral("Unlock"), {kPassword});
    QVERIFY2(unlocked.type() != QDBusMessage::ErrorMessage, qPrintable(unlocked.errorMessage()));
    QVERIFY(unlocked.arguments().first().toBool());
  }

  void failedSecondaryVaultLeavesPrimaryAndAllSourcesUntouched() {
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    const QString configHome = temporary.path() + QStringLiteral("/config");
    const QString first = temporary.path() + QStringLiteral("/primary.vault");
    const QString second = temporary.path() + QStringLiteral("/work.vault");
    ScopedEnvironment configEnv("XDG_CONFIG_HOME", configHome.toUtf8());
    const QByteArray primary = rosecFixture(4, kPassword, QStringLiteral("default_keyring"),
                                           QByteArray("primary secret"));
    const QByteArray invalidSecondary("not a Rosec vault");
    QVERIFY(writePrivateFile(first, primary));
    QVERIFY(writePrivateFile(second, invalidSecondary));
    QVERIFY(writeRosecConfig(configHome, {first, second},
                             {QStringLiteral("default_keyring"), QStringLiteral("work")}));

    SecretServiceHarness service(first);
    QVERIFY2(service.error().isEmpty(), qPrintable(service.error()));
    const auto imported = service.call(QLatin1String(kSecretInterface),
                                       QStringLiteral("ImportRosec"), {kPassword});
    QVERIFY(imported.type() == QDBusMessage::ErrorMessage);
    QCOMPARE(VaultFile::read(first).value(), primary);
    QCOMPARE(VaultFile::read(second).value(), invalidSecondary);
    QVERIFY(backupNames(temporary.path(), QFileInfo(first).fileName()).isEmpty());
    QVERIFY(!QFileInfo::exists(configHome + QStringLiteral("/omarchy/secrets-vault-path")));
  }
};

QTEST_GUILESS_MAIN(VaultMigrationTests)
#include "test_vault_migration.moc"
