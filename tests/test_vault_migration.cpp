#include "gnomekeyringmigration.h"
#include "legacyvaults.h"
#include "rosecmigration.h"
#include "secretservice.h"
#include "vaultcipher.h"
#include "vaultdocument.h"
#include "vaultfile.h"
#include "vaultlocation.h"
#include "vaultsession.h"

#include <QCryptographicHash>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusPendingCallWatcher>
#include <QDBusUnixFileDescriptor>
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
#include <cerrno>
#include <fcntl.h>
#include <memory>
#include <stdexcept>
#include <unistd.h>

namespace {

constexpr auto kSecretInterface = "org.omarchy.Secrets1";
constexpr auto kRootPath = "/org/freedesktop/secrets";
constexpr auto kPortalPath = "/org/freedesktop/portal/desktop";
constexpr auto kPortalRequestInterface = "org.freedesktop.impl.portal.Request";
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
    } else if (!m_server.registerVirtualObject(QLatin1String(kPortalPath), &m_service,
                                               QDBusConnection::SubPath)) {
      m_error = QStringLiteral("could not register portal test object path: %1")
                    .arg(m_server.lastError().message());
    }
  }

  ~SecretServiceHarness() {
    if (m_server.isConnected()) {
      m_server.unregisterObject(QLatin1String(kRootPath), QDBusConnection::UnregisterTree);
      m_server.unregisterObject(QLatin1String(kPortalPath), QDBusConnection::UnregisterTree);
      m_server.unregisterService(m_serviceName);
    }
    QDBusConnection::disconnectFromBus(m_clientName);
  }

  QString error() const { return m_error; }
  QString serviceName() const { return m_serviceName; }
  bool registerPortalService() {
    return m_client.registerService(QStringLiteral("org.freedesktop.portal.Desktop"));
  }
  QDBusPendingCall callFromClient(const QDBusMessage& request) {
    return m_client.asyncCall(request, 5000);
  }

  QDBusMessage call(const QString& interface, const QString& method,
                    const QVariantList& arguments = {},
                    const QString& path = QLatin1String(kRootPath)) {
    if (!m_error.isEmpty()) return {};
    auto request = QDBusMessage::createMethodCall(
        m_serviceName, path, interface, method);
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

// GNOME Keyring wire-format helpers for fixture generation.

void appendUint32(QByteArray& out, quint32 value) {
  out.append(char((value >> 24) & 0xff));
  out.append(char((value >> 16) & 0xff));
  out.append(char((value >> 8) & 0xff));
  out.append(char(value & 0xff));
}

void appendUint64(QByteArray& out, quint64 value) {
  appendUint32(out, quint32(value >> 32));
  appendUint32(out, quint32(value & 0xffffffffU));
}

void appendString(QByteArray& out, const QString& value) {
  if (value.isNull()) {
    appendUint32(out, 0xffffffffU);
    return;
  }
  const QByteArray encoded = value.toUtf8();
  appendUint32(out, static_cast<quint32>(encoded.size()));
  out.append(encoded);
}

void appendBytes(QByteArray& out, const QByteArray& value) {
  appendUint32(out, static_cast<quint32>(value.size()));
  out.append(value);
}

struct GnomeFixtureAttribute final {
  QString name;
  QString text;
  bool isNumber = false;
  quint32 number = 0;
};

struct GnomeFixtureItem final {
  QString label;
  QByteArray secret;
  QList<GnomeFixtureAttribute> attributes;
};

QByteArray gnomeKeyringKeyMaterial(const QByteArray& password, const QByteArray& salt,
                                   quint32 iterations) {
  QByteArray digest = QCryptographicHash::hash(password + salt, QCryptographicHash::Sha256);
  for (quint32 round = 1; round < iterations; ++round) {
    digest = QCryptographicHash::hash(digest, QCryptographicHash::Sha256);
  }
  return digest;  // 16-byte key followed by the 16-byte IV.
}

QByteArray encryptAes128Cbc(QByteArrayView key, QByteArrayView iv, const QByteArray& padded) {
  QByteArray output(padded.size(), Qt::Uninitialized);
  EVP_CIPHER_CTX* context = EVP_CIPHER_CTX_new();
  if (!context) throw std::runtime_error("test AES-128-CBC initialization failed");
  int written = 0;
  const bool ok = EVP_EncryptInit_ex(context, EVP_aes_128_cbc(), nullptr,
      reinterpret_cast<const unsigned char*>(key.data()),
      reinterpret_cast<const unsigned char*>(iv.data())) == 1 &&
      EVP_CIPHER_CTX_set_padding(context, 0) == 1 &&
      EVP_EncryptUpdate(context, reinterpret_cast<unsigned char*>(output.data()), &written,
          reinterpret_cast<const unsigned char*>(padded.constData()),
          static_cast<int>(padded.size())) == 1 &&
      EVP_EncryptFinal_ex(context,
          reinterpret_cast<unsigned char*>(output.data()) + written, &written) == 1;
  EVP_CIPHER_CTX_free(context);
  if (!ok) throw std::runtime_error("test AES-128-CBC encryption failed");
  return output;
}

QByteArray gnomeKeyringFixture(const QByteArray& password, quint64 created,
                               quint64 modified, const QList<GnomeFixtureItem>& items) {
  const QByteArray salt = QByteArray::fromHex("0011223344556677");
  const quint32 iterations = 1234;

  QByteArray body;
  body.append("GnomeKeyring\n\r\0\n", 16);
  body.append(4, '\0');
  appendString(body, QStringLiteral("test keyring"));
  appendUint64(body, created);
  appendUint64(body, modified);
  appendUint32(body, 0);  // Flags.
  appendUint32(body, 0);  // Lock timeout.
  appendUint32(body, iterations);
  body.append(salt);
  for (int i = 0; i < 4; ++i) appendUint32(body, 0);  // Reserved.
  appendUint32(body, static_cast<quint32>(items.size()));
  for (qsizetype index = 0; index < items.size(); ++index) {
    appendUint32(body, static_cast<quint32>(index + 1));  // Item id.
    appendUint32(body, 0);                                // Generic secret type.
    appendUint32(body, static_cast<quint32>(items.at(index).attributes.size()));
    for (const auto& attribute : items.at(index).attributes) {
      appendString(body, attribute.name);
      appendUint32(body, attribute.isNumber ? 1 : 0);
      if (attribute.isNumber) appendUint32(body, attribute.number);
      else appendString(body, attribute.text);
    }
  }

  QByteArray plain;
  for (const auto& item : items) {
    appendString(plain, item.label);
    appendBytes(plain, item.secret);
    appendUint64(plain, created);
    appendUint64(plain, modified);
    appendString(plain, QString());  // Reserved string.
    for (int i = 0; i < 4; ++i) appendUint32(plain, 0);  // Reserved integers.
    appendUint32(plain, static_cast<quint32>(item.attributes.size()));
    for (const auto& attribute : item.attributes) {
      appendString(plain, attribute.name);
      appendUint32(plain, attribute.isNumber ? 1 : 0);
      if (attribute.isNumber) appendUint32(plain, attribute.number);
      else appendString(plain, attribute.text);
    }
    appendUint32(plain, 0);  // No ACL entries.
  }
  while (plain.size() % 16 != 0) plain.append('\0');
  const QByteArray digest = QCryptographicHash::hash(plain, QCryptographicHash::Md5);
  const QByteArray keyMaterial = gnomeKeyringKeyMaterial(password, salt, iterations);
  const QByteArray encrypted =
      encryptAes128Cbc(keyMaterial.left(16), keyMaterial.mid(16), digest + plain);

  appendUint32(body, static_cast<quint32>(encrypted.size()));
  body.append(encrypted);
  return body;
}

// GNOME Keyring's own upstream test fixture (pkcs11/secret-store/fixtures/
// encrypted.keyring in GNOME/gnome-keyring), password "my-keyring-password".
const char* kGnomeUpstreamFixtureBase64 =
    "R25vbWVLZXlyaW5nCg0ACgAAAAAAAAARdW5pdC10ZXN0LWtleXJpbmcAAAAAR2h0TAAAAABHaHRM"
    "AAAAAAAAAAAAAAdjSOKUfDa41JkAAAAAAAAAAAAAAAAAAAAAAAAAAgAAAAIAAAAAAAAAAAAAAAMA"
    "AAAAAAAABAAAAANkb2cAAAAAAAAAIDhmZGI2MDgwMWU5ZDM5YTUyODZhYTAxZGQxZjRmNGYzAAAA"
    "BGJpcmQAAAAAAAAAIDQzNmQ1YjViNmQ3YWQwODg1ZTlmM2RlZWRjYmVkY2M4AAAABmlndWFuYQAA"
    "AAAAAAAgZDQxZDhjZDk4ZjAwYjIwNGU5ODAwOTk4ZWNmODQyN2UAAAADbnVtAAAAARgkNkYAAAHA"
    "mmDsggwirsXWewtlQkJlcEwH4YPop6WVqtEnL2fhr9w7cVUpFpwi2QfuLETp2BXPps3ZI9FEpTal"
    "tqvM0nSlfWuUSr2gS0PGixUHk/iSYTL3MidPtDnXu7sQOJRzWgC67SmX6/MUsgFw1Y1nv/Su5JMz"
    "zlc8t+kAYuJmxbMyJVJA0FPzUr9ZCbTgIcDrQIzoYaR5YdQS91Ywm0ME56fkfeeBZ3tRWjzVzF6x"
    "bEX0RvsVhW5GKlz5C/l/GkQit94hRfd/MzsuXSGiJJEvAlnrXNevTgQgBqbiJe/n/LxWdsIaPOTC"
    "NXXfrgqOxDGBMZEWk3O7DDFhruRdRrEIcq6pZhJXNqvIwAcpsJBLzu7dcUL9UeiS4yThIAJoe+Wo"
    "8h3nmCSifmWuJKqGRR2VXIIxHuVj2yRyDfhWdQHTrAV4ccnGfLfWcZaJ0K6npQRikO8sEAg5VCnk"
    "7WcaFW8NaeFS/uIUV9pzpWtqMKvTSmRHl5GqnXzVI5oW97dBU726fJ4/35Re6JzKjFckIHuUVDVK"
    "Il5sqoHR0ga3jqhMCwA6IwtHSUkuf1u7zmUVmflWthVZsbZLsjqFOBTHvfDNB4xSeg==";

QByteArray gnomeUpstreamFixture() {
  return QByteArray::fromBase64(kGnomeUpstreamFixtureBase64);
}

QString writeGnomeKeyring(const QString& dataHome, const QString& name,
                          const QByteArray& contents) {
  const QString directory = dataHome + QStringLiteral("/keyrings");
  if (!QDir().mkpath(directory)) return {};
  const QString path = directory + QLatin1Char('/') + name + QStringLiteral(".keyring");
  if (!writePrivateFile(path, contents)) return {};
  return path;
}

}  // namespace

using namespace omasecrets;

class VaultMigrationTests final : public QObject {
  Q_OBJECT

 private slots:
  void initTestCase() {
    // The machine running these tests may have a real Secret Service
    // provider on the session bus; detecting it is out of scope here.
    qputenv("OMASECRETS_IGNORE_RUNNING_SERVICE", "1");
  }

  void cancelledPortalSecretRequestLeavesNoPendingRequest() {
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    SecretServiceHarness service(temporary.path() + QStringLiteral("/secrets.vault"));
    QVERIFY2(service.error().isEmpty(), qPrintable(service.error()));
    QVERIFY2(service.registerPortalService(), "test client could not own the portal name");

    QTemporaryFile secretPipe;
    QVERIFY(secretPipe.open());
    const QString handle = QStringLiteral("/org/freedesktop/portal/desktop/request/test_1");
    auto retrieve = QDBusMessage::createMethodCall(
        service.serviceName(), QLatin1String(kPortalPath),
        QStringLiteral("org.freedesktop.impl.portal.Secret"), QStringLiteral("RetrieveSecret"));
    retrieve.setArguments({QVariant::fromValue(QDBusObjectPath(handle)),
                           QStringLiteral("org.omarchy.test"),
                           QVariant::fromValue(QDBusUnixFileDescriptor(secretPipe.handle())),
                           QVariantMap{}});
    QDBusPendingCallWatcher retrieveWatcher(service.callFromClient(retrieve));
    QEventLoop loop;
    QTimer closeTimer;
    closeTimer.setSingleShot(true);
    QObject::connect(&retrieveWatcher, &QDBusPendingCallWatcher::finished,
                     &loop, &QEventLoop::quit);
    QObject::connect(&closeTimer, &QTimer::timeout, &loop, [&] {
      auto close = QDBusMessage::createMethodCall(
          service.serviceName(), handle, QLatin1String(kPortalRequestInterface),
          QStringLiteral("Close"));
      QDBusPendingCallWatcher* closeWatcher =
          new QDBusPendingCallWatcher(service.callFromClient(close), &loop);
      QObject::connect(closeWatcher, &QDBusPendingCallWatcher::finished, &loop, [&, closeWatcher] {
        const auto reply = closeWatcher->reply();
        QVERIFY2(reply.type() != QDBusMessage::ErrorMessage, qPrintable(reply.errorMessage()));
        closeWatcher->deleteLater();
      });
    });
    closeTimer.start(100);
    QTimer timeout;
    timeout.setSingleShot(true);
    QObject::connect(&timeout, &QTimer::timeout, &loop, &QEventLoop::quit);
    timeout.start(5000);
    if (!retrieveWatcher.isFinished()) loop.exec();
    QVERIFY2(retrieveWatcher.isFinished(), "cancelled RetrieveSecret call stayed queued");
    const auto reply = retrieveWatcher.reply();
    QVERIFY2(reply.type() != QDBusMessage::ErrorMessage, qPrintable(reply.errorMessage()));
    QCOMPARE(reply.arguments().size(), 2);
    QCOMPARE(reply.arguments().at(0).toUInt(), quint32(1));

    const auto repeatedClose = service.call(QLatin1String(kPortalRequestInterface),
                                            QStringLiteral("Close"), {}, handle);
    QCOMPARE(repeatedClose.type(), QDBusMessage::ErrorMessage);
  }

  void brokenPortalSecretPipeDoesNotTerminateService() {
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    ScopedEnvironment configEnv("XDG_CONFIG_HOME",
                                (temporary.path() + QStringLiteral("/config")).toUtf8());
    ScopedEnvironment dataEnv("XDG_DATA_HOME",
                              (temporary.path() + QStringLiteral("/data")).toUtf8());
    SecretServiceHarness service(temporary.path() + QStringLiteral("/secrets.vault"));
    QVERIFY2(service.error().isEmpty(), qPrintable(service.error()));
    QVERIFY2(service.registerPortalService(), "test client could not own the portal name");
    const auto initialized = service.call(QLatin1String(kSecretInterface),
                                          QStringLiteral("Initialize"), {kPassword});
    QVERIFY2(initialized.type() != QDBusMessage::ErrorMessage,
             qPrintable(initialized.errorMessage()));
    QVERIFY(initialized.arguments().first().toBool());

    int pipeFds[2]{};
    QVERIFY(::pipe(pipeFds) == 0);
    QVERIFY(::close(pipeFds[0]) == 0);
    const QString handle = QStringLiteral("/org/freedesktop/portal/desktop/request/test_broken_pipe");
    auto retrieve = QDBusMessage::createMethodCall(
        service.serviceName(), QLatin1String(kPortalPath),
        QStringLiteral("org.freedesktop.impl.portal.Secret"), QStringLiteral("RetrieveSecret"));
    retrieve.setArguments({QVariant::fromValue(QDBusObjectPath(handle)),
                           QStringLiteral("org.omarchy.test"),
                           QVariant::fromValue(QDBusUnixFileDescriptor(pipeFds[1])),
                           QVariantMap{}});
    QDBusPendingCallWatcher watcher(service.callFromClient(retrieve));
    QEventLoop loop;
    QTimer timeout;
    timeout.setSingleShot(true);
    QObject::connect(&watcher, &QDBusPendingCallWatcher::finished,
                     &loop, &QEventLoop::quit);
    QObject::connect(&timeout, &QTimer::timeout, &loop, &QEventLoop::quit);
    timeout.start(5000);
    if (!watcher.isFinished()) loop.exec();
    QVERIFY2(watcher.isFinished(), "broken-pipe RetrieveSecret call did not finish");
    const auto reply = watcher.reply();
    QVERIFY2(reply.type() != QDBusMessage::ErrorMessage, qPrintable(reply.errorMessage()));
    QCOMPARE(reply.arguments().first().toUInt(), quint32(2));
    QCOMPARE(::fcntl(pipeFds[1], F_GETFL),
             ::fcntl(pipeFds[1], F_GETFL) & ~O_NONBLOCK);
    QVERIFY(::close(pipeFds[1]) == 0);

    const auto status = service.call(QLatin1String(kSecretInterface), QStringLiteral("Status"));
    QVERIFY2(status.type() != QDBusMessage::ErrorMessage, qPrintable(status.errorMessage()));
    QVERIFY(status.arguments().at(1).toBool());
  }

  void fullPortalSecretPipeDoesNotBlockService() {
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    ScopedEnvironment configEnv("XDG_CONFIG_HOME",
                                (temporary.path() + QStringLiteral("/config")).toUtf8());
    ScopedEnvironment dataEnv("XDG_DATA_HOME",
                              (temporary.path() + QStringLiteral("/data")).toUtf8());
    SecretServiceHarness service(temporary.path() + QStringLiteral("/secrets.vault"));
    QVERIFY2(service.error().isEmpty(), qPrintable(service.error()));
    QVERIFY2(service.registerPortalService(), "test client could not own the portal name");
    const auto initialized = service.call(QLatin1String(kSecretInterface),
                                          QStringLiteral("Initialize"), {kPassword});
    QVERIFY2(initialized.type() != QDBusMessage::ErrorMessage,
             qPrintable(initialized.errorMessage()));
    QVERIFY(initialized.arguments().first().toBool());

    int pipeFds[2]{};
    QVERIFY(::pipe(pipeFds) == 0);
    const int flags = ::fcntl(pipeFds[1], F_GETFL);
    QVERIFY(flags >= 0);
    QVERIFY(::fcntl(pipeFds[1], F_SETFL, flags | O_NONBLOCK) == 0);
    std::array<char, 4096> fill{};
    while (true) {
      const auto count = ::write(pipeFds[1], fill.data(), fill.size());
      if (count > 0) continue;
      QVERIFY(count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
      break;
    }
    QVERIFY(::fcntl(pipeFds[1], F_SETFL, flags) == 0);

    const QString handle = QStringLiteral("/org/freedesktop/portal/desktop/request/test_full_pipe");
    auto retrieve = QDBusMessage::createMethodCall(
        service.serviceName(), QLatin1String(kPortalPath),
        QStringLiteral("org.freedesktop.impl.portal.Secret"), QStringLiteral("RetrieveSecret"));
    retrieve.setArguments({QVariant::fromValue(QDBusObjectPath(handle)),
                           QStringLiteral("org.omarchy.test"),
                           QVariant::fromValue(QDBusUnixFileDescriptor(pipeFds[1])),
                           QVariantMap{}});
    QDBusPendingCallWatcher watcher(service.callFromClient(retrieve));
    QEventLoop loop;
    QTimer timeout;
    timeout.setSingleShot(true);
    QObject::connect(&watcher, &QDBusPendingCallWatcher::finished,
                     &loop, &QEventLoop::quit);
    QObject::connect(&timeout, &QTimer::timeout, &loop, &QEventLoop::quit);
    timeout.start(5000);
    if (!watcher.isFinished()) loop.exec();
    QVERIFY2(watcher.isFinished(), "full-pipe RetrieveSecret call did not finish");
    const auto reply = watcher.reply();
    QVERIFY2(reply.type() != QDBusMessage::ErrorMessage, qPrintable(reply.errorMessage()));
    QCOMPARE(reply.arguments().first().toUInt(), quint32(2));
    QCOMPARE(::fcntl(pipeFds[1], F_GETFL),
             ::fcntl(pipeFds[1], F_GETFL) & ~O_NONBLOCK);
    QVERIFY(::close(pipeFds[0]) == 0);
    QVERIFY(::close(pipeFds[1]) == 0);

    const auto status = service.call(QLatin1String(kSecretInterface), QStringLiteral("Status"));
    QVERIFY2(status.type() != QDBusMessage::ErrorMessage, qPrintable(status.errorMessage()));
    QVERIFY(status.arguments().at(1).toBool());
  }

  void healthyPortalSecretPipeReceivesSecret() {
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    ScopedEnvironment configEnv("XDG_CONFIG_HOME",
                                (temporary.path() + QStringLiteral("/config")).toUtf8());
    ScopedEnvironment dataEnv("XDG_DATA_HOME",
                              (temporary.path() + QStringLiteral("/data")).toUtf8());
    SecretServiceHarness service(temporary.path() + QStringLiteral("/secrets.vault"));
    QVERIFY2(service.error().isEmpty(), qPrintable(service.error()));
    QVERIFY2(service.registerPortalService(), "test client could not own the portal name");
    const auto initialized = service.call(QLatin1String(kSecretInterface),
                                          QStringLiteral("Initialize"), {kPassword});
    QVERIFY2(initialized.type() != QDBusMessage::ErrorMessage,
             qPrintable(initialized.errorMessage()));
    QVERIFY(initialized.arguments().first().toBool());

    int pipeFds[2]{};
    QVERIFY(::pipe(pipeFds) == 0);
    const QString handle = QStringLiteral("/org/freedesktop/portal/desktop/request/test_healthy_pipe");
    auto retrieve = QDBusMessage::createMethodCall(
        service.serviceName(), QLatin1String(kPortalPath),
        QStringLiteral("org.freedesktop.impl.portal.Secret"), QStringLiteral("RetrieveSecret"));
    retrieve.setArguments({QVariant::fromValue(QDBusObjectPath(handle)),
                           QStringLiteral("org.omarchy.test"),
                           QVariant::fromValue(QDBusUnixFileDescriptor(pipeFds[1])),
                           QVariantMap{}});
    QDBusPendingCallWatcher watcher(service.callFromClient(retrieve));
    QEventLoop loop;
    QTimer timeout;
    timeout.setSingleShot(true);
    QObject::connect(&watcher, &QDBusPendingCallWatcher::finished,
                     &loop, &QEventLoop::quit);
    QObject::connect(&timeout, &QTimer::timeout, &loop, &QEventLoop::quit);
    timeout.start(5000);
    if (!watcher.isFinished()) loop.exec();
    QVERIFY2(watcher.isFinished(), "healthy RetrieveSecret call did not finish");
    const auto reply = watcher.reply();
    QVERIFY2(reply.type() != QDBusMessage::ErrorMessage, qPrintable(reply.errorMessage()));
    QCOMPARE(reply.arguments().first().toUInt(), quint32(0));
    QVERIFY((::fcntl(pipeFds[1], F_GETFL) & O_NONBLOCK) == 0);

    std::array<char, 64> received{};
    const auto count = ::read(pipeFds[0], received.data(), received.size());
    QVERIFY(count > 0);
    QVERIFY(::close(pipeFds[0]) == 0);
    QVERIFY(::close(pipeFds[1]) == 0);
  }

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
    QCOMPARE(status.arguments().size(), 4);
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
    const QString dataHome = temporary.path() + QStringLiteral("/data");
    const QString first = temporary.path() + QStringLiteral("/primary.vault");
    const QString second = temporary.path() + QStringLiteral("/work.vault");
    const QString third = temporary.path() + QStringLiteral("/personal.vault");
    ScopedEnvironment configEnv("XDG_CONFIG_HOME", configHome.toUtf8());
    ScopedEnvironment dataEnv("XDG_DATA_HOME", dataHome.toUtf8());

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
                                       QStringLiteral("ImportLegacy"), {kPassword});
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
                                       QStringLiteral("ImportLegacy"), {kPassword});
    QVERIFY(imported.type() == QDBusMessage::ErrorMessage);
    QCOMPARE(VaultFile::read(first).value(), primary);
    QCOMPARE(VaultFile::read(second).value(), invalidSecondary);
    QVERIFY(backupNames(temporary.path(), QFileInfo(first).fileName()).isEmpty());
    QVERIFY(!QFileInfo::exists(configHome + QStringLiteral("/omarchy/secrets-vault-path")));
  }

  void importsGnomeKeyringsAndKeepsLegacyFilesUntouched() {
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    const QString dataHome = temporary.path() + QStringLiteral("/data");
    const QString vaultPath = dataHome + QStringLiteral("/omarchy/secrets.vault");
    ScopedEnvironment dataEnv("XDG_DATA_HOME", dataHome.toUtf8());
    ScopedEnvironment configEnv("XDG_CONFIG_HOME",
                                (temporary.path() + QStringLiteral("/config")).toUtf8());
    const QByteArray keyringPassword("my-keyring-password");
    const QList<GnomeFixtureItem> loginItems{
        {QStringLiteral("Web sign-in"), QByteArray("browser-token"),
         {{QStringLiteral("xdg:schema"), QStringLiteral("org.gnome.keyring.NetworkPassword"), false, 0},
          {QStringLiteral("server"), QStringLiteral("example.com"), false, 0}}},
        {QStringLiteral("Hidden note"), QByteArray("plain-secret"),
         {{QStringLiteral("note"), QStringLiteral("hidden"), false, 0}}}};
    const QList<GnomeFixtureItem> workItems{
        {QStringLiteral("Work token"), QByteArray("work-secret"),
         {{QStringLiteral("application"), QStringLiteral("cli"), false, 0},
          {QStringLiteral("retries"), QString(), true, 3}}}};
    const QByteArray login = gnomeKeyringFixture(keyringPassword, 1'000'000'000, 1'000'000'100,
                                                 loginItems);
    const QByteArray work = gnomeKeyringFixture(keyringPassword, 2'000'000'000, 2'000'000'100,
                                                workItems);
    const QString loginPath = writeGnomeKeyring(dataHome, QStringLiteral("login"), login);
    const QString workPath = writeGnomeKeyring(dataHome, QStringLiteral("work"), work);
    QVERIFY(!loginPath.isEmpty() && !workPath.isEmpty());
    // Control files that GNOME Keyring keeps next to the keyrings are not
    // keyrings and must be ignored.
    QVERIFY(writePrivateFile(dataHome + QStringLiteral("/keyrings/default"),
                             QByteArray("login\n")));

    QCOMPARE(existingGnomeKeyrings().size(), 2);
    QVERIFY(hasExistingGnomeKeyrings());

    SecretServiceHarness service(vaultPath);
    QVERIFY2(service.error().isEmpty(), qPrintable(service.error()));
    const auto status = service.call(QLatin1String(kSecretInterface), QStringLiteral("Status"));
    QVERIFY2(status.type() != QDBusMessage::ErrorMessage, qPrintable(status.errorMessage()));
    QCOMPARE(status.arguments().size(), 4);
    QVERIFY(!status.arguments().at(0).toBool());
    QVERIFY(!status.arguments().at(1).toBool());
    // Keep the UI's keyring branch reachable; it shares the generic legacy
    // storage guard but is not a Rosec vault source.
    QVERIFY(!status.arguments().at(2).toBool());
    QVERIFY(status.arguments().at(3).toBool());

    // An empty replacement must not be creatable while keyring files exist.
    const auto initialized = service.call(QLatin1String(kSecretInterface),
                                          QStringLiteral("Initialize"), {keyringPassword});
    QVERIFY2(initialized.type() != QDBusMessage::ErrorMessage,
             qPrintable(initialized.errorMessage()));
    QVERIFY(!initialized.arguments().first().toBool());
    QVERIFY(!QFileInfo::exists(vaultPath));

    const auto imported = service.call(QLatin1String(kSecretInterface),
                                       QStringLiteral("ImportGnomeKeyring"), {keyringPassword});
    QVERIFY2(imported.type() != QDBusMessage::ErrorMessage, qPrintable(imported.errorMessage()));
    QVERIFY(imported.arguments().first().toBool());
    QVERIFY(QFileInfo::exists(vaultPath));

    // The legacy files are read-only inputs and stay byte-for-byte identical.
    QCOMPARE(VaultFile::read(loginPath).value(), login);
    QCOMPARE(VaultFile::read(workPath).value(), work);
    QVERIFY(backupNames(dataHome + QStringLiteral("/omarchy"),
                        QFileInfo(vaultPath).fileName()).isEmpty());

    const auto after = service.call(QLatin1String(kSecretInterface), QStringLiteral("Status"));
    QVERIFY2(after.type() != QDBusMessage::ErrorMessage, qPrintable(after.errorMessage()));
    QVERIFY(after.arguments().at(0).toBool());
    QVERIFY(after.arguments().at(1).toBool());
    QVERIFY(!after.arguments().at(3).toBool());

    VaultSession adopted(vaultPath);
    SecureBytes password(keyringPassword.size());
    std::copy(keyringPassword.cbegin(), keyringPassword.cend(), password.data());
    QVERIFY(adopted.unlock(std::move(password)));
    VaultDocument document = VaultDocument::parse(adopted.document());
    QCOMPARE(document.collectionForAlias(QStringLiteral("login")),
             QStringLiteral("/org/freedesktop/secrets/collection/default"));
    QVERIFY(!document.collectionForAlias(QStringLiteral("work")).isEmpty());

    const auto web = document.search({{QStringLiteral("server"), QStringLiteral("example.com")}});
    QCOMPARE(web.size(), 1);
    const SecretItem* webItem = document.item(web.first());
    QVERIFY(webItem);
    QCOMPARE(webItem->label, QStringLiteral("Web sign-in"));
    QCOMPARE(QByteArray(webItem->secret.view().data(), webItem->secret.size()),
             QByteArray("browser-token"));
    QCOMPARE(webItem->contentType, QStringLiteral("text/plain"));

    const auto note = document.search({{QStringLiteral("note"), QStringLiteral("hidden")}});
    QCOMPARE(note.size(), 1);
    const SecretItem* noteItem = document.item(note.first());
    QVERIFY(noteItem);
    QCOMPARE(noteItem->label, QStringLiteral("Hidden note"));
    QCOMPARE(QByteArray(noteItem->secret.view().data(), noteItem->secret.size()),
             QByteArray("plain-secret"));

    const auto token = document.search({{QStringLiteral("application"), QStringLiteral("cli")},
                                        {QStringLiteral("xdg:schema"),
                                         QStringLiteral("org.freedesktop.Secret.Generic")}});
    QCOMPARE(token.size(), 1);
    const SecretItem* tokenItem = document.item(token.first());
    QVERIFY(tokenItem);
    QCOMPARE(tokenItem->label, QStringLiteral("Work token"));
    QCOMPARE(QByteArray(tokenItem->secret.view().data(), tokenItem->secret.size()),
             QByteArray("work-secret"));
    QCOMPARE(tokenItem->attributes.value(QStringLiteral("retries")), QStringLiteral("3"));
  }

  void gnomeKeyringPasswordWorksWithStaleLegacyProviderConfig() {
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    const QString configHome = temporary.path() + QStringLiteral("/config");
    const QString dataHome = temporary.path() + QStringLiteral("/data");
    const QString legacyPath = temporary.path() + QStringLiteral("/old-provider.vault");
    const QString destination = dataHome + QStringLiteral("/omarchy/secrets.vault");
    ScopedEnvironment configEnv("XDG_CONFIG_HOME", configHome.toUtf8());
    ScopedEnvironment dataEnv("XDG_DATA_HOME", dataHome.toUtf8());

    const QByteArray staleLegacyData("not a supported legacy vault");
    QVERIFY(writePrivateFile(legacyPath, staleLegacyData));
    QVERIFY(writeRosecConfig(configHome, {legacyPath}, {QStringLiteral("default_keyring")}));

    const QByteArray keyringPassword("my-keyring-password");
    const QByteArray keyring = gnomeKeyringFixture(
        keyringPassword, 1, 2,
        {{QStringLiteral("Saved login"), QByteArray("imported-secret"), {}}});
    const QString keyringPath = writeGnomeKeyring(dataHome, QStringLiteral("login"), keyring);
    QVERIFY(!keyringPath.isEmpty());

    // A leftover provider config must neither choose its file as the new
    // destination nor intercept the password intended for the keyring.
    QCOMPARE(preferredVaultPath(), destination);
    SecretServiceHarness service(preferredVaultPath());
    QVERIFY2(service.error().isEmpty(), qPrintable(service.error()));
    const auto status = service.call(QLatin1String(kSecretInterface), QStringLiteral("Status"));
    QVERIFY2(status.type() != QDBusMessage::ErrorMessage, qPrintable(status.errorMessage()));
    QVERIFY(status.arguments().at(2).toBool());
    QVERIFY(status.arguments().at(3).toBool());

    const auto imported = service.call(QLatin1String(kSecretInterface),
                                       QStringLiteral("ImportLegacy"), {keyringPassword});
    QVERIFY2(imported.type() != QDBusMessage::ErrorMessage, qPrintable(imported.errorMessage()));
    QVERIFY(imported.arguments().first().toBool());
    QCOMPARE(VaultFile::read(legacyPath).value(), staleLegacyData);
    QCOMPARE(VaultFile::read(keyringPath).value(), keyring);

    VaultSession adopted(destination);
    SecureBytes password(keyringPassword.size());
    std::copy(keyringPassword.cbegin(), keyringPassword.cend(), password.data());
    QVERIFY(adopted.unlock(std::move(password)));
    const auto document = VaultDocument::parse(adopted.document());
    const auto paths = document.itemPaths(document.collectionForAlias(QStringLiteral("login")));
    QCOMPARE(paths.size(), 1);
    const auto* item = document.item(paths.first());
    QVERIFY(item);
    QCOMPARE(item->label, QStringLiteral("Saved login"));
    QCOMPARE(QByteArray(item->secret.view().data(), item->secret.size()),
             QByteArray("imported-secret"));
  }

  void importsGnomeKeyringsUpstreamFixture() {
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    const QString dataHome = temporary.path() + QStringLiteral("/data");
    ScopedEnvironment dataEnv("XDG_DATA_HOME", dataHome.toUtf8());
    const QString path = writeGnomeKeyring(dataHome, QStringLiteral("login"),
                                           gnomeUpstreamFixture());
    QVERIFY(!path.isEmpty());
    QCOMPARE(existingGnomeKeyrings().size(), 1);

    const QByteArray keyringPassword("my-keyring-password");
    SecureBytes password(keyringPassword.size());
    std::copy(keyringPassword.cbegin(), keyringPassword.cend(), password.data());
    const VaultDocument document =
        importGnomeKeyrings(existingGnomeKeyrings(), password.view());
    const auto matches = document.search({{QStringLiteral("dog"), QStringLiteral("woof")}});
    QCOMPARE(matches.size(), 1);
    const SecretItem* item = document.item(matches.first());
    QVERIFY(item);
    QCOMPARE(item->label, QStringLiteral("Barnyard"));
    QCOMPARE(QByteArray(item->secret.view().data(), item->secret.size()),
             QByteArray("item-secret"));
    QCOMPARE(item->attributes.value(QStringLiteral("bird")), QStringLiteral("cheep"));
    QCOMPARE(item->attributes.value(QStringLiteral("iguana")), QString());
    QCOMPARE(item->attributes.value(QStringLiteral("num")), QStringLiteral("3"));
    QCOMPARE(item->attributes.value(QStringLiteral("xdg:schema")),
             QStringLiteral("org.freedesktop.Secret.Generic"));
    QCOMPARE(document.itemPaths(document.collectionForAlias(QStringLiteral("default"))).size(), 2);
  }

  void wrongGnomeKeyringPasswordImportsNothing() {
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    const QString dataHome = temporary.path() + QStringLiteral("/data");
    const QString vaultPath = dataHome + QStringLiteral("/omarchy/secrets.vault");
    ScopedEnvironment dataEnv("XDG_DATA_HOME", dataHome.toUtf8());
    const QByteArray keyringPassword("my-keyring-password");
    const QByteArray fixture = gnomeKeyringFixture(keyringPassword, 1, 2, {
        {QStringLiteral("Entry"), QByteArray("secret"), {}}});
    const QString keyringPath = writeGnomeKeyring(dataHome, QStringLiteral("login"), fixture);
    QVERIFY(!keyringPath.isEmpty());

    bool threw = false;
    try {
      const QByteArray wrong("not the password");
      SecureBytes password(wrong.size());
      std::copy(wrong.cbegin(), wrong.cend(), password.data());
      static_cast<void>(importGnomeKeyrings(existingGnomeKeyrings(), password.view()));
    } catch (const std::exception&) {
      threw = true;
    }
    QVERIFY(threw);
    QCOMPARE(VaultFile::read(keyringPath).value(), fixture);
    QVERIFY(!QFileInfo::exists(vaultPath));

    SecretServiceHarness service(vaultPath);
    QVERIFY2(service.error().isEmpty(), qPrintable(service.error()));
    // A wrong password surfaces as a D-Bus error, like the Rosec import.
    const auto imported = service.call(QLatin1String(kSecretInterface),
                                       QStringLiteral("ImportGnomeKeyring"),
                                       {QByteArray("not the password")});
    QVERIFY(imported.type() == QDBusMessage::ErrorMessage);
    QVERIFY(imported.errorMessage().contains(QStringLiteral("GNOME Keyring password is incorrect")));
    QVERIFY(!imported.errorMessage().contains(QStringLiteral("not the password")));
    QVERIFY(!QFileInfo::exists(vaultPath));
    QCOMPARE(VaultFile::read(keyringPath).value(), fixture);
  }
};

QTEST_GUILESS_MAIN(VaultMigrationTests)
#include "test_vault_migration.moc"
