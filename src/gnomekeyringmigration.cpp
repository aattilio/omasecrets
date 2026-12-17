#include "gnomekeyringmigration.h"

#include "securebytes.h"
#include "vaultfile.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QScopeGuard>
#include <QStandardPaths>
#include <QStringList>
#include <QtEndian>

#include <openssl/evp.h>
#include <sodium.h>

#include <algorithm>
#include <limits>
#include <vector>
#include <stdexcept>
#include <sys/types.h>
#include <unistd.h>

namespace omasecrets {
namespace {

constexpr qsizetype kMaxKeyrings = 32;
constexpr qsizetype kMaxKeyringBytes = 64 * 1024 * 1024;
constexpr quint32 kMaxItems = 100'000;
constexpr quint32 kMaxAclEntries = 1000;
constexpr quint32 kMaxAttributes = 1000;
// GNOME Keyring generates between 1000 and 4096 SHA-256 rounds; reject KDF
// records that demand far more before they are ever run.
constexpr quint32 kMaxHashIterations = 1'000'000;

constexpr char kHeader[] = "GnomeKeyring\n\r\0\n";
constexpr qsizetype kHeaderSize = 16;
constexpr qsizetype kVersionSize = 4;
constexpr qsizetype kSaltSize = 8;

QString keyringsDirectory() {
  return QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation) +
         QStringLiteral("/keyrings");
}

bool isPrivateUserFile(const QFileInfo& info) {
  constexpr auto sharedPermissions =
      QFile::ReadGroup | QFile::WriteGroup | QFile::ExeGroup |
      QFile::ReadOther | QFile::WriteOther | QFile::ExeOther;
  return info.isFile() && !info.isSymLink() && info.ownerId() == ::geteuid() &&
         (info.permissions() & sharedPermissions) == 0;
}

// A keyring file starts with the magic header followed by four zero version,
// crypto, and hash bytes; anything else is a control or unrelated file.
bool looksLikeGnomeKeyring(const QString& path) {
  QFile file(path);
  if (!file.open(QIODevice::ReadOnly)) return false;
  const auto magic = file.read(kHeaderSize + kVersionSize);
  return magic.size() == kHeaderSize + kVersionSize &&
         magic.startsWith(QByteArray(kHeader, kHeaderSize)) &&
         magic.mid(kHeaderSize, kVersionSize) == QByteArray(kVersionSize, '\0');
}

// Reader over the big-endian keyring wire format, with bounds checks.
class KeyringReader final {
 public:
  KeyringReader(QByteArrayView data, const char* context)
      : m_data(data), m_context(context) {}

  quint32 uint32() {
    if (m_offset + 4 > m_data.size()) fail("unexpected end of keyring data");
    const auto value = qFromBigEndian<quint32>(
        reinterpret_cast<const uchar*>(m_data.data()) + m_offset);
    m_offset += 4;
    return value;
  }

  quint64 time() {
    const quint64 high = uint32();
    return (high << 32) | uint32();
  }

  QByteArrayView bytes(qsizetype count) {
    if (count < 0 || m_offset + count > m_data.size()) {
      fail("unexpected end of keyring data");
    }
    const auto value = m_data.sliced(m_offset, count);
    m_offset += count;
    return value;
  }

  // A string is a uint32 length plus bytes; NULL is encoded as 0xffffffff.
  QString string() {
    const quint32 length = uint32();
    if (length == 0xffffffffU) return {};
    constexpr quint32 kMaxTextBytes = 16 * 1024 * 1024;
    if (length > kMaxTextBytes) fail("keyring string is too long");
    const auto encoded = bytes(static_cast<qsizetype>(length));
    const QString value = QString::fromUtf8(encoded);
    if (value.toUtf8() != encoded) fail("keyring string is not valid UTF-8");
    return value;
  }

  [[nodiscard]] qsizetype remaining() const { return m_data.size() - m_offset; }

  [[noreturn]] void fail(const char* reason) const {
    throw std::runtime_error(std::string("a GNOME Keyring file ") + m_context +
                             " is corrupt: " + reason);
  }

 private:
  QByteArrayView m_data;
  const char* m_context;
  qsizetype m_offset = 0;
};

// Mirrors gnome-keyring's egg_symkey_generate_simple for AES-128 with SHA-256:
// a plain iterated hash of password and salt, split into a 16-byte key and a
// 16-byte IV.
struct KeyMaterial final {
  SecureBytes key;
  SecureBytes iv;
};

KeyMaterial deriveKeyMaterial(QByteArrayView password, QByteArrayView salt,
                              quint32 iterations) {
  EVP_MD_CTX* context = EVP_MD_CTX_new();
  if (!context) throw std::runtime_error("GNOME Keyring key derivation failed");
  auto freeContext = qScopeGuard([context] { EVP_MD_CTX_free(context); });

  SecureBytes digest(32);
  unsigned int digestSize = 0;
  const auto update = [&](const void* data, size_t size) {
    return size == 0 ||
           EVP_DigestUpdate(context, data, size) == 1;
  };
  if (EVP_DigestInit_ex(context, EVP_sha256(), nullptr) != 1 ||
      !update(password.data(), static_cast<size_t>(password.size())) ||
      !update(salt.data(), static_cast<size_t>(salt.size())) ||
      EVP_DigestFinal_ex(context,
                         reinterpret_cast<unsigned char*>(digest.data()),
                         &digestSize) != 1 || digestSize != 32) {
    throw std::runtime_error("GNOME Keyring key derivation failed");
  }
  for (quint32 round = 1; round < iterations; ++round) {
    if (EVP_DigestInit_ex(context, EVP_sha256(), nullptr) != 1 ||
        EVP_DigestUpdate(context, digest.data(), static_cast<size_t>(digest.size())) != 1 ||
        EVP_DigestFinal_ex(context,
                           reinterpret_cast<unsigned char*>(digest.data()),
                           &digestSize) != 1 || digestSize != 32) {
      throw std::runtime_error("GNOME Keyring key derivation failed");
    }
  }
  KeyMaterial material;
  material.key = SecureBytes(16);
  material.iv = SecureBytes(16);
  std::copy(digest.data(), digest.data() + 16, material.key.data());
  std::copy(digest.data() + 16, digest.data() + 32, material.iv.data());
  return material;
}

SecureBytes aesCbcDecrypt(QByteArrayView encrypted, const KeyMaterial& material) {
  if (encrypted.isEmpty() || encrypted.size() % 16 != 0) {
    throw std::runtime_error("a GNOME Keyring file has an invalid encrypted block");
  }
  SecureBytes plaintext(encrypted.size());
  EVP_CIPHER_CTX* context = EVP_CIPHER_CTX_new();
  if (!context) throw std::runtime_error("GNOME Keyring decryption failed");
  int written = 0;
  int finalWritten = 0;
  bool ok = EVP_DecryptInit_ex(context, EVP_aes_128_cbc(), nullptr,
      reinterpret_cast<const unsigned char*>(material.key.view().data()),
      reinterpret_cast<const unsigned char*>(material.iv.view().data())) == 1 &&
      EVP_CIPHER_CTX_set_padding(context, 0) == 1 &&
      EVP_DecryptUpdate(context,
          reinterpret_cast<unsigned char*>(plaintext.data()), &written,
          reinterpret_cast<const unsigned char*>(encrypted.data()),
          static_cast<int>(encrypted.size())) == 1 &&
      EVP_DecryptFinal_ex(context,
          reinterpret_cast<unsigned char*>(plaintext.data()) + written,
          &finalWritten) == 1 &&
      written + finalWritten == encrypted.size();
  EVP_CIPHER_CTX_free(context);
  if (!ok) throw std::runtime_error("GNOME Keyring decryption failed");
  return plaintext;
}

// The first block bytes hold the MD5 of everything after them; a mismatch
// means the password was wrong or the data is corrupt.
bool verifyDecrypted(const SecureBytes& plaintext) {
  if (plaintext.size() < 32) return false;
  SecureBytes digest(16);
  unsigned int digestSize = 0;
  if (EVP_Digest(plaintext.view().data() + 16,
                 static_cast<size_t>(plaintext.size() - 16),
                 reinterpret_cast<unsigned char*>(digest.data()), &digestSize,
                 EVP_md5(), nullptr) != 1 ||
      digestSize != static_cast<unsigned int>(digest.size())) {
    throw std::runtime_error("GNOME Keyring verification failed");
  }
  return sodium_memcmp(digest.data(), plaintext.view().data(),
                       static_cast<size_t>(digest.size())) == 0;
}

QString schemaNameForType(quint32 type) {
  switch (type & 0x0000ffffU) {
    case 1: return QStringLiteral("org.gnome.keyring.NetworkPassword");
    case 2: return QStringLiteral("org.gnome.keyring.Note");
    case 3: return QStringLiteral("org.gnome.keyring.ChainedKeyring");
    case 4: return QStringLiteral("org.gnome.keyring.EncryptionKey");
    case 0x100: return QStringLiteral("org.gnome.keyring.PkStorage");
    default: return QStringLiteral("org.freedesktop.Secret.Generic");
  }
}

void skipAcl(KeyringReader& reader) {
  const quint32 count = reader.uint32();
  if (count > kMaxAclEntries) reader.fail("keyring ACL is too long");
  for (quint32 entry = 0; entry < count; ++entry) {
    static_cast<void>(reader.uint32());
    static_cast<void>(reader.string());
    static_cast<void>(reader.string());
    static_cast<void>(reader.string());
    static_cast<void>(reader.uint32());
  }
}

QMap<QString, QString> readAttributes(KeyringReader& reader) {
  const quint32 count = reader.uint32();
  if (count > kMaxAttributes) reader.fail("keyring attribute list is too long");
  QMap<QString, QString> attributes;
  for (quint32 entry = 0; entry < count; ++entry) {
    const QString name = reader.string();
    if (name.isEmpty() || attributes.contains(name)) {
      reader.fail("keyring attribute name is invalid");
    }
    const quint32 type = reader.uint32();
    if (type == 0) {
      attributes.insert(name, reader.string());
    } else if (type == 1) {
      attributes.insert(name, QString::number(reader.uint32()));
    } else {
      reader.fail("keyring attribute type is unsupported");
    }
  }
  return attributes;
}

}  // namespace

QVector<GnomeKeyringSource> existingGnomeKeyrings() {
  QDir directory(keyringsDirectory());
  if (!directory.exists()) return {};
  QVector<GnomeKeyringSource> keyrings;
  const auto entries = directory.entryList(QStringList{QStringLiteral("*.keyring")},
                                           QDir::Files, QDir::Name);
  for (const QString& entry : entries) {
    if (keyrings.size() >= kMaxKeyrings) break;
    const QFileInfo info(directory.absoluteFilePath(entry));
    if (!isPrivateUserFile(info) || info.size() > kMaxKeyringBytes) continue;
    if (!looksLikeGnomeKeyring(info.absoluteFilePath())) continue;
    keyrings.append({info.absoluteFilePath(), info.completeBaseName()});
  }
  return keyrings;
}

bool hasExistingGnomeKeyrings() { return !existingGnomeKeyrings().isEmpty(); }

VaultDocument importGnomeKeyrings(const QVector<GnomeKeyringSource>& keyrings,
                                  QByteArrayView password) {
  if (keyrings.isEmpty() || keyrings.size() > kMaxKeyrings || password.isEmpty() ||
      password.size() > 1024) {
    throw std::invalid_argument("GNOME Keyring import request is invalid");
  }
  // GNOME's default keyring is the one named "login"; anything else only
  // migrates alongside it, never as an ambiguous primary on its own.
  qsizetype primaryIndex = -1;
  for (qsizetype index = 0; index < keyrings.size(); ++index) {
    if (keyrings.at(index).name == QStringLiteral("login")) {
      if (primaryIndex >= 0) {
        throw std::runtime_error("GNOME Keyring has an ambiguous primary keyring");
      }
      primaryIndex = index;
    }
  }
  if (primaryIndex < 0 && keyrings.size() != 1) {
    throw std::runtime_error("GNOME Keyring has no unambiguous primary keyring");
  }
  if (primaryIndex < 0) primaryIndex = 0;

  VaultDocument destination = VaultDocument::empty();
  for (qsizetype index = 0; index < keyrings.size(); ++index) {
    const auto& keyring = keyrings.at(index);
    if (keyring.path.isEmpty() || keyring.name.isEmpty()) {
      throw std::runtime_error("a GNOME Keyring source is not usable for migration");
    }
    const auto ciphertext = VaultFile::read(keyring.path);
    if (!ciphertext || ciphertext->size() < kHeaderSize + kVersionSize ||
        ciphertext->size() > kMaxKeyringBytes) {
      throw std::runtime_error("a GNOME Keyring file could not be read safely");
    }
    if (!ciphertext->startsWith(QByteArray(kHeader, kHeaderSize)) ||
        ciphertext->mid(kHeaderSize, kVersionSize) != QByteArray(kVersionSize, '\0')) {
      throw std::runtime_error("a GNOME Keyring file has an unsupported format");
    }

    KeyringReader reader(*ciphertext, qPrintable(keyring.name));
    reader.bytes(kHeaderSize + kVersionSize);
    static_cast<void>(reader.string());  // Keyring display name.
    static_cast<void>(reader.time());    // Created.
    static_cast<void>(reader.time());    // Modified.
    static_cast<void>(reader.uint32());  // Flags.
    static_cast<void>(reader.uint32());  // Lock timeout.
    const quint32 iterations = reader.uint32();
    if (iterations < 1 || iterations > kMaxHashIterations) {
      reader.fail("keyring KDF iteration count is unsupported");
    }
    const auto salt = reader.bytes(kSaltSize);
    reader.bytes(16);  // Reserved.
    const quint32 itemCount = reader.uint32();
    if (itemCount > kMaxItems) reader.fail("keyring item count is too large");

    std::vector<quint32> itemTypes;
    for (quint32 item = 0; item < itemCount; ++item) {
      static_cast<void>(reader.uint32());  // Item id.
      itemTypes.push_back(reader.uint32());
      // Hashed attribute values only speed up searches; the encrypted
      // section carries the real ones.
      static_cast<void>(readAttributes(reader));
    }
    const quint32 cryptoSize = reader.uint32();
    if (cryptoSize % 16 != 0 || reader.remaining() < static_cast<qsizetype>(cryptoSize)) {
      reader.fail("keyring encrypted block is truncated");
    }
    const auto encrypted = reader.bytes(static_cast<qsizetype>(cryptoSize));

    const auto material = deriveKeyMaterial(password, salt, iterations);
    auto plaintext = aesCbcDecrypt(encrypted, material);
    if (!verifyDecrypted(plaintext)) {
      sodium_memzero(plaintext.data(), static_cast<size_t>(plaintext.size()));
      throw std::runtime_error("GNOME Keyring password is incorrect");
    }

    struct ImportedItem final {
      QString label;
      SecureBytes secret;
      quint64 created = 0;
      quint64 modified = 0;
      QMap<QString, QString> attributes;
    };
    std::vector<ImportedItem> items;
    {
      // The reader walks the decrypted buffer in place; SecureBytes wipes it
      // again when it goes out of scope.
      KeyringReader itemsReader(plaintext.view(), qPrintable(keyring.name));
      itemsReader.bytes(16);  // Verification hash.
      for (quint32 item = 0; item < itemCount; ++item) {
        ImportedItem imported;
        imported.label = itemsReader.string();
        const quint32 secretSize = itemsReader.uint32();
        const auto secret = itemsReader.bytes(static_cast<qsizetype>(secretSize));
        imported.secret = SecureBytes(secret.size());
        if (!secret.isEmpty()) {
          std::copy(secret.data(), secret.data() + secret.size(), imported.secret.data());
          sodium_memzero(const_cast<char*>(secret.data()), static_cast<size_t>(secret.size()));
        }
        imported.created = itemsReader.time();
        imported.modified = itemsReader.time();
        static_cast<void>(itemsReader.string());  // Reserved string.
        itemsReader.bytes(16);                    // Reserved integers.
        imported.attributes = readAttributes(itemsReader);
        if (!imported.attributes.contains(QStringLiteral("xdg:schema"))) {
          imported.attributes.insert(QStringLiteral("xdg:schema"),
                                     schemaNameForType(itemTypes.at(item)));
        }
        skipAcl(itemsReader);
        items.push_back(std::move(imported));
      }
    }

    const bool primary = index == primaryIndex;
    const QString collectionPath =
        primary ? destination.collectionForAlias(QStringLiteral("default"))
                : destination.createCollection(keyring.name);
    if (collectionPath.isEmpty()) {
      throw std::runtime_error("could not create a migrated collection");
    }
    destination.setAlias(keyring.name, collectionPath);
    for (auto& imported : items) {
      // GNOME Keyring files can carry items without a display name.
      if (imported.label.isEmpty()) imported.label = keyring.name;
      destination.importItem(collectionPath, std::move(imported.label),
                             imported.attributes, QStringLiteral("text/plain"),
                             std::move(imported.secret), imported.created,
                             imported.modified);
    }
  }
  return destination;
}

}  // namespace omasecrets
