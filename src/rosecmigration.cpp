#include "rosecmigration.h"

#include "securebytes.h"
#include "vaultfile.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QUuid>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <sodium.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <limits>
#include <stdexcept>

namespace omasecrets {
namespace {

constexpr qsizetype kMaxProviders = 32;
constexpr qsizetype kMaxVaultBytes = 64 * 1024 * 1024;
constexpr qsizetype kMaxWrappingEntries = 32;
constexpr quint32 kMaxPbkdf2Iterations = 2'000'000;
constexpr quint32 kMaxArgonIterations = 10;
constexpr quint32 kMaxArgonMemoryKib = 65'536;
// libsodium's Argon2id API uses one lane; reject KDF records that require more.
constexpr quint32 kMaxArgonParallelism = 1;

struct ParsedVault final {
  QJsonObject root;
  SecureBytes plaintext;
};

QByteArray decodeBase64(const QString& encoded, const char* field) {
  const auto decoded = QByteArray::fromBase64Encoding(
      encoded.toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
  if (decoded.decodingStatus != QByteArray::Base64DecodingStatus::Ok) {
    throw std::invalid_argument(std::string("invalid base64 in Rosec ") + field);
  }
  return decoded.decoded;
}

quint32 requiredBoundedNumber(const QJsonObject& object, const char* field,
                              quint32 minimum, quint32 maximum,
                              quint32 defaultValue = 0) {
  const auto value = object.value(QLatin1String(field));
  if (value.isUndefined() && (defaultValue != 0 || (minimum == 0 && maximum == 0))) {
    return defaultValue;
  }
  if (!value.isDouble() || value.toDouble() < minimum ||
      value.toDouble() > maximum || std::floor(value.toDouble()) != value.toDouble()) {
    throw std::invalid_argument(std::string("unsupported Rosec ") + field);
  }
  return static_cast<quint32>(value.toDouble());
}

SecureBytes deriveWrappingKey(QByteArrayView password, const QJsonObject& kdf) {
  const auto saltString = kdf.value(QStringLiteral("salt"));
  if (!saltString.isString()) throw std::invalid_argument("Rosec KDF salt is missing");
  auto salt = decodeBase64(saltString.toString(), "KDF salt");
  if (salt.size() < 16 || salt.size() > 64) {
    sodium_memzero(salt.data(), static_cast<size_t>(salt.size()));
    throw std::invalid_argument("Rosec KDF salt size is unsupported");
  }
  const auto algorithmValue = kdf.value(QStringLiteral("algorithm"));
  const auto algorithm = algorithmValue.isUndefined()
                             ? QStringLiteral("pbkdf2_sha256")
                             : algorithmValue.toString();
  const auto iterations = requiredBoundedNumber(
      kdf, "iterations", 1, algorithm == QStringLiteral("argon2id")
                                 ? kMaxArgonIterations
                                 : kMaxPbkdf2Iterations);
  SecureBytes key(32);
  bool derived = false;
  if (algorithm == QStringLiteral("pbkdf2_sha256")) {
    const auto memory = requiredBoundedNumber(kdf, "memory_kib", 0, 0, 0);
    const auto parallelism = requiredBoundedNumber(kdf, "parallelism", 0, 0, 0);
    if (memory != 0 || parallelism != 0 || password.size() > std::numeric_limits<int>::max()) {
      throw std::invalid_argument("invalid Rosec PBKDF2 parameters");
    }
    derived = PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
                                reinterpret_cast<const unsigned char*>(salt.constData()),
                                salt.size(), static_cast<int>(iterations), EVP_sha256(),
                                static_cast<int>(key.size()),
                                reinterpret_cast<unsigned char*>(key.data())) == 1;
  } else if (algorithm == QStringLiteral("argon2id")) {
    const auto memory = requiredBoundedNumber(kdf, "memory_kib", 8, kMaxArgonMemoryKib);
    const auto parallelism = requiredBoundedNumber(kdf, "parallelism", 1, kMaxArgonParallelism);
    if (memory < 8 * parallelism ||
        crypto_pwhash(reinterpret_cast<unsigned char*>(key.data()),
                      static_cast<unsigned long long>(key.size()), password.data(),
                      static_cast<unsigned long long>(password.size()),
                      reinterpret_cast<const unsigned char*>(salt.constData()),
                      iterations, static_cast<size_t>(memory) * 1024,
                      crypto_pwhash_ALG_ARGON2ID13) != 0) {
      sodium_memzero(salt.data(), static_cast<size_t>(salt.size()));
      throw std::runtime_error("Rosec Argon2id key derivation failed");
    }
    derived = true;
  } else {
    sodium_memzero(salt.data(), static_cast<size_t>(salt.size()));
    throw std::invalid_argument("unsupported Rosec password KDF");
  }
  sodium_memzero(salt.data(), static_cast<size_t>(salt.size()));
  if (!derived) throw std::runtime_error("Rosec password key derivation failed");
  return key;
}

SecureBytes deriveMacKey(QByteArrayView encryptionKey) {
  constexpr std::array<unsigned char, 17> salt{
      'r','o','s','e','c','-','v','a','u','l','t','-','m','a','c','-','v'};
  constexpr std::array<unsigned char, 1> saltTail{'1'};
  constexpr char info[] = "mac key";
  std::array<unsigned char, EVP_MAX_MD_SIZE> pseudoRandomKey{};
  unsigned int pseudoRandomKeyLength = 0;
  QByteArray fullSalt(reinterpret_cast<const char*>(salt.data()),
                      static_cast<qsizetype>(salt.size()));
  fullSalt.append(reinterpret_cast<const char*>(saltTail.data()),
                   static_cast<qsizetype>(saltTail.size()));
  if (!HMAC(EVP_sha256(), encryptionKey.data(), static_cast<int>(encryptionKey.size()),
            reinterpret_cast<const unsigned char*>(fullSalt.constData()),
            static_cast<size_t>(fullSalt.size()), pseudoRandomKey.data(),
            &pseudoRandomKeyLength)) {
    throw std::runtime_error("Rosec MAC key derivation failed");
  }
  SecureBytes result(32);
  QByteArray expandInput(info, static_cast<qsizetype>(sizeof(info) - 1));
  expandInput.append('\x01');
  unsigned int resultLength = 0;
  if (!HMAC(EVP_sha256(), pseudoRandomKey.data(), static_cast<int>(pseudoRandomKeyLength),
            reinterpret_cast<const unsigned char*>(expandInput.constData()),
            static_cast<size_t>(expandInput.size()),
            reinterpret_cast<unsigned char*>(result.data()), &resultLength) ||
      resultLength != static_cast<unsigned int>(result.size())) {
    sodium_memzero(pseudoRandomKey.data(), pseudoRandomKey.size());
    throw std::runtime_error("Rosec MAC key derivation failed");
  }
  sodium_memzero(pseudoRandomKey.data(), pseudoRandomKey.size());
  return result;
}

QByteArray calculateHmac(QByteArrayView key, QByteArrayView data) {
  QByteArray output(EVP_MAX_MD_SIZE, Qt::Uninitialized);
  unsigned int outputLength = 0;
  if (!HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
            reinterpret_cast<const unsigned char*>(data.data()),
            static_cast<size_t>(data.size()),
            reinterpret_cast<unsigned char*>(output.data()), &outputLength)) {
    throw std::runtime_error("Rosec vault authentication failed");
  }
  output.resize(static_cast<qsizetype>(outputLength));
  return output;
}

SecureBytes aesGcmDecrypt(QByteArrayView encrypted, QByteArrayView key,
                          QByteArrayView aad) {
  constexpr qsizetype nonceSize = 12;
  constexpr qsizetype tagSize = 16;
  if (encrypted.size() < nonceSize + tagSize ||
      encrypted.size() > std::numeric_limits<int>::max() ||
      aad.size() > std::numeric_limits<int>::max()) {
    throw std::invalid_argument("invalid Rosec AES-GCM ciphertext size");
  }
  const qsizetype ciphertextSize = encrypted.size() - nonceSize - tagSize;
  SecureBytes plaintext(ciphertextSize);
  EVP_CIPHER_CTX* context = EVP_CIPHER_CTX_new();
  if (!context) throw std::runtime_error("Rosec AES-GCM initialization failed");
  int written = 0;
  int total = 0;
  bool ok = EVP_DecryptInit_ex(context, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
            EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_SET_IVLEN, nonceSize, nullptr) == 1 &&
            EVP_DecryptInit_ex(context, nullptr, nullptr,
                reinterpret_cast<const unsigned char*>(key.data()),
                reinterpret_cast<const unsigned char*>(encrypted.data())) == 1;
  if (ok && !aad.isEmpty()) {
    ok = EVP_DecryptUpdate(context, nullptr, &written,
        reinterpret_cast<const unsigned char*>(aad.data()), static_cast<int>(aad.size())) == 1;
  }
  if (ok && ciphertextSize > 0) {
    ok = EVP_DecryptUpdate(context,
        reinterpret_cast<unsigned char*>(plaintext.data()), &written,
        reinterpret_cast<const unsigned char*>(encrypted.data() + nonceSize),
        static_cast<int>(ciphertextSize)) == 1;
    total = written;
  }
  auto* tag = const_cast<char*>(encrypted.data() + encrypted.size() - tagSize);
  if (ok) ok = EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_SET_TAG, tagSize, tag) == 1;
  if (ok) {
    ok = EVP_DecryptFinal_ex(context,
        reinterpret_cast<unsigned char*>(plaintext.data()) + total, &written) == 1;
    total += written;
  }
  EVP_CIPHER_CTX_free(context);
  if (!ok) throw std::runtime_error("Rosec vault password or authentication is invalid");
  plaintext.resize(total);
  return plaintext;
}

SecureBytes aesCbcDecrypt(QByteArrayView encrypted, QByteArrayView key) {
  constexpr qsizetype ivSize = 16;
  if (encrypted.size() <= ivSize || (encrypted.size() - ivSize) % 16 != 0 ||
      encrypted.size() > std::numeric_limits<int>::max()) {
    throw std::invalid_argument("invalid Rosec AES-CBC ciphertext size");
  }
  const qsizetype ciphertextSize = encrypted.size() - ivSize;
  SecureBytes plaintext(ciphertextSize);
  EVP_CIPHER_CTX* context = EVP_CIPHER_CTX_new();
  if (!context) throw std::runtime_error("Rosec AES-CBC initialization failed");
  int written = 0;
  int total = 0;
  bool ok = EVP_DecryptInit_ex(context, EVP_aes_256_cbc(), nullptr,
      reinterpret_cast<const unsigned char*>(key.data()),
      reinterpret_cast<const unsigned char*>(encrypted.data())) == 1;
  if (ok) {
    ok = EVP_DecryptUpdate(context, reinterpret_cast<unsigned char*>(plaintext.data()),
        &written, reinterpret_cast<const unsigned char*>(encrypted.data() + ivSize),
        static_cast<int>(ciphertextSize)) == 1;
    total = written;
  }
  if (ok) {
    ok = EVP_DecryptFinal_ex(context,
        reinterpret_cast<unsigned char*>(plaintext.data()) + total, &written) == 1;
    total += written;
  }
  EVP_CIPHER_CTX_free(context);
  if (!ok) throw std::runtime_error("Rosec vault password or authentication is invalid");
  plaintext.resize(total);
  return plaintext;
}

QByteArray fieldBytes(const QJsonObject& object, const char* field) {
  const auto value = object.value(QLatin1String(field));
  if (!value.isString()) throw std::invalid_argument(std::string("missing Rosec ") + field);
  return decodeBase64(value.toString(), field);
}

SecureBytes unwrapKey(const QJsonObject& entry, QByteArrayView password) {
  const auto kdfValue = entry.value(QStringLiteral("kdf"));
  if (!kdfValue.isObject()) throw std::invalid_argument("malformed Rosec key wrapper");
  auto wrappingKey = deriveWrappingKey(password, kdfValue.toObject());
  const auto wrapVersion = requiredBoundedNumber(entry, "wrap_version", 1, 2, 1);
  auto wrappedKey = fieldBytes(entry, "wrapped_vault_key");
  SecureBytes unwrapped;
  if (wrapVersion == 2) {
    constexpr char aad[] = "rosec-vault-key-v2";
    unwrapped = aesGcmDecrypt(wrappedKey, wrappingKey.view(),
                              QByteArrayView(aad, sizeof(aad) - 1));
  } else {
    auto expectedHmac = fieldBytes(entry, "wrapped_key_hmac");
    auto macKey = deriveMacKey(wrappingKey.view());
    auto actualHmac = calculateHmac(macKey.view(), wrappedKey);
    if (expectedHmac.size() != actualHmac.size() ||
        sodium_memcmp(expectedHmac.constData(), actualHmac.constData(),
                      static_cast<size_t>(actualHmac.size())) != 0) {
      throw std::runtime_error("Rosec vault password is incorrect");
    }
    unwrapped = aesCbcDecrypt(wrappedKey, wrappingKey.view());
  }
  if (unwrapped.size() != 32) throw std::runtime_error("Rosec vault key has invalid size");
  return unwrapped;
}

ParsedVault openVault(const LegacyVaultProvider& provider, QByteArrayView password) {
  const auto ciphertext = VaultFile::read(provider.path);
  if (!ciphertext || ciphertext->isEmpty() || ciphertext->size() > kMaxVaultBytes) {
    throw std::runtime_error("a configured Rosec vault could not be read safely");
  }
  QJsonParseError parseError;
  auto file = QJsonDocument::fromJson(*ciphertext, &parseError);
  if (parseError.error != QJsonParseError::NoError || !file.isObject()) {
    throw std::runtime_error("a configured Rosec vault has an unsupported file format");
  }
  auto root = file.object();
  const auto version = requiredBoundedNumber(root, "version", 2, 4);
  const auto wrappersValue = root.value(QStringLiteral("wrapping_entries"));
  if (!wrappersValue.isArray() || wrappersValue.toArray().isEmpty() ||
      wrappersValue.toArray().size() > kMaxWrappingEntries) {
    throw std::runtime_error("a configured Rosec vault has no supported password wrapper");
  }
  SecureBytes vaultKey;
  bool unwrapped = false;
  for (const auto& value : wrappersValue.toArray()) {
    if (!value.isObject()) continue;
    try {
      vaultKey = unwrapKey(value.toObject(), password);
      unwrapped = true;
      break;
    } catch (const std::runtime_error&) {
      continue;
    }
  }
  if (!unwrapped) throw std::runtime_error("Rosec vault password is incorrect");

  auto encryptedData = fieldBytes(root, "encrypted_data");
  SecureBytes plaintext;
  if (version == 4) {
    const auto hmacValue = root.value(QStringLiteral("hmac"));
    if (!hmacValue.isUndefined() && !hmacValue.isString()) {
      throw std::runtime_error("Rosec v4 vault authentication field is malformed");
    }
    if (hmacValue.isString() && !decodeBase64(hmacValue.toString(), "hmac").isEmpty()) {
      throw std::runtime_error("Rosec v4 vault has unexpected legacy authentication data");
    }
    constexpr char aad[] = "rosec-vault-data-v4";
    plaintext = aesGcmDecrypt(encryptedData, vaultKey.view(),
                              QByteArrayView(aad, sizeof(aad) - 1));
  } else {
    QByteArray macInput;
    if (version == 3) macInput.append("rosec-vault-v3\0", 15);
    macInput.append(encryptedData);
    auto expectedHmac = fieldBytes(root, "hmac");
    auto macKey = deriveMacKey(vaultKey.view());
    auto actualHmac = calculateHmac(macKey.view(), macInput);
    if (expectedHmac.size() != actualHmac.size() ||
        sodium_memcmp(expectedHmac.constData(), actualHmac.constData(),
                      static_cast<size_t>(actualHmac.size())) != 0) {
      throw std::runtime_error("Rosec vault authentication failed");
    }
    plaintext = aesCbcDecrypt(encryptedData, vaultKey.view());
  }
  sodium_memzero(encryptedData.data(), static_cast<size_t>(encryptedData.size()));
  return {root, std::move(plaintext)};
}

quint64 timestamp(const QJsonObject& item, const char* field) {
  const auto value = item.value(QLatin1String(field));
  if (!value.isDouble() || value.toDouble() < 0 ||
      value.toDouble() > 9'007'199'254'740'991.0 ||
      std::floor(value.toDouble()) != value.toDouble()) {
    throw std::runtime_error("Rosec item timestamp is invalid");
  }
  return static_cast<quint64>(value.toDouble());
}

QString requiredItemString(const QJsonObject& item, const char* field) {
  const auto value = item.value(QLatin1String(field));
  if (!value.isString()) throw std::runtime_error("Rosec item metadata is malformed");
  return value.toString();
}

void importProvider(VaultDocument& destination, const LegacyVaultProvider& provider,
                    QByteArrayView password) {
  if (provider.kind != QStringLiteral("local") || provider.path.isEmpty()) {
    throw std::runtime_error("a configured Rosec provider is not supported for migration");
  }
  auto opened = openVault(provider, password);
  QByteArray plaintext(opened.plaintext.view().data(), opened.plaintext.size());
  QJsonParseError parseError;
  const auto document = QJsonDocument::fromJson(plaintext, &parseError);
  sodium_memzero(plaintext.data(), static_cast<size_t>(plaintext.size()));
  if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
    throw std::runtime_error("a Rosec vault contains unsupported item data");
  }
  const auto itemsValue = document.object().value(QStringLiteral("items"));
  if (!itemsValue.isArray() || itemsValue.toArray().size() > 100'000) {
    throw std::runtime_error("a Rosec vault contains an invalid item list");
  }

  const bool primary = provider.id == QStringLiteral("default_keyring");
  const QString collectionPath = primary
      ? destination.collectionForAlias(QStringLiteral("default"))
      : destination.createCollection(provider.collection.isEmpty()
                                         ? provider.id : provider.collection);
  if (collectionPath.isEmpty()) throw std::runtime_error("could not create a migrated collection");
  if (primary) destination.setAlias(QStringLiteral("login"), collectionPath);
  else destination.setAlias(provider.id, collectionPath);

  for (const auto& value : itemsValue.toArray()) {
    if (!value.isObject()) throw std::runtime_error("a Rosec vault item is malformed");
    const auto item = value.toObject();
    const QString label = requiredItemString(item, "label");
    const auto attributesValue = item.value(QStringLiteral("attributes"));
    const auto secretsValue = item.value(QStringLiteral("secrets"));
    if (!attributesValue.isObject() || !secretsValue.isObject() || secretsValue.toObject().isEmpty()) {
      throw std::runtime_error("a Rosec vault item has incomplete data");
    }
    QMap<QString, QString> attributes;
    const auto attributeObject = attributesValue.toObject();
    for (auto it = attributeObject.constBegin(); it != attributeObject.constEnd(); ++it) {
      if (!it.value().isString()) throw std::runtime_error("a Rosec item attribute is malformed");
      attributes.insert(it.key(), it.value().toString());
    }
    const auto contentTypesValue = item.value(QStringLiteral("content_types"));
    if (!contentTypesValue.isUndefined() && !contentTypesValue.isObject()) {
      throw std::runtime_error("a Rosec item content types field is malformed");
    }
    const auto contentTypes = contentTypesValue.toObject();
    const auto secrets = secretsValue.toObject();
    for (auto contentTypeIt = contentTypes.constBegin();
         contentTypeIt != contentTypes.constEnd(); ++contentTypeIt) {
      if (!contentTypeIt.value().isString() ||
          !secrets.contains(contentTypeIt.key())) {
        throw std::runtime_error("a Rosec item content type has no matching secret");
      }
    }
    const quint64 created = timestamp(item, "created");
    const quint64 modified = timestamp(item, "modified");
    for (auto secretIt = secrets.constBegin(); secretIt != secrets.constEnd(); ++secretIt) {
      if (!secretIt.value().isString()) throw std::runtime_error("a Rosec item secret is malformed");
      QByteArray encodedSecret = secretIt.value().toString().toLatin1();
      auto decoded = QByteArray::fromBase64Encoding(
          encodedSecret, QByteArray::AbortOnBase64DecodingErrors);
      sodium_memzero(encodedSecret.data(), static_cast<size_t>(encodedSecret.size()));
      if (decoded.decodingStatus != QByteArray::Base64DecodingStatus::Ok) {
        throw std::runtime_error("a Rosec item secret has invalid encoding");
      }
      SecureBytes secret(decoded.decoded.size());
      if (!decoded.decoded.isEmpty()) {
        std::copy(decoded.decoded.cbegin(), decoded.decoded.cend(), secret.data());
        sodium_memzero(decoded.decoded.data(), static_cast<size_t>(decoded.decoded.size()));
      }
      QString importedLabel = label;
      if (secrets.size() > 1 || secretIt.key() != QStringLiteral("secret")) {
        importedLabel += QStringLiteral(" (%1)").arg(secretIt.key());
      }
      const auto contentTypeValue = contentTypes.value(secretIt.key());
      const QString contentType = contentTypeValue.isUndefined()
                                      ? QStringLiteral("text/plain")
                                      : contentTypeValue.toString();
      destination.importItem(collectionPath, std::move(importedLabel), attributes,
                             contentType, std::move(secret), created, modified);
    }
  }
}

}  // namespace

VaultDocument importRosecVaults(const QVector<LegacyVaultProvider>& providers,
                                QByteArrayView password) {
  if (providers.isEmpty() || providers.size() > kMaxProviders || password.isEmpty() ||
      password.size() > 1024) {
    throw std::invalid_argument("Rosec vault import request is invalid");
  }
  if (std::none_of(providers.cbegin(), providers.cend(), [](const auto& provider) {
        return provider.id == QStringLiteral("default_keyring");
      }) && providers.size() != 1) {
    throw std::runtime_error("Rosec has no unambiguous primary vault to adopt");
  }
  VaultDocument destination = VaultDocument::empty();
  for (const auto& provider : providers) importProvider(destination, provider, password);
  return destination;
}

}  // namespace omasecrets
