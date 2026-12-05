#include "vaultdocument.h"

#include <QDateTime>
#include <QCborArray>
#include <QCborMap>
#include <QCborParserError>
#include <QCborValue>
#include <QHash>
#include <QUuid>

#include <sodium.h>

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace omasecrets {
namespace {

constexpr quint64 kDocumentVersion = 1;
constexpr qsizetype kMaxDocumentBytes = 64 * 1024 * 1024;
constexpr qsizetype kMaxItems = 100000;
constexpr qsizetype kMaxCollections = 128;
constexpr qsizetype kMaxAttributes = 256;
constexpr qsizetype kMaxAttributeBytes = 4096;
constexpr qsizetype kMaxLabelBytes = 4096;
constexpr qsizetype kMaxContentTypeBytes = 255;
constexpr qsizetype kMaxSecretBytes = 32 * 1024 * 1024;
constexpr qsizetype kPortalSecretSize = 64;

quint64 nowSeconds() {
  return static_cast<quint64>(QDateTime::currentSecsSinceEpoch());
}

bool isObjectPathComponent(const QString& id) {
  if (id.isEmpty()) return false;
  for (const QChar character : id) {
    const ushort code = character.unicode();
    if (!((code >= 'A' && code <= 'Z') || (code >= 'a' && code <= 'z') ||
          (code >= '0' && code <= '9') || code == '_')) {
      return false;
    }
  }
  return true;
}

QString idFromPath(const QString& path, const QString& prefix) {
  if (!path.startsWith(prefix) || path.size() <= prefix.size()) return {};
  const QString id = path.mid(prefix.size());
  if (!isObjectPathComponent(id)) return {};
  return id;
}

QString requireString(const QCborMap& map, const char* key) {
  const auto value = map.value(QLatin1String(key));
  if (!value.isString()) throw std::invalid_argument("malformed encrypted vault document");
  return value.toString();
}

quint64 requireUnsigned(const QCborMap& map, const char* key) {
  const auto value = map.value(QLatin1String(key));
  if (!value.isInteger() || value.toInteger() < 0) {
    throw std::invalid_argument("malformed encrypted vault document");
  }
  return static_cast<quint64>(value.toInteger());
}

void validateText(const QString& value, qsizetype maxBytes, const char* field,
                  bool allowEmpty = true) {
  const qsizetype bytes = value.toUtf8().size();
  if ((!allowEmpty && value.isEmpty()) || bytes > maxBytes || value.contains(QChar::Null)) {
    throw std::invalid_argument(std::string("invalid vault ") + field);
  }
}

QMap<QString, QString> parseAttributes(const QCborValue& value) {
  if (!value.isMap()) throw std::invalid_argument("malformed vault item attributes");
  const auto map = value.toMap();
  if (map.size() > kMaxAttributes) throw std::length_error("too many vault item attributes");
  QMap<QString, QString> attributes;
  for (auto it = map.cbegin(); it != map.cend(); ++it) {
    if (!it.key().isString() || !it.value().isString()) {
      throw std::invalid_argument("malformed vault item attribute");
    }
    const auto name = it.key().toString();
    const auto content = it.value().toString();
    validateText(name, kMaxAttributeBytes, "attribute name", false);
    validateText(content, kMaxAttributeBytes, "attribute value");
    attributes.insert(name, content);
  }
  return attributes;
}

QCborMap encodeAttributes(const QMap<QString, QString>& attributes) {
  if (attributes.size() > kMaxAttributes) throw std::length_error("too many vault item attributes");
  QCborMap encoded;
  for (auto it = attributes.cbegin(); it != attributes.cend(); ++it) {
    validateText(it.key(), kMaxAttributeBytes, "attribute name", false);
    validateText(it.value(), kMaxAttributeBytes, "attribute value");
    encoded.insert(it.key(), it.value());
  }
  return encoded;
}

}  // namespace

SecretItem::SecretItem(QString itemId, QString parentId, QString itemLabel,
                       QMap<QString, QString> itemAttributes,
                       QString itemContentType, SecureBytes itemSecret,
                       quint64 createdAt, quint64 modifiedAt)
    : id(std::move(itemId)),
      collectionId(std::move(parentId)),
      label(std::move(itemLabel)),
      attributes(std::move(itemAttributes)),
      contentType(std::move(itemContentType)),
      secret(std::move(itemSecret)),
      created(createdAt),
      modified(modifiedAt) {}

VaultDocument VaultDocument::empty() {
  VaultDocument document;
  const auto now = nowSeconds();
  document.m_collections.insert(QStringLiteral("default"),
                                {QStringLiteral("default"), QStringLiteral("default"), now, now});
  document.m_aliases.insert(QStringLiteral("default"), QStringLiteral("default"));
  return document;
}

VaultDocument VaultDocument::parse(QByteArrayView plaintext) {
  if (plaintext.isEmpty() || plaintext.size() > kMaxDocumentBytes) {
    throw std::invalid_argument("vault document size is invalid");
  }
  QCborParserError error;
  const auto rootValue = QCborValue::fromCbor(plaintext.data(), plaintext.size(), &error);
  if (error.error != QCborError::NoError || !rootValue.isMap()) {
    throw std::invalid_argument("vault document is not valid CBOR");
  }
  const auto root = rootValue.toMap();
  if (requireUnsigned(root, "version") != kDocumentVersion) {
    throw std::invalid_argument("unsupported vault document version");
  }
  const auto encodedCollections = root.value(QStringLiteral("collections"));
  const auto encodedAliases = root.value(QStringLiteral("aliases"));
  const auto encodedItems = root.value(QStringLiteral("items"));
  if (!encodedCollections.isArray() || !encodedAliases.isMap() || !encodedItems.isArray()) {
    throw std::invalid_argument("vault document sections are malformed");
  }

  VaultDocument document;
  const auto collections = encodedCollections.toArray();
  if (collections.isEmpty() || collections.size() > kMaxCollections) {
    throw std::length_error("vault collection count is invalid");
  }
  for (const auto& value : collections) {
    if (!value.isMap()) throw std::invalid_argument("malformed vault collection");
    const auto fields = value.toMap();
    const auto id = requireString(fields, "id");
    const auto label = requireString(fields, "label");
    validateText(id, 64, "collection id", false);
    validateText(label, kMaxLabelBytes, "collection label", false);
    if (!isObjectPathComponent(id) || document.m_collections.contains(id)) {
      throw std::invalid_argument("invalid or duplicate vault collection id");
    }
    document.m_collections.insert(id, {id, label, requireUnsigned(fields, "created"),
                                       requireUnsigned(fields, "modified")});
  }
  const auto aliases = encodedAliases.toMap();
  if (aliases.size() > 256) throw std::length_error("too many vault aliases");
  for (auto it = aliases.cbegin(); it != aliases.cend(); ++it) {
    if (!it.key().isString() || !it.value().isString()) {
      throw std::invalid_argument("malformed vault alias");
    }
    const auto alias = it.key().toString();
    const auto id = it.value().toString();
    validateText(alias, 64, "alias", false);
    if (!document.m_collections.contains(id)) throw std::invalid_argument("vault alias target is missing");
    document.m_aliases.insert(alias, id);
  }
  if (!document.m_aliases.contains(QStringLiteral("default"))) {
    throw std::invalid_argument("vault has no default collection alias");
  }

  const auto items = encodedItems.toArray();
  if (items.size() > kMaxItems) throw std::length_error("too many vault items");
  document.m_items.reserve(static_cast<size_t>(items.size()));
  for (const auto& value : items) {
    if (!value.isMap()) throw std::invalid_argument("malformed vault item");
    const auto fields = value.toMap();
    auto id = requireString(fields, "id");
    auto collectionId = requireString(fields, "collection");
    auto label = requireString(fields, "label");
    auto contentType = requireString(fields, "content_type");
    validateText(id, 64, "item id", false);
    validateText(collectionId, 64, "item collection id", false);
    validateText(label, kMaxLabelBytes, "item label", false);
    validateText(contentType, kMaxContentTypeBytes, "content type");
    if (!isObjectPathComponent(id) ||
        !isObjectPathComponent(collectionId) ||
        !document.m_collections.contains(collectionId) ||
        document.item(itemPath(collectionId, id))) {
      throw std::invalid_argument("invalid or duplicate vault item id");
    }
    const auto encodedSecret = fields.value(QStringLiteral("secret"));
    if (!encodedSecret.isByteArray()) throw std::invalid_argument("vault item secret is malformed");
    QByteArray secretBytes = encodedSecret.toByteArray();
    if (secretBytes.size() > kMaxSecretBytes) throw std::length_error("vault item secret is too large");
    SecureBytes secret(secretBytes.size());
    if (!secretBytes.isEmpty()) {
      std::copy(secretBytes.cbegin(), secretBytes.cend(), secret.data());
      sodium_memzero(secretBytes.data(), static_cast<size_t>(secretBytes.size()));
    }
    document.m_items.emplace_back(
        std::move(id), std::move(collectionId), std::move(label),
        parseAttributes(fields.value(QStringLiteral("attributes"))),
        std::move(contentType), std::move(secret), requireUnsigned(fields, "created"),
        requireUnsigned(fields, "modified"));
  }
  return document;
}

SecureBytes VaultDocument::serialize() const {
  QCborArray collections;
  for (auto it = m_collections.cbegin(); it != m_collections.cend(); ++it) {
    QCborMap collection;
    collection.insert(QStringLiteral("id"), it->id);
    collection.insert(QStringLiteral("label"), it->label);
    collection.insert(QStringLiteral("created"), static_cast<qint64>(it->created));
    collection.insert(QStringLiteral("modified"), static_cast<qint64>(it->modified));
    collections.append(collection);
  }
  QCborMap aliases;
  for (auto it = m_aliases.cbegin(); it != m_aliases.cend(); ++it) aliases.insert(it.key(), it.value());
  QCborArray items;
  for (const auto& item : m_items) {
    QCborMap fields;
    fields.insert(QStringLiteral("id"), item.id);
    fields.insert(QStringLiteral("collection"), item.collectionId);
    fields.insert(QStringLiteral("label"), item.label);
    fields.insert(QStringLiteral("attributes"), encodeAttributes(item.attributes));
    fields.insert(QStringLiteral("content_type"), item.contentType);
    fields.insert(QStringLiteral("secret"), QByteArray(item.secret.view().data(), item.secret.size()));
    fields.insert(QStringLiteral("created"), static_cast<qint64>(item.created));
    fields.insert(QStringLiteral("modified"), static_cast<qint64>(item.modified));
    items.append(fields);
  }
  QCborMap root;
  root.insert(QStringLiteral("version"), static_cast<qint64>(kDocumentVersion));
  root.insert(QStringLiteral("collections"), collections);
  root.insert(QStringLiteral("aliases"), aliases);
  root.insert(QStringLiteral("items"), items);
  QByteArray encoded = QCborValue(root).toCbor();
  if (encoded.size() > kMaxDocumentBytes) {
    sodium_memzero(encoded.data(), static_cast<size_t>(encoded.size()));
    throw std::length_error("serialized vault document exceeds 64 MiB");
  }
  SecureBytes result(encoded.size());
  if (!encoded.isEmpty()) {
    std::copy(encoded.cbegin(), encoded.cend(), result.data());
    sodium_memzero(encoded.data(), static_cast<size_t>(encoded.size()));
  }
  return result;
}

QStringList VaultDocument::collections() const {
  QStringList paths;
  for (auto it = m_collections.cbegin(); it != m_collections.cend(); ++it) {
    paths.append(collectionPath(it.key()));
  }
  return paths;
}

QString VaultDocument::collectionForAlias(const QString& alias) const {
  const auto id = m_aliases.value(alias);
  return id.isEmpty() ? QString{} : collectionPath(id);
}

QStringList VaultDocument::itemPaths(const QString& collectionObjectPath) const {
  QStringList paths;
  const QString filter = collectionObjectPath.isEmpty()
                             ? QString{}
                             : idFromPath(collectionObjectPath,
                                          QStringLiteral("/org/freedesktop/secrets/collection/"));
  if (!collectionObjectPath.isEmpty() && filter.isEmpty()) return paths;
  for (const auto& item : m_items) {
    if (filter.isEmpty() || item.collectionId == filter) {
      paths.append(itemPath(item.collectionId, item.id));
    }
  }
  return paths;
}

QStringList VaultDocument::search(const QMap<QString, QString>& attributes,
                                  const QString& collectionObjectPath) const {
  QStringList paths;
  const QString filter = collectionObjectPath.isEmpty()
                             ? QString{}
                             : idFromPath(collectionObjectPath,
                                          QStringLiteral("/org/freedesktop/secrets/collection/"));
  if (!collectionObjectPath.isEmpty() && !m_collections.contains(filter)) return paths;
  for (const auto& item : m_items) {
    if (!filter.isEmpty() && item.collectionId != filter) continue;
    bool matches = true;
    for (auto it = attributes.cbegin(); it != attributes.cend(); ++it) {
      if (item.attributes.value(it.key()) != it.value()) {
        matches = false;
        break;
      }
    }
    if (matches) paths.append(itemPath(item.collectionId, item.id));
  }
  return paths;
}

SecretCollection* VaultDocument::collection(const QString& objectPath) {
  const auto id = idFromPath(objectPath, QStringLiteral("/org/freedesktop/secrets/collection/"));
  auto it = m_collections.find(id);
  return it == m_collections.end() ? nullptr : &it.value();
}

const SecretCollection* VaultDocument::collection(const QString& objectPath) const {
  const auto id = idFromPath(objectPath, QStringLiteral("/org/freedesktop/secrets/collection/"));
  auto it = m_collections.constFind(id);
  return it == m_collections.cend() ? nullptr : &it.value();
}

SecretItem* VaultDocument::item(const QString& objectPath) {
  for (auto& candidate : m_items) {
    if (itemPath(candidate.collectionId, candidate.id) == objectPath) return &candidate;
  }
  return nullptr;
}

const SecretItem* VaultDocument::item(const QString& objectPath) const {
  for (const auto& candidate : m_items) {
    if (itemPath(candidate.collectionId, candidate.id) == objectPath) return &candidate;
  }
  return nullptr;
}

QString VaultDocument::createCollection(QString label) {
  validateText(label, kMaxLabelBytes, "collection label", false);
  if (m_collections.size() >= kMaxCollections) throw std::length_error("too many vault collections");
  const auto id = QUuid::createUuid().toString(QUuid::Id128);
  if (!isObjectPathComponent(id)) throw std::invalid_argument("invalid vault collection id");
  const auto now = nowSeconds();
  m_collections.insert(id, {id, std::move(label), now, now});
  return collectionPath(id);
}

void VaultDocument::mergeFrom(VaultDocument source) {
  QHash<QString, QString> collectionPaths;
  for (const QString& sourcePath : source.collections()) {
    const auto* sourceCollection = source.collection(sourcePath);
    if (!sourceCollection) throw std::invalid_argument("source collection disappeared");
    collectionPaths.insert(sourcePath, createCollection(sourceCollection->label));
  }
  for (auto alias = source.m_aliases.cbegin(); alias != source.m_aliases.cend(); ++alias) {
    const QString sourcePath = collectionPath(alias.value());
    const QString targetPath = collectionPaths.value(sourcePath);
    if (targetPath.isEmpty()) continue;
    // Keep an existing primary/default alias. Other aliases are copied when
    // their names do not collide, so imported provider collections stay usable.
    if (m_aliases.contains(alias.key())) continue;
    setAlias(alias.key(), targetPath);
  }
  for (const QString& sourcePath : source.itemPaths()) {
    auto* sourceItem = source.item(sourcePath);
    if (!sourceItem) throw std::invalid_argument("source item disappeared");
    const QString targetCollection = collectionPaths.value(
        collectionPath(sourceItem->collectionId));
    if (targetCollection.isEmpty()) throw std::invalid_argument("source item has no collection");
    importItem(targetCollection, std::move(sourceItem->label),
               std::move(sourceItem->attributes), std::move(sourceItem->contentType),
               std::move(sourceItem->secret), sourceItem->created, sourceItem->modified);
  }
}

void VaultDocument::setCollectionLabel(const QString& objectPath, QString label) {
  auto* target = collection(objectPath);
  if (!target) throw std::invalid_argument("vault collection does not exist");
  validateText(label, kMaxLabelBytes, "collection label", false);
  target->label = std::move(label);
  target->modified = nowSeconds();
}

void VaultDocument::setAlias(const QString& alias, const QString& collectionObjectPath) {
  validateText(alias, 64, "alias", false);
  const auto* target = collection(collectionObjectPath);
  if (!target) throw std::invalid_argument("vault alias target does not exist");
  m_aliases.insert(alias, target->id);
}

QString VaultDocument::createItem(const QString& collectionObjectPath,
                                  QString label,
                                  QMap<QString, QString> attributes,
                                  QString contentType, SecureBytes secret) {
  auto* parent = collection(collectionObjectPath);
  if (!parent) throw std::invalid_argument("vault collection does not exist");
  if (m_items.size() >= kMaxItems) throw std::length_error("too many vault items");
  validateText(label, kMaxLabelBytes, "item label", false);
  validateText(contentType, kMaxContentTypeBytes, "content type");
  if (secret.size() > kMaxSecretBytes) throw std::length_error("vault item secret is too large");
  static_cast<void>(encodeAttributes(attributes));
  const auto id = QUuid::createUuid().toString(QUuid::Id128);
  const auto now = nowSeconds();
  const auto path = itemPath(parent->id, id);
  m_items.emplace_back(id, parent->id, std::move(label), std::move(attributes),
                       std::move(contentType), std::move(secret), now, now);
  parent->modified = now;
  return path;
}

void VaultDocument::importItem(const QString& collectionObjectPath, QString label,
                               QMap<QString, QString> attributes, QString contentType,
                               SecureBytes secret, quint64 created, quint64 modified) {
  auto* parent = collection(collectionObjectPath);
  if (!parent) throw std::invalid_argument("vault collection does not exist");
  if (m_items.size() >= kMaxItems) throw std::length_error("too many vault items");
  validateText(label, kMaxLabelBytes, "item label", false);
  validateText(contentType, kMaxContentTypeBytes, "content type");
  if (secret.size() > kMaxSecretBytes) throw std::length_error("vault item secret is too large");
  static_cast<void>(encodeAttributes(attributes));
  const auto id = QUuid::createUuid().toString(QUuid::Id128);
  const auto path = itemPath(parent->id, id);
  m_items.emplace_back(id, parent->id, std::move(label), std::move(attributes),
                       std::move(contentType), std::move(secret), created, modified);
  parent->modified = std::max(parent->modified, modified);
  static_cast<void>(path);
}

SecureBytes VaultDocument::portalSecret(const QString& appId, bool* created) {
  if (created) *created = false;
  validateText(appId, 255, "portal application id", false);
  for (const auto character : appId) {
    if (character.isSpace() || character.isNull() || character.category() == QChar::Other_Control) {
      throw std::invalid_argument("portal application id contains invalid characters");
    }
  }

  const QMap<QString, QString> legacyAttributes{
      {QStringLiteral("app_id"), appId},
      {QStringLiteral("xdg:schema"), QStringLiteral("org.freedesktop.portal.Secret")}};
  SecureBytes migratedSecret;
  for (const auto& path : search(legacyAttributes)) {
    const auto* existing = item(path);
    if (!existing || existing->attributes.value(QStringLiteral("app_id")) != appId ||
        existing->attributes.value(QStringLiteral("xdg:schema")) !=
            QStringLiteral("org.freedesktop.portal.Secret")) {
      continue;
    }
    if (existing->secret.size() != kPortalSecretSize) {
      throw std::invalid_argument("imported portal application secret has an invalid length");
    }
    if (migratedSecret.isEmpty()) {
      migratedSecret = SecureBytes(existing->secret.size());
      const auto bytes = existing->secret.view();
      std::copy(bytes.begin(), bytes.end(), migratedSecret.data());
    } else if (sodium_memcmp(migratedSecret.data(), existing->secret.data(),
                             static_cast<size_t>(kPortalSecretSize)) != 0) {
      throw std::invalid_argument("multiple imported portal application secrets conflict");
    }
  }
  if (!migratedSecret.isEmpty()) return migratedSecret;

  QString collectionObjectPath = collectionForAlias(QStringLiteral("portal"));
  if (collectionObjectPath.isEmpty()) {
    collectionObjectPath = createCollection(QStringLiteral("Sandbox application secrets"));
    setAlias(QStringLiteral("portal"), collectionObjectPath);
  }
  const QMap<QString, QString> attributes{
      {QStringLiteral("omarchy-portal-kind"), QStringLiteral("application-secret")},
      {QStringLiteral("omarchy-portal-app-id"), appId}};
  for (const auto& path : search(attributes, collectionObjectPath)) {
    const auto* existing = item(path);
    if (!existing || existing->attributes != attributes) continue;
    if (existing->secret.size() != kPortalSecretSize) {
      throw std::invalid_argument("stored portal application secret has an invalid length");
    }
    SecureBytes secret(existing->secret.size());
    const auto bytes = existing->secret.view();
    std::copy(bytes.begin(), bytes.end(), secret.data());
    return secret;
  }

  SecureBytes secret(kPortalSecretSize);
  randombytes_buf(secret.data(), static_cast<size_t>(secret.size()));
  SecureBytes stored(secret.size());
  std::copy(secret.view().begin(), secret.view().end(), stored.data());
  static_cast<void>(createItem(collectionObjectPath, QStringLiteral("Sandbox application secret"),
                               attributes, QStringLiteral("application/octet-stream"),
                               std::move(stored)));
  if (created) *created = true;
  return secret;
}

void VaultDocument::updateItem(const QString& objectPath, QString label,
                              QMap<QString, QString> attributes,
                              QString contentType, SecureBytes secret) {
  auto* target = item(objectPath);
  if (!target) throw std::invalid_argument("vault item does not exist");
  validateText(label, kMaxLabelBytes, "item label", false);
  validateText(contentType, kMaxContentTypeBytes, "content type");
  if (secret.size() > kMaxSecretBytes) throw std::length_error("vault item secret is too large");
  static_cast<void>(encodeAttributes(attributes));
  const auto now = nowSeconds();
  target->label = std::move(label);
  target->attributes = std::move(attributes);
  target->contentType = std::move(contentType);
  target->secret = std::move(secret);
  target->modified = now;
  if (auto* parent = collection(collectionPath(target->collectionId))) parent->modified = now;
}

bool VaultDocument::deleteItem(const QString& objectPath) {
  const auto oldSize = m_items.size();
  m_items.erase(std::remove_if(m_items.begin(), m_items.end(),
                               [&objectPath](const SecretItem& candidate) {
                                 return itemPath(candidate.collectionId, candidate.id) == objectPath;
                               }),
                 m_items.end());
  return m_items.size() != oldSize;
}

bool VaultDocument::deleteCollection(const QString& objectPath) {
  auto* target = collection(objectPath);
  if (!target || target->id == QStringLiteral("default")) return false;
  const auto id = target->id;
  m_items.erase(std::remove_if(m_items.begin(), m_items.end(), [&id](const SecretItem& item) {
                  return item.collectionId == id;
                }), m_items.end());
  for (auto it = m_aliases.begin(); it != m_aliases.end();) {
    if (it.value() == id) it = m_aliases.erase(it);
    else ++it;
  }
  m_collections.remove(id);
  return true;
}

void VaultDocument::clearSecrets() noexcept {
  for (auto& item : m_items) item.secret.clear();
}

void VaultDocument::removeAlias(const QString& alias) {
  if (alias == QStringLiteral("default")) {
    throw std::invalid_argument("the default collection alias cannot be removed");
  }
  m_aliases.remove(alias);
}

QString VaultDocument::collectionPath(const QString& id) {
  return QStringLiteral("/org/freedesktop/secrets/collection/") + id;
}

QString VaultDocument::itemPath(const QString& collectionId, const QString& itemId) {
  return collectionPath(collectionId) + QLatin1Char('/') + itemId;
}

}  // namespace omasecrets
