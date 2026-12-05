#pragma once

#include "securebytes.h"

#include <QMap>
#include <QStringList>

#include <vector>

namespace omasecrets {

struct SecretItem final {
  QString id;
  QString collectionId;
  QString label;
  QMap<QString, QString> attributes;
  QString contentType;
  SecureBytes secret;
  quint64 created = 0;
  quint64 modified = 0;

  SecretItem(QString itemId, QString parentId, QString itemLabel,
             QMap<QString, QString> itemAttributes, QString itemContentType,
             SecureBytes itemSecret, quint64 createdAt, quint64 modifiedAt);
  SecretItem(SecretItem&&) noexcept = default;
  SecretItem& operator=(SecretItem&&) noexcept = default;
  SecretItem(const SecretItem&) = delete;
  SecretItem& operator=(const SecretItem&) = delete;
};

struct SecretCollection final {
  QString id;
  QString label;
  quint64 created = 0;
  quint64 modified = 0;
};

class VaultDocument final {
 public:
  [[nodiscard]] static VaultDocument empty();
  [[nodiscard]] static VaultDocument parse(QByteArrayView plaintext);

  [[nodiscard]] SecureBytes serialize() const;
  [[nodiscard]] QStringList collections() const;
  [[nodiscard]] QString collectionForAlias(const QString& alias) const;
  [[nodiscard]] QStringList itemPaths(const QString& collectionPath = {}) const;
  [[nodiscard]] QStringList search(const QMap<QString, QString>& attributes,
                                   const QString& collectionPath = {}) const;
  [[nodiscard]] SecretCollection* collection(const QString& objectPath);
  [[nodiscard]] const SecretCollection* collection(const QString& objectPath) const;
  [[nodiscard]] SecretItem* item(const QString& objectPath);
  [[nodiscard]] const SecretItem* item(const QString& objectPath) const;

  [[nodiscard]] QString createCollection(QString label);
  void mergeFrom(VaultDocument source);
  void setCollectionLabel(const QString& objectPath, QString label);
  void setAlias(const QString& alias, const QString& collectionPath);
  [[nodiscard]] QString createItem(const QString& collectionPath, QString label,
                                   QMap<QString, QString> attributes,
                                   QString contentType, SecureBytes secret);
  void importItem(const QString& collectionPath, QString label,
                  QMap<QString, QString> attributes, QString contentType,
                  SecureBytes secret, quint64 created, quint64 modified);
  [[nodiscard]] SecureBytes portalSecret(const QString& appId, bool* created = nullptr);
  void updateItem(const QString& objectPath, QString label,
                  QMap<QString, QString> attributes, QString contentType,
                  SecureBytes secret);
  [[nodiscard]] bool deleteItem(const QString& objectPath);
  [[nodiscard]] bool deleteCollection(const QString& objectPath);
  void clearSecrets() noexcept;
  void removeAlias(const QString& alias);

 private:
  [[nodiscard]] static QString collectionPath(const QString& id);
  [[nodiscard]] static QString itemPath(const QString& collectionId,
                                        const QString& itemId);

  QMap<QString, SecretCollection> m_collections;
  QMap<QString, QString> m_aliases;
  std::vector<SecretItem> m_items;
};

}  // namespace omasecrets
