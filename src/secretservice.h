#pragma once

#include "secretsessions.h"
#include "vaultdocument.h"
#include "vaultsession.h"

#include <QElapsedTimer>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusVirtualObject>
#include <QDBusObjectPath>
#include <QList>
#include <QMap>

#include <QtGlobal>

#include <optional>

namespace omasecrets {

class SecretService final : public QDBusVirtualObject {
  Q_OBJECT

 public:
  explicit SecretService(QString vaultPath, bool externalServiceAtStartup,
                         QObject* parent = nullptr);

  [[nodiscard]] QString introspect(const QString& path) const override;
  bool handleMessage(const QDBusMessage& message,
                     const QDBusConnection& connection) override;

 public slots:
  void claimServiceNameIfAvailable();
  void onNameOwnerChanged(const QString& name, const QString& oldOwner,
                          const QString& newOwner);
  void onPrepareForSleep(bool goingToSleep);

 private:
  struct PendingPrompt final {
    QString owner;
    QStringList objectPaths;
  };
  struct PendingSearch final {
    QDBusConnection connection;
    QDBusMessage message;
    QMap<QString, QString> attributes;
  };

  struct PendingRequest final {
    QDBusConnection connection;
    QDBusMessage message;
    QString handle;
    QString owner;
  };
  [[nodiscard]] bool initializeVault(QByteArray password);
  [[nodiscard]] bool importRosecVault(QByteArray password);
  [[nodiscard]] bool importGnomeKeyringVault(QByteArray password);
  [[nodiscard]] bool importLegacyVault(QByteArray password);
  [[nodiscard]] bool importRunningServiceVault(QByteArray password);
  [[nodiscard]] bool unlockVault(QByteArray password);
  [[nodiscard]] QString createUnlockPrompt(const QString& owner,
                                           QStringList objectPaths);
  void completeUnlockPrompts(const QDBusConnection& connection);
  void completePendingSearches();
  void failPendingSearches();
  void completePendingRequests();
  void failPendingRequests();
  void completePrompt(const QDBusConnection& connection, const QString& path,
                      bool dismissed, const QList<QDBusObjectPath>& unlocked);
  void presentUnlockUi();
  void emitLockStateChanged(bool locked);
  void persistDocument();
  void lockVault() noexcept;

  SecretSessions m_sessions;
  VaultSession m_vault;
  std::optional<VaultDocument> m_document;
  QMap<QString, PendingPrompt> m_prompts;
  QList<PendingSearch> m_pendingSearches;
  QList<PendingRequest> m_pendingRequests;
  int m_failedUnlockAttempts = 0;
  qint64 m_nextUnlockAttemptMs = 0;
  bool m_externalServiceAtStartup = false;
  QElapsedTimer m_unlockClock;
};

}  // namespace omasecrets
