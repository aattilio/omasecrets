#pragma once

#include "secretsessions.h"

#include <QDBusVirtualObject>

namespace omasecrets {

class SecretService final : public QDBusVirtualObject {
  Q_OBJECT

 public:
  explicit SecretService(QObject* parent = nullptr);

  [[nodiscard]] QString introspect(const QString& path) const override;
  bool handleMessage(const QDBusMessage& message,
                     const QDBusConnection& connection) override;

 public slots:
  void onNameOwnerChanged(const QString& name, const QString& oldOwner,
                          const QString& newOwner);

 private:
  SecretSessions m_sessions;
};

}  // namespace omasecrets
