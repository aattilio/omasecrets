#pragma once

#include <QObject>
#include <QWindow>
#include <QString>
#include <QVariantMap>

namespace omasecrets {

class UnlockController final : public QObject {
  Q_OBJECT
  Q_CLASSINFO("D-Bus Interface", "org.omarchy.SecretsUnlock")
  Q_PROPERTY(QString error READ error NOTIFY errorChanged)

 public:
  explicit UnlockController(QObject* parent = nullptr);

  [[nodiscard]] QString error() const;
  void setWindow(QWindow* window);
  Q_INVOKABLE QVariantMap status();
  Q_INVOKABLE bool submit(QString password, QString confirmation);
  Q_INVOKABLE void cancel();

 public slots:
  void Present();

 signals:
  void errorChanged();

 private:
  void setError(QString error);

  QString m_error;
  QWindow* m_window = nullptr;
  bool m_initialized = false;
  bool m_hasLegacyVault = false;
  bool m_hasLegacyKeyrings = false;
};

}  // namespace omasecrets
