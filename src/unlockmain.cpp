#include "unlockcontroller.h"
#include "theme.h"

#include <QGuiApplication>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickStyle>

#include <sodium.h>

int main(int argc, char* argv[]) {
  if (sodium_init() < 0) return 1;
  qputenv("QT_QPA_PLATFORMTHEME", "generic");
  QGuiApplication app(argc, argv);
  QGuiApplication::setApplicationName(QStringLiteral("omasecrets-unlock"));
  QGuiApplication::setDesktopFileName(QStringLiteral("omasecrets-unlock"));
  QQuickStyle::setStyle(QStringLiteral("Material"));

  omasecrets::UnlockController controller;
  Theme theme;
  theme.followSystemFont();
  QQmlApplicationEngine engine;
  engine.rootContext()->setContextProperty(QStringLiteral("unlockController"), &controller);
  engine.rootContext()->setContextProperty(QStringLiteral("theme"), &theme);
  engine.load(QUrl(QStringLiteral("qrc:/omasecrets/UnlockWindow.qml")));
  if (engine.rootObjects().isEmpty()) return 1;
  auto* window = qobject_cast<QWindow*>(engine.rootObjects().constFirst());
  controller.setWindow(window);
  if (window) window->setVisible(false);
  auto bus = QDBusConnection::sessionBus();
  if (!bus.registerService(QStringLiteral("org.omarchy.SecretsUnlock"))) {
    auto request = QDBusMessage::createMethodCall(
        QStringLiteral("org.omarchy.SecretsUnlock"),
        QStringLiteral("/org/omarchy/SecretsUnlock"),
        QStringLiteral("org.omarchy.SecretsUnlock"), QStringLiteral("Present"));
    const auto reply = bus.call(request, QDBus::Block, 5000);
    return reply.type() == QDBusMessage::ErrorMessage ? 1 : 0;
  }
  if (!bus.registerObject(QStringLiteral("/org/omarchy/SecretsUnlock"), &controller,
                          QDBusConnection::ExportAllSlots)) {
    return 1;
  }
  controller.Present();
  return app.exec();
}
