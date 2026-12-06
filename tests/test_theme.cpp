// The unlock window's theme: palette from a colors.toml and the live text
// scale from Omarchy's shell.toml, both against temp files.

#include <QDir>
#include <QFile>
#include <QGuiApplication>
#include <QTemporaryDir>
#include <QtTest>

#include "theme.h"

namespace {

QString writeFile(QTemporaryDir &dir, const QString &name, const QByteArray &content) {
    const QString path = dir.filePath(name);
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly))
        return {};
    file.write(content);
    return path;
}

} // namespace

class OmasecretsThemeTests : public QObject {
    Q_OBJECT

private slots:
    void readsColorsToml();
    void textScaleFollowsShellToml();
};

void OmasecretsThemeTests::readsColorsToml() {
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    QVERIFY(QDir().mkpath(dir.path() + QStringLiteral("/theme")));
    writeFile(dir, QStringLiteral("theme/colors.toml"),
              "mode = \"light\"\n"
              "accent = \"#FFD60A\"\n"
              "background = \"#FFFFFF\" # trailing comments parse too\n"
              "foreground = \"#101010\"\n");

    Theme theme(dir.path());
    QCOMPARE(theme.accent(), QColor("#FFD60A"));
    QCOMPARE(theme.background(), QColor("#FFFFFF"));
    QCOMPARE(theme.foreground(), QColor("#101010"));
    QVERIFY(theme.light());

    QTemporaryDir dark;
    QVERIFY(dark.isValid());
    QVERIFY(QDir().mkpath(dark.path() + QStringLiteral("/theme")));
    writeFile(dark, QStringLiteral("theme/colors.toml"), "accent = \"#8AB4F8\"\n");
    Theme darkTheme(dark.path());
    QVERIFY(!darkTheme.light());
    QCOMPARE(darkTheme.accent(), QColor("#8AB4F8"));
}

void OmasecretsThemeTests::textScaleFollowsShellToml() {
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    QCOMPARE(Theme::shellTextScale(dir.filePath(QStringLiteral("missing.toml"))), 0.0);

    const QString shell = writeFile(dir, QStringLiteral("shell.toml"), "[font]\nbase-size = 18 # c\n");
    QVERIFY(!shell.isEmpty());
    QCOMPARE(Theme::shellTextScale(shell), 1.5);

    const QString clamped = writeFile(dir, QStringLiteral("big.toml"), "[font]\nbase-size = 99\n");
    QCOMPARE(Theme::shellTextScale(clamped), 2.0);
    const QString outside = writeFile(dir, QStringLiteral("other.toml"), "[other]\nbase-size = 18\n");
    QCOMPARE(Theme::shellTextScale(outside), 0.0);

    QCOMPARE(Theme::textScaleFor(11), 1.0);
    QCOMPARE(Theme::textScaleFor(0), 1.0);

    // A theme with a shell.toml next to it exposes the live scale once
    // followSystemFont() is called, as the unlock window does.
    QVERIFY(QDir().mkpath(dir.path() + QStringLiteral("/theme")));
    writeFile(dir, QStringLiteral("theme/shell.toml"), "[font]\nbase-size = 24\n");
    writeFile(dir, QStringLiteral("theme/colors.toml"), "accent = \"#FFD60A\"\n");
    Theme theme(dir.path());
    theme.followSystemFont();
    QVERIFY(theme.textScale() >= 1.9);
    QVERIFY(!theme.fontFamily().isEmpty());
}

QTEST_MAIN(OmasecretsThemeTests)
#include "test_theme.moc"
