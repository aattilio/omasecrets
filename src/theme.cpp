// Theme watching follows Omacut (MIT, David Heinemeier Hansson).
#include "theme.h"

#include <QDir>
#include <QEvent>
#include <QFile>
#include <QFileInfo>
#include <QFontDatabase>
#include <QGuiApplication>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QStandardPaths>
#include <algorithm>
#include <cmath>
#include <utility>
#include <fontconfig/fontconfig.h>

namespace {

// Without Omarchy: a dark surface and Omarchy's fallback yellow.
const QHash<QString, QColor> &fallbackColors() {
    static const QHash<QString, QColor> colors{
        {"accent", QColor("#FFD60A")},  {"background", QColor("#0e0e10")}, {"foreground", QColor("#e6e6e9")},
        {"selection", QColor("#3a3a40")}, {"muted", QColor("#5c5c66")},    {"red", QColor("#f7768e")},
        {"green", QColor("#9ece6a")},   {"yellow", QColor("#e0af68")},     {"orange", QColor("#ff9e64")},
        {"blue", QColor("#7aa2f7")},    {"magenta", QColor("#bb9af7")},    {"cyan", QColor("#7dcfff")},
    };
    return colors;
}

// Older and hand-made themes name some colors differently. Each key takes the
// first of its other names the theme has, in the order omarchy-theme-color
// (Omarchy's full resolver) tries them.
const QList<QStringList> &aliases() {
    static const QList<QStringList> aliases{
        {"background", "bg", "color0"}, {"foreground", "fg", "color7"}, {"red", "color1"},
        {"green", "color2"}, {"yellow", "color3"}, {"blue", "color4"}, {"magenta", "color5", "purple"},
        {"cyan", "color6"}, {"muted", "color8", "dark_foreground"},
        {"selection", "selection_background", "color8", "background"}, {"orange", "yellow"},
    };
    return aliases;
}

double luminance(const QColor &c) {
    auto linear = [](double v) { return v <= .04045 ? v / 12.92 : std::pow((v + .055) / 1.055, 2.4); };
    return .2126 * linear(c.redF()) + .7152 * linear(c.greenF()) + .0722 * linear(c.blueF());
}

} // namespace

Theme::Theme(const QString &directory, QObject *parent, const QString &hyprctl, const QString &hyprlandEvents)
    : QObject(parent),
      m_directory(directory.isEmpty() ? QDir::homePath() + "/.local/state/omarchy/current" : directory) {
    m_debounce.setSingleShot(true);
    m_debounce.setInterval(80);
    connect(&m_watcher, &QFileSystemWatcher::directoryChanged, this, [this] { m_debounce.start(); });
    connect(&m_watcher, &QFileSystemWatcher::fileChanged, this, [this] { m_debounce.start(); });
    connect(&m_debounce, &QTimer::timeout, this, &Theme::reload);

    // Corners follow Hyprland's effective rounding, which themes and personal
    // overrides can both set, so ask hyprctl rather than reading its config.
    // Without Hyprland the corners stay sharp, like Omarchy's default.
    const bool hyprland = directory.isEmpty() && !qEnvironmentVariableIsEmpty("HYPRLAND_INSTANCE_SIGNATURE");
    m_hyprctl = !hyprctl.isEmpty() ? hyprctl : hyprland ? QStandardPaths::findExecutable("hyprctl") : QString();
    m_roundingTimeout.setSingleShot(true);
    m_roundingTimeout.setInterval(500);
    connect(&m_roundingTimeout, &QTimer::timeout, &m_roundingProcess, &QProcess::kill);
    connect(&m_roundingProcess, &QProcess::errorOccurred, this, [this] { m_roundingTimeout.stop(); });
    connect(&m_roundingProcess, &QProcess::finished, this, [this](int code, QProcess::ExitStatus status) {
        m_roundingTimeout.stop();
        const auto value = QJsonDocument::fromJson(m_roundingProcess.readAllStandardOutput()).object().value("int");
        if (code == 0 && status == QProcess::NormalExit && value.isDouble() && value.toInt(-1) >= 0
            && value.toInt() != m_radius) {
            m_radius = value.toInt();
            emit changed();
        }
        if (m_roundingAgain) {
            m_roundingAgain = false;
            refreshRounding();
        }
    });

    // Hyprland announces a reload on its event socket once the new values are
    // in effect (a theme switch, the user's own config), so ask again then
    // rather than polling.
    const QString events = !hyprlandEvents.isEmpty() ? hyprlandEvents
                         : hyprland ? qEnvironmentVariable("XDG_RUNTIME_DIR") + "/hypr/"
                                          + qEnvironmentVariable("HYPRLAND_INSTANCE_SIGNATURE") + "/.socket2.sock"
                                    : QString();
    connect(&m_events, &QLocalSocket::readyRead, this, [this] {
        while (m_events.canReadLine())
            if (m_events.readLine().startsWith("configreloaded>>"))
                refreshRounding();
    });
    // Asked again on every connection, since a reload may have come between.
    connect(&m_events, &QLocalSocket::connected, this, [this] {
        m_reconnect.setInterval(1000);
        refreshRounding();
    });
    // A socket that can't be reached or drops is tried again, less often each time.
    m_reconnect.setSingleShot(true);
    m_reconnect.setInterval(1000);
    connect(&m_events, &QLocalSocket::disconnected, &m_reconnect, qOverload<>(&QTimer::start));
    connect(&m_events, &QLocalSocket::errorOccurred, &m_reconnect, qOverload<>(&QTimer::start));
    connect(&m_reconnect, &QTimer::timeout, this, [this, events] {
        m_reconnect.setInterval(std::min(m_reconnect.interval() * 2, 60000));
        m_events.abort();
        m_events.connectToServer(events, QIODevice::ReadOnly);
    });
    if (!events.isEmpty())
        m_events.connectToServer(events, QIODevice::ReadOnly);
    refreshRounding();
    reload();
}

Theme::~Theme() {
    // Nothing reconnects or asks again while the members go.
    m_events.disconnect();
    m_roundingProcess.disconnect();
    if (m_roundingProcess.state() != QProcess::NotRunning) {
        m_roundingProcess.kill();
        m_roundingProcess.waitForFinished(1000);
    }
}

void Theme::refreshRounding() {
    if (m_hyprctl.isEmpty())
        return;
    // A query still running may have read the value from before the reload.
    if (m_roundingProcess.state() != QProcess::NotRunning) {
        m_roundingAgain = true;
        return;
    }
    m_roundingProcess.start(m_hyprctl, {"-j", "getoption", "decoration:rounding"});
    m_roundingTimeout.start();
}

// Every `key = "#rrggbb"` in a colors.toml, quoted or bare, with or without a
// trailing comment, and whether the theme is light: its `mode`, a light.mode
// file beside it, or failing both a light background, as Omarchy decides it.
Theme::Palette Theme::readThemeColors(const QString &path) {
    Palette palette;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly))
        return palette;
    static const QRegularExpression entry(R"re(^\s*([a-z0-9_]+)\s*=\s*(["']?)(#[0-9a-fA-F]{6}|light|dark)\2\s*(#.*)?$)re");
    QHash<QString, QString> modes;
    while (!file.atEnd()) {
        const auto match = entry.match(QString::fromUtf8(file.readLine()).trimmed());
        if (!match.hasMatch())
            continue;
        const QString key = match.captured(1), value = match.captured(3);
        if (value.startsWith('#'))
            palette.colors.insert(key, QColor(value));
        else
            modes.insert(key, value);
    }
    for (const QStringList &names : aliases())
        for (const QString &name : names.mid(1))
            if (!palette.colors.contains(names.first()) && palette.colors.contains(name))
                palette.colors.insert(names.first(), palette.colors.value(name));

    QString mode = modes.value("mode", modes.value("theme_type"));
    if (mode.isEmpty() && QFileInfo::exists(QFileInfo(path).absolutePath() + "/light.mode"))
        mode = "light";
    if (mode.isEmpty() && palette.colors.contains("background")) {
        const QColor background = palette.colors.value("background");
        mode = background.red() + background.green() + background.blue() > 382 ? "light" : "dark";
    }
    palette.light = mode == "light";
    return palette;
}

QColor Theme::color(const QString &key) const {
    if (const auto it = m_colors.constFind(key); it != m_colors.constEnd())
        return *it;
    return fallbackColors().value(key, fallbackColors().value("foreground"));
}

QVariantMap Theme::colors() const {
    QVariantMap colors;
    for (auto it = fallbackColors().begin(); it != fallbackColors().end(); ++it)
        colors.insert(it.key(), it.value());
    for (auto it = m_colors.begin(); it != m_colors.end(); ++it)
        colors.insert(it.key(), it.value());
    return colors;
}

// Black or white, whichever reads on the accent (WCAG relative luminance).
QColor Theme::accentForeground() const {
    return luminance(accent()) > .179 ? QColor("black") : QColor("white");
}

void Theme::reload() {
    const auto paths = m_watcher.files() + m_watcher.directories();
    if (!paths.isEmpty())
        m_watcher.removePaths(paths);

    // A theme switch replaces symlinks and files, so watch the parents too and
    // re-arm after every change. Watching the nearest existing ancestor means
    // installing Omarchy later works without restarting the app.
    QString ancestor = m_directory;
    while (!QFileInfo::exists(ancestor) && ancestor != "/")
        ancestor = QFileInfo(ancestor).absolutePath();
    QStringList candidates{ancestor, QFileInfo(ancestor).absolutePath(), m_directory,
                           m_directory + "/theme", m_directory + "/theme/colors.toml"};
    candidates.removeDuplicates();
    for (const auto &path : candidates)
        if (QFileInfo::exists(path))
            m_watcher.addPath(path);

    const Palette palette = readThemeColors(m_directory + "/theme/colors.toml");
    const bool light = palette.colors.isEmpty() ? false : palette.light;
    if (palette.colors != m_colors || light != m_light) {
        m_colors = palette.colors;
        m_light = light;
        emit changed();
    }
}

// Text sizes are drawn for Omarchy's default text size, 11pt, at which the
// base text is 13px; the system's size scales them from 0.75x up to 2.0x so
// every stop of `omarchy display text size` (9–20px) fits without clipping.
static constexpr qreal designPoints = 11;
static constexpr int designPixels = 13;
// Omarchy's shell text size (`omarchy display text size`) anchors 12px == 1.0.
static constexpr qreal shellDefaultPixels = 12;
static constexpr qreal minTextScale = 0.75;
static constexpr qreal maxTextScale = 2.0;

qreal Theme::textScaleFor(qreal points) {
    return points > 0 ? std::clamp(points / designPoints, minTextScale, maxTextScale) : 1.0;
}

qreal Theme::shellTextScale(const QString &shellConfig) {
    QFile file(shellConfig);
    if (!file.open(QIODevice::ReadOnly))
        return 0;
    bool inFont = false;
    while (!file.atEnd()) {
        QString line = QString::fromUtf8(file.readLine());
        if (const qsizetype comment = line.indexOf('#'); comment >= 0)
            line.truncate(comment);
        line = line.trimmed();
        if (line.isEmpty())
            continue;
        if (line.startsWith('[')) {
            inFont = (line == QLatin1String("[font]"));
            continue;
        }
        if (!inFont)
            continue;
        const qsizetype eq = line.indexOf('=');
        if (eq < 0 || line.left(eq).trimmed() != QLatin1String("base-size"))
            continue;
        bool ok = false;
        const qreal pixels = line.mid(eq + 1).trimmed().toDouble(&ok);
        return ok && pixels > 0 ? std::clamp(pixels / shellDefaultPixels, minTextScale, maxTextScale) : 0;
    }
    return 0;
}

static QString matchFamily(FcConfig *config, const QString &family) {
    QString resolved = family;
    if (FcPattern *pattern = FcNameParse(reinterpret_cast<const FcChar8 *>(family.toUtf8().constData()))) {
        FcConfigSubstitute(config, pattern, FcMatchPattern);
        FcDefaultSubstitute(pattern);
        FcResult result;
        if (FcPattern *match = FcFontMatch(config, pattern, &result)) {
            FcChar8 *name = nullptr;
            if (FcPatternGetString(match, FC_FAMILY, 0, &name) == FcResultMatch && name)
                resolved = QString::fromUtf8(reinterpret_cast<const char *>(name));
            FcPatternDestroy(match);
        }
        FcPatternDestroy(pattern);
    }
    return resolved;
}

QString Theme::resolveFamily(const QString &family) {
    // Asked of a configuration loaded afresh, rather than of the one Qt read
    // at startup, so a choice made since (omarchy-font-set) counts, and Qt's
    // own is left alone.
    FcConfig *config = FcInitLoadConfigAndFonts();
    if (!config)
        return family;
    const QString resolved = matchFamily(config, family);
    FcConfigDestroy(config);
    return resolved;
}

// Like reload()'s watch: re-arm on the nearest existing ancestor so a config
// dir made later (Omarchy installed after the app started) is still picked up.
static void armFontWatch(QFileSystemWatcher &watcher, const QStringList &paths, const QString &rearmPrefix = {}) {
    const auto watched = watcher.files() + watcher.directories();
    if (!watched.isEmpty())
        watcher.removePaths(watched);
    for (const QString &path : paths) {
        if (!path.startsWith(rearmPrefix))
            continue;
        QString ancestor = path;
        while (!QFileInfo::exists(ancestor) && ancestor != "/")
            ancestor = QFileInfo(ancestor).absolutePath();
        if (QFileInfo::exists(ancestor))
            watcher.addPath(ancestor);
        if (QFileInfo::exists(path))
            watcher.addPath(path);
    }
}

void Theme::watchFontConfigs(const QString &rearmPrefix) {
    // omarchy-font-set rewrites ~/.config/fontconfig/fonts.conf and
    // omarchy-display-text-size replaces ~/.config/omarchy/shell.toml via
    // atomic rename (mktemp + mv), so watch each directory too and re-arm the
    // changed tree without dropping the other tree's watch.
    const QString config = QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation);
    armFontWatch(m_fontWatcher, {config + "/fontconfig", config + "/fontconfig/fonts.conf",
                                 config + "/omarchy", config + "/omarchy/shell.toml"},
                 rearmPrefix);
}

void Theme::followSystemFont() {
    m_followingFont = true;
    m_fontDebounce.setSingleShot(true);
    m_fontDebounce.setInterval(80);
    connect(&m_fontDebounce, &QTimer::timeout, this, [this] {
        readSystemFont(std::exchange(m_reloadFontconfig, false));
    });
    // Watch both fontconfig (omarchy-font-set) and ~/.config/omarchy/shell.toml
    // (omarchy-display-text-size) on one watcher; only fontconfig changes need
    // a full fontconfig reload, while shell.toml changes only re-read the scale.
    const QString config = QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation);
    const QString fontconfig = config + "/fontconfig";
    const QString omarchy = config + "/omarchy";
    QDir().mkpath(fontconfig);
    watchFontConfigs();
    const auto onFontWatchChanged = [this, fontconfig, omarchy](const QString &changed) {
        const auto fontconfigWatches = [&] {
            QStringList paths;
            for (const QString &p : m_fontWatcher.files() + m_fontWatcher.directories())
                if (p == fontconfig || p.startsWith(fontconfig + '/'))
                    paths << p;
            paths.sort();
            return paths;
        };
        const bool isFontconfig = changed == fontconfig || changed.startsWith(fontconfig + '/');
        const QStringList before = isFontconfig ? QStringList() : fontconfigWatches();
        watchFontConfigs(isFontconfig ? fontconfig : omarchy);
        if (isFontconfig || fontconfigWatches() != before)
            m_reloadFontconfig = true;
        m_fontDebounce.start();
    };
    connect(&m_fontWatcher, &QFileSystemWatcher::directoryChanged, this, onFontWatchChanged);
    connect(&m_fontWatcher, &QFileSystemWatcher::fileChanged, this, onFontWatchChanged);

    // The platform theme (qtengine) tells each window when its fonts change.
    qApp->installEventFilter(this);
    // At startup Qt has already loaded the current fontconfig; only live
    // changes need to parse fontconfig and all system fonts afresh.
    readSystemFont(false);
}

bool Theme::eventFilter(QObject *watched, QEvent *event) {
    if (event->type() == QEvent::ThemeChange) {
        m_reloadFontconfig = true;
        m_fontDebounce.start();
    }
    return QObject::eventFilter(watched, event);
}

qreal Theme::effectiveTextScale(qreal fixedPoints) const {
    const QString userShell = QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation) + "/omarchy/shell.toml";
    if (const qreal scale = shellTextScale(userShell); scale > 0)
        return scale;
    if (const qreal scale = shellTextScale(m_directory + "/theme/shell.toml"); scale > 0)
        return scale;
    const qreal points = fixedPoints > 0 ? fixedPoints : designPoints;
    return textScaleFor(points);
}

void Theme::readSystemFont(bool reloadConfig) {
    const QFont fixed = QFontDatabase::systemFont(QFontDatabase::FixedFont);
    // A size-only update keeps the family last resolved: the configuration
    // Qt started with may predate a fonts.conf change resolved since.
    QString family = !reloadConfig && fixed.family() == m_requestedFamily ? m_resolvedFamily : QString();
    if (family.isEmpty() && !reloadConfig) {
        if (FcConfig *current = FcConfigGetCurrent())
            family = matchFamily(current, fixed.family());
    }
    if (family.isEmpty())
        family = resolveFamily(fixed.family());
    m_requestedFamily = fixed.family();
    m_resolvedFamily = family;
    const qreal scale = effectiveTextScale(fixed.pointSizeF());
    QFont font(family);
    font.setStyleHint(QFont::Monospace);
    font.setPixelSize(qRound(designPixels * scale));
    // New controls and dialogs take the application's font; what's on screen
    // follows fontFamily and textScale.
    if (font != QGuiApplication::font())
        QGuiApplication::setFont(font);
    if (family != m_fontFamily || !qFuzzyCompare(scale, m_textScale)) {
        m_fontFamily = family;
        m_textScale = scale;
        emit fontChanged();
    }
}
