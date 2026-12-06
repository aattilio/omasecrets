#pragma once

#include <QColor>
#include <QFileSystemWatcher>
#include <QHash>
#include <QLocalSocket>
#include <QObject>
#include <QProcess>
#include <QTimer>
#include <QVariantMap>

// Follows the Omarchy theme live: its whole palette, whether it is light or
// dark, and Hyprland's window rounding as radius.
class Theme : public QObject {
    Q_OBJECT
    Q_PROPERTY(QColor accent READ accent NOTIFY changed)
    Q_PROPERTY(QColor accentForeground READ accentForeground NOTIFY changed)
    Q_PROPERTY(QColor background READ background NOTIFY changed)
    Q_PROPERTY(QColor foreground READ foreground NOTIFY changed)
    Q_PROPERTY(QVariantMap colors READ colors NOTIFY changed)
    Q_PROPERTY(bool light READ light NOTIFY changed)
    Q_PROPERTY(int radius READ radius NOTIFY changed)
    // The system's fixed-width font (Omarchy's pick of font), by its real
    // family, and how much bigger or smaller than Omarchy's default size the
    // system's text is. Followed live once followSystemFont() is called; until
    // then, the application's font at its own size.
    Q_PROPERTY(QString fontFamily READ fontFamily NOTIFY fontChanged)
    Q_PROPERTY(qreal textScale READ textScale NOTIFY fontChanged)

public:
    // Tests pass a temp directory, a fake hyprctl, and their own event socket.
    explicit Theme(const QString &currentDirectory = {}, QObject *parent = nullptr, const QString &hyprctl = {},
                   const QString &hyprlandEvents = {});
    ~Theme() override;

    QColor accent() const { return color("accent"); }
    QColor accentForeground() const;
    QColor background() const { return color("background"); }
    QColor foreground() const { return color("foreground"); }
    QVariantMap colors() const;
    bool light() const { return m_light; }
    int radius() const { return m_radius; }
    QString fontFamily() const { return m_fontFamily; }
    qreal textScale() const { return m_textScale; }

    // Follows the system's fixed-width font from now on, as the application's
    // font and through fontFamily and textScale: when the platform theme says
    // it changed, when fontconfig's own choice of it does (omarchy-font-set
    // rewrites ~/.config/fontconfig/fonts.conf), when Omarchy's display text
    // size changes (~/.config/omarchy/shell.toml).
    void followSystemFont();
    // How much to scale text drawn for Omarchy's default size (11pt) to show
    // it at `points`, kept to what the layout holds.
    static qreal textScaleFor(qreal points);
    // Text scale from an Omarchy shell.toml (`[font] base-size`, anchored at
    // 12px = 1.0), clamped to the layout range, or 0 when unset.
    static qreal shellTextScale(const QString &shellConfig);
    // The family fontconfig gives for `family` (an alias like monospace) as
    // its configuration says now, or `family` when it gives none.
    static QString resolveFamily(const QString &family);

    struct Palette {
        QHash<QString, QColor> colors;
        bool light = false;
    };
    static Palette readThemeColors(const QString &path);

signals:
    void changed();
    void fontChanged();

private:
    QColor color(const QString &key) const;
    void reload();
    void refreshRounding();
    void watchFontConfigs(const QString &rearmPrefix = {});
    qreal effectiveTextScale(qreal fixedPoints) const;
    void readSystemFont(bool reloadConfig = true);
    bool eventFilter(QObject *watched, QEvent *event) override;

    QString m_directory;
    QHash<QString, QColor> m_colors;
    bool m_light = false;
    QFileSystemWatcher m_watcher;
    QTimer m_debounce;
    QString m_hyprctl;
    int m_radius = 0;
    bool m_roundingAgain = false;
    QProcess m_roundingProcess;
    QTimer m_roundingTimeout;
    QLocalSocket m_events;
    QTimer m_reconnect;
    QString m_fontFamily;
    // The fixed font's family as last asked for, and what it resolved to.
    QString m_requestedFamily, m_resolvedFamily;
    qreal m_textScale = 1;
    bool m_followingFont = false;
    bool m_reloadFontconfig = false;
    QFileSystemWatcher m_fontWatcher;
    QTimer m_fontDebounce;
};
