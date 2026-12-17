import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material
import QtQuick.Layouts

ApplicationWindow {
    id: window

    width: 420
    height: initialized ? 350 : 420
    minimumWidth: 360
    minimumHeight: initialized ? 350 : 420
    visible: true
    title: qsTr("Omasecrets")
    color: theme.background

    Material.theme: theme.light ? Material.Light : Material.Dark
    Material.accent: theme.accent
    Material.background: theme.background
    Material.foreground: theme.foreground
    Material.roundedScale: theme.radius

    readonly property bool rightToLeft: Qt.application.layoutDirection === Qt.RightToLeft

    property bool initialized: false
    property bool legacyVault: false
    property bool legacyKeyrings: false
    readonly property bool legacyStorage: legacyVault || legacyKeyrings
    property string message: ""

    function submitPassword() {
        message = ""
        const ok = unlockController.submit(passwordField.text, confirmationField.text)
        passwordField.clear()
        confirmationField.clear()
        if (ok) {
            Qt.quit()
        } else {
            message = unlockController.error
            passwordField.forceActiveFocus()
        }
    }

    Component.onCompleted: {
        const state = unlockController.status()
        if (!state.ok) {
            message = unlockController.error
        } else if (state.unlocked) {
            Qt.callLater(Qt.quit)
        } else {
            initialized = state.initialized
            legacyVault = state.legacyVault
            legacyKeyrings = state.legacyKeyrings
            passwordField.forceActiveFocus()
        }
    }

    onClosing: unlockController.cancel()

    Item {
        anchors.fill: parent
        LayoutMirroring.enabled: window.rightToLeft
        LayoutMirroring.childrenInherit: true

        ColumnLayout {
            anchors.fill: parent
            anchors.margins: 24
            spacing: 14

            Label {
                text: legacyStorage ? qsTr("Existing secrets found")
                      : (initialized ? qsTr("Unlock saved secrets") : qsTr("Protect your secrets"))
                color: theme.foreground
                font.pixelSize: 22 * theme.textScale
                font.weight: Font.DemiBold
            }

            Label {
                Layout.fillWidth: true
                text: legacyStorage
                      ? qsTr("Enter the password currently protecting your saved secrets. It is checked before import, and a rejected attempt leaves existing files untouched.")
                      : (initialized
                         ? qsTr("Enter your password to make saved secrets available.")
                         : qsTr("Choose a password. It cannot be recovered if you forget it."))
                color: theme.foreground
                opacity: 0.78
                wrapMode: Text.WordWrap
            }

            TextField {
                id: passwordField
                Layout.fillWidth: true
                placeholderText: legacyStorage || initialized ? qsTr("Password") : qsTr("Choose password")
                echoMode: TextInput.Password
                maximumLength: 1024
                onAccepted: initialized || legacyStorage ? window.submitPassword() : confirmationField.forceActiveFocus()
            }

            TextField {
                id: confirmationField
                Layout.fillWidth: true
                visible: !initialized && !legacyStorage
                placeholderText: qsTr("Confirm password")
                echoMode: TextInput.Password
                maximumLength: 1024
                onAccepted: window.submitPassword()
            }

            Label {
                Layout.fillWidth: true
                text: message || unlockController.error
                color: theme.colors.red
                wrapMode: Text.WordWrap
                visible: text.length > 0
            }

            Item { Layout.fillHeight: true }

            RowLayout {
                Layout.fillWidth: true
                Item { Layout.fillWidth: true }
                Button {
                    text: qsTr("Cancel")
                    onClicked: {
                        unlockController.cancel()
                        Qt.quit()
                    }
                }
                Button {
                    id: unlockButton
                    text: initialized || legacyStorage ? qsTr("Unlock") : qsTr("Create password")
                    highlighted: true
                    onClicked: window.submitPassword()
                    contentItem: Label {
                        text: unlockButton.text
                        color: theme.accentForeground
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                    }
                }
            }
        }
    }
}
