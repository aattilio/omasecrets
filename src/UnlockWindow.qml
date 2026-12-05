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
                text: legacyVault ? qsTr("Existing vault found")
                      : (legacyKeyrings ? qsTr("Existing keyrings found")
                      : (initialized ? qsTr("Unlock your vault") : qsTr("Create your vault")))
                color: theme.foreground
                font.pixelSize: 22
                font.weight: Font.DemiBold
            }

            Label {
                Layout.fillWidth: true
                text: legacyVault
                      ? qsTr("Omasecrets found your Rosec vaults. Enter the same password you already use: no new vault or password is created. Omasecrets verifies every vault first, saves a private encrypted backup, then keeps using the existing main vault file and password. Other vault files stay untouched.")
                      : (legacyKeyrings
                         ? qsTr("Omasecrets found your GNOME Keyring files. Enter the password that unlocks them: every keyring is verified first, then its items are copied into your new vault. The original keyring files stay untouched.")
                         : (initialized
                            ? qsTr("Enter your vault password to make saved secrets available.")
                            : qsTr("Choose a password. Omasecrets cannot recover it if you forget it.")))
                color: theme.foreground
                opacity: 0.78
                wrapMode: Text.WordWrap
            }

            TextField {
                id: passwordField
                Layout.fillWidth: true
                placeholderText: qsTr("Vault password")
                echoMode: TextInput.Password
                maximumLength: 1024
                onAccepted: initialized || legacyVault || legacyKeyrings ? window.submitPassword() : confirmationField.forceActiveFocus()
            }

            TextField {
                id: confirmationField
                Layout.fillWidth: true
                visible: !initialized && !legacyVault && !legacyKeyrings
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
                    text: legacyVault ? qsTr("Use existing vaults")
                      : (legacyKeyrings ? qsTr("Import keyrings") : (initialized ? qsTr("Unlock") : qsTr("Create vault")))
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
