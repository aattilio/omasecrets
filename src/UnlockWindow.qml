import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ApplicationWindow {
    id: window

    width: 420
    height: initialized ? 330 : 390
    minimumWidth: 360
    minimumHeight: initialized ? 330 : 390
    visible: true
    title: "Omasecrets"
    color: "#17191c"

    property bool initialized: false
    property bool legacyVault: false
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
            passwordField.forceActiveFocus()
        }
    }

    onClosing: unlockController.cancel()

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: 32
        spacing: 16

        Label {
            text: legacyVault ? "Existing vault found" : (initialized ? "Unlock your vault" : "Create your vault")
            color: "#f2f2f2"
            font.pixelSize: 24
            font.weight: Font.DemiBold
        }

        Label {
            Layout.fillWidth: true
            text: legacyVault
                  ? "Omasecrets found your Rosec vaults. Enter the same password you already use: no new vault or password is created. Omasecrets verifies every vault first, saves a private encrypted backup, then keeps using the existing main vault file and password. Other vault files stay untouched."
                  : (initialized
                     ? "Enter your vault password to make saved secrets available."
                     : "Choose a password. Omasecrets cannot recover it if you forget it.")
            color: "#b8bdc5"
            wrapMode: Text.WordWrap
        }

        TextField {
            id: passwordField
            Layout.fillWidth: true
            placeholderText: "Vault password"
            echoMode: TextInput.Password
            maximumLength: 1024
            onAccepted: initialized || legacyVault ? window.submitPassword() : confirmationField.forceActiveFocus()
        }

        TextField {
            id: confirmationField
            Layout.fillWidth: true
            visible: !initialized && !legacyVault
            placeholderText: "Confirm password"
            echoMode: TextInput.Password
            maximumLength: 1024
            onAccepted: window.submitPassword()
        }

        Label {
            Layout.fillWidth: true
            text: message || unlockController.error
            color: "#ff8b82"
            wrapMode: Text.WordWrap
            visible: text.length > 0
        }

        Item { Layout.fillHeight: true }

        RowLayout {
            Layout.fillWidth: true
            Item { Layout.fillWidth: true }
            Button {
                text: "Cancel"
                onClicked: {
                    unlockController.cancel()
                    Qt.quit()
                }
            }
            Button {
                id: unlockButton
                text: legacyVault ? "Use existing vaults" : (initialized ? "Unlock" : "Create vault")
                highlighted: true
                onClicked: window.submitPassword()
            }
        }
    }
}
