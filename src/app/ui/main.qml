import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15

ApplicationWindow {
    id: window
    visible: true
    width: 1160
    height: 780
    minimumWidth: 980
    minimumHeight: 650
    title: "Local URL Guard"
    color: "#11151d"
    flags: Qt.Window

    function verdictColor(verdict) {
        if (verdict === "SAFE") return "#65d391"
        if (verdict === "SUSPICIOUS") return "#f3bd67"
        if (verdict === "PHISHING") return "#ff7777"
        return "#aab3c2"
    }

    function verdictSurface(verdict) {
        if (verdict === "SAFE") return "#3865d391"
        if (verdict === "SUSPICIOUS") return "#38f3bd67"
        if (verdict === "PHISHING") return "#38ff7777"
        return "#38262c35"
    }

    component GlassButton: Button {
        id: glassButton
        implicitHeight: 36
        leftPadding: 14
        rightPadding: 14
        contentItem: Text {
            text: glassButton.text
            color: glassButton.enabled ? "#e9edf5" : "#6f7785"
            font.pixelSize: 11
            font.weight: glassButton.highlighted ? Font.DemiBold : Font.Normal
            horizontalAlignment: Text.AlignHCenter
            verticalAlignment: Text.AlignVCenter
            elide: Text.ElideRight
        }
        background: Rectangle {
            radius: 10
            color: glassButton.highlighted ? "#496d8cff"
                : glassButton.down ? "#4cffffff"
                : glassButton.hovered ? "#2bffffff"
                : "#17ffffff"
            border.color: glassButton.highlighted ? "#777fa9ff" : "#27ffffff"
            border.width: 1
        }
    }

    Rectangle {
        anchors.fill: parent
        color: "#11151d"
        border.color: "#2d394b"
        border.width: 1

        RowLayout {
            anchors.fill: parent
            spacing: 0

            Rectangle {
                Layout.fillHeight: true
                Layout.preferredWidth: 230
                color: "#171d28"
                border.color: "#2b3647"
                border.width: 1

                ColumnLayout {
                    anchors.fill: parent
                    anchors.margins: 18
                    spacing: 14

                    Label {
                        text: "Local URL Guard"
                        color: "#f1f2f4"
                        font.pixelSize: 20
                        font.bold: true
                    }
                    Label {
                        text: "OFFLINE WORKSPACE"
                        color: "#89909d"
                        font.pixelSize: 10
                        font.letterSpacing: 1.4
                    }
                    Rectangle { Layout.fillWidth: true; height: 1; color: "#34363c" }

                    Label { text: "ПРОВЕРКА"; color: "#89909d"; font.pixelSize: 10; font.bold: true }
                    GlassButton {
                        text: "Один URL"
                        Layout.fillWidth: true
                        onClicked: {
                            backend.showSingle()
                            urlField.forceActiveFocus()
                        }
                    }
                    GlassButton {
                        text: "Проверка файла"
                        Layout.fillWidth: true
                        enabled: !backend.busy
                        onClicked: backend.showBatch()
                    }
                    Item { Layout.fillHeight: true }
                    Rectangle {
                        Layout.fillWidth: true
                        Layout.preferredHeight: 112
                        radius: 10
                        color: "#111824"
                        border.color: "#2b3647"
                        Label {
                            anchors.fill: parent
                            anchors.margins: 10
                            text: "РЕЖИМ БЕЗ СЕТИ\nFraudURL + локальные базы\n" + backend.databaseStatus
                            color: "#9aa8bc"
                            font.pixelSize: 10
                            lineHeight: 1.25
                            wrapMode: Text.WordWrap
                        }
                        MouseArea {
                            anchors.fill: parent
                            hoverEnabled: true
                            cursorShape: Qt.PointingHandCursor
                            onClicked: databasePopup.open()
                        }
                     }
                }
            }

            Rectangle {
                Layout.fillWidth: true
                Layout.fillHeight: true
                color: "#121720"

                ColumnLayout {
                    anchors.fill: parent
                    anchors.margins: 26
                    spacing: 16

                    RowLayout {
                        Layout.fillWidth: true
                        Label {
                            text: backend.mode === "single" ? "Проверка URL" : "Проверка файла"
                            color: "#f1f2f4"
                            font.pixelSize: 28
                            font.bold: true
                            Layout.fillWidth: true
                        }
                     }

                    Rectangle {
                        visible: backend.mode === "single"
                        Layout.fillWidth: true
                        Layout.preferredHeight: visible ? 72 : 0
                        Layout.minimumHeight: 0
                        Layout.maximumHeight: visible ? 72 : 0
                        radius: 14
                            color: "#202735"
                            border.color: "#3b4a60"
                        RowLayout {
                            anchors.fill: parent
                            anchors.margins: 12
                            spacing: 10
                            TextField {
                                id: urlField
                                Layout.fillWidth: true
                                placeholderText: "Вставьте URL и нажмите Enter"
                                color: "#edf0f4"
                                placeholderTextColor: "#777f8b"
                                font.pixelSize: 14
                                selectByMouse: true
                                Keys.onReturnPressed: backend.analyze(text)
                                Keys.onEnterPressed: backend.analyze(text)
                                background: Rectangle { radius: 10; color: "#141b26"; border.color: urlField.activeFocus ? "#6d8aff" : "#383b43" }
                            }
                            GlassButton { text: "Вставить"; onClicked: urlField.text = backend.clipboardText() }
                            GlassButton { text: "Проверить"; highlighted: true; onClicked: backend.analyze(urlField.text) }
                        }
                    }

                    RowLayout {
                        visible: backend.mode === "single"
                        Layout.fillWidth: true
                        Layout.preferredHeight: visible ? 36 : 0
                        Layout.minimumHeight: 0
                        Layout.maximumHeight: visible ? 36 : 0
                        spacing: 8
                        Label { text: "Быстрые сценарии"; color: "#89909d"; font.pixelSize: 11 }
                        GlassButton { text: "Безопасный"; onClicked: urlField.text = "https://example.com" }
                        GlassButton { text: "Опечатка"; onClicked: urlField.text = "https://gogle.com/login" }
                        GlassButton { text: "Redirect"; onClicked: urlField.text = "https://login.example.com/auth?redirect=https%3A%2F%2Fexample.net" }
                        Item { Layout.fillWidth: true }
                        GlassButton { text: "Копировать разбор"; onClicked: backend.copyDetails() }
                    }

                    RowLayout {
                        visible: backend.mode === "single"
                        Layout.fillWidth: true
                        Layout.preferredHeight: visible ? 155 : 0
                        Layout.minimumHeight: 0
                        Layout.maximumHeight: visible ? 155 : 0
                        spacing: 16
                        Rectangle {
                            Layout.fillWidth: true
                            Layout.fillHeight: true
                            radius: 16
                            color: window.verdictSurface(backend.verdict)
                            border.color: window.verdictColor(backend.verdict)
                            border.width: backend.verdict === "READY" ? 1 : 2
                            ColumnLayout {
                                anchors.fill: parent
                                anchors.margins: 18
                                Label { text: backend.verdict; color: window.verdictColor(backend.verdict); font.pixelSize: 28; font.bold: true }
                                Label { text: backend.riskText; color: "#dfe3ea"; font.pixelSize: 13 }
                                 Label { text: "Risk " + backend.score + "/100  ·  " + Math.round(backend.probability * 100) + "%"; color: window.verdictColor(backend.verdict); font.pixelSize: 17; font.bold: true }
                                 Label { text: backend.engine; color: "#8995a8"; font.pixelSize: 10 }
                                Label { text: backend.summary; color: "#aab3c2"; font.pixelSize: 11; wrapMode: Text.WordWrap; Layout.fillWidth: true }
                            }
                        }
                        Rectangle {
                            Layout.preferredWidth: 330
                            Layout.fillHeight: true
                            radius: 16
                            color: "#1a2230"
                            border.color: "#35445a"
                            ColumnLayout {
                                anchors.fill: parent
                                anchors.margins: 16
                                Label { text: "Последние проверки"; color: "#f1f2f4"; font.pixelSize: 13; font.bold: true }
                                ListView {
                                    Layout.fillWidth: true
                                    Layout.fillHeight: true
                                    model: backend.history
                                    clip: true
                                    delegate: Label {
                                        width: ListView.view.width
                                        text: modelData.verdict + "   " + modelData.score + "   " + modelData.url
                                        color: window.verdictColor(modelData.verdict)
                                        font.pixelSize: 10
                                        elide: Text.ElideRight
                                        padding: 4
                                    }
                                }
                            }
                        }
                    }

                    Rectangle {
                        visible: backend.mode === "single"
                        Layout.fillWidth: true
                        Layout.fillHeight: visible
                        Layout.minimumHeight: visible ? 130 : 0
                        Layout.preferredHeight: visible ? 260 : 0
                        Layout.maximumHeight: visible ? 10000 : 0
                        radius: 16
                            color: "#1a2230"
                        border.color: "#35445a"
                        ColumnLayout {
                            anchors.fill: parent
                            anchors.margins: 16
                            RowLayout {
                                Layout.fillWidth: true
                                Layout.minimumHeight: 24
                                Label { text: "Подробный разбор"; color: "#f1f2f4"; font.pixelSize: 14; font.bold: true; Layout.fillWidth: true; elide: Text.ElideRight }
                                Label { text: backend.duration; color: "#b7c0cb"; font.pixelSize: 11; Layout.preferredWidth: 72; horizontalAlignment: Text.AlignRight }
                            }
                            ScrollView {
                                Layout.fillWidth: true
                                Layout.fillHeight: true
                                Layout.minimumHeight: 90
                                clip: true
                                TextArea {
                                    width: parent.width
                                    implicitHeight: contentHeight + 24
                                    text: backend.details
                                    readOnly: true
                                    selectByMouse: true
                                    color: "#dfe3ea"
                                    font.family: "Consolas"
                                    font.pixelSize: 11
                                    wrapMode: TextArea.Wrap
                                    background: Rectangle { color: "#141b26"; border.color: "#35445a"; radius: 10 }
                                    padding: 12
                                }
                            }
                        }
                    }

                    Rectangle {
                        visible: backend.mode === "batch"
                        Layout.fillWidth: true
                        Layout.alignment: Qt.AlignTop
                        Layout.preferredHeight: 300
                        Layout.minimumHeight: 300
                        radius: 16
                        color: "#1a2230"
                        border.color: "#35445a"
                        ColumnLayout {
                            anchors.fill: parent
                            anchors.margins: 18
                            spacing: 10
                            Label {
                                text: "Пакетная проверка"
                                color: "#f1f2f4"
                                font.pixelSize: 17
                                font.bold: true
                            }
                            Label {
                                text: "Перетащите TXT или CSV в область ниже либо выберите файл вручную."
                                color: "#aab6c8"
                                font.pixelSize: 11
                                Layout.fillWidth: true
                            }
                            RowLayout {
                                Layout.fillWidth: true
                                Layout.fillHeight: true
                                spacing: 12
                                Rectangle {
                                    Layout.fillWidth: true
                                    Layout.fillHeight: true
                                    radius: 10
                                    color: "#141b26"
                                    border.color: "#536987"
                                    ColumnLayout {
                                        anchors.fill: parent
                                        anchors.margins: 14
                                        spacing: 8
                                        Label {
                                            text: "TXT-файл"
                                            color: "#f1f2f4"
                                            font.pixelSize: 13
                                            font.bold: true
                                        }
                                        Label {
                                            text: "Одна ссылка на строку"
                                            color: "#8fa2bb"
                                            font.pixelSize: 10
                                        }
                                        Rectangle {
                                            Layout.fillWidth: true
                                            Layout.fillHeight: true
                                            radius: 6
                                            color: "#0f151f"
                                            border.color: "#2d4059"
                                            Column {
                                                anchors.fill: parent
                                                anchors.margins: 10
                                                spacing: 4
                                                Row {
                                                    spacing: 10
                                                    Text { text: "1"; color: "#61748e"; font.family: "Consolas"; font.pixelSize: 10; width: 12 }
                                                    Text { text: "https://example.com"; color: "#d3deeb"; font.family: "Consolas"; font.pixelSize: 10 }
                                                }
                                                Row {
                                                    spacing: 10
                                                    Text { text: "2"; color: "#61748e"; font.family: "Consolas"; font.pixelSize: 10; width: 12 }
                                                    Text { text: "https://twitch.tv"; color: "#d3deeb"; font.family: "Consolas"; font.pixelSize: 10 }
                                                }
                                            }
                                        }
                                    }
                                }
                                Rectangle {
                                    Layout.fillWidth: true
                                    Layout.fillHeight: true
                                    radius: 10
                                    color: "#141b26"
                                    border.color: "#536987"
                                    ColumnLayout {
                                        anchors.fill: parent
                                        anchors.margins: 14
                                        spacing: 8
                                        Label {
                                            text: "CSV-файл"
                                            color: "#f1f2f4"
                                            font.pixelSize: 13
                                            font.bold: true
                                        }
                                        Label {
                                            text: "Таблица с колонкой url"
                                            color: "#8fa2bb"
                                            font.pixelSize: 10
                                        }
                                        Column {
                                            Layout.fillWidth: true
                                            spacing: 1
                                            Row {
                                                width: parent.width
                                                height: 25
                                                Rectangle {
                                                    width: parent.width
                                                    height: 25
                                                    color: "#263449"
                                                    Text { anchors.fill: parent; anchors.leftMargin: 10; text: "url"; color: "#edf3fb"; font.family: "Consolas"; font.pixelSize: 10; verticalAlignment: Text.AlignVCenter }
                                                }
                                            }
                                            Row {
                                                width: parent.width
                                                height: 25
                                                Rectangle {
                                                    width: parent.width
                                                    height: 25
                                                    color: "#1c2737"
                                                    Text { anchors.fill: parent; anchors.leftMargin: 10; text: "https://example.com"; color: "#c5d2e2"; font.family: "Consolas"; font.pixelSize: 10; verticalAlignment: Text.AlignVCenter; elide: Text.ElideRight }
                                                }
                                            }
                                            Row {
                                                width: parent.width
                                                height: 25
                                                Rectangle {
                                                    width: parent.width
                                                    height: 25
                                                    color: "#1c2737"
                                                    Text { anchors.fill: parent; anchors.leftMargin: 10; text: "https://twitch.tv"; color: "#c5d2e2"; font.family: "Consolas"; font.pixelSize: 10; verticalAlignment: Text.AlignVCenter; elide: Text.ElideRight }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            RowLayout {
                                Layout.alignment: Qt.AlignHCenter
                                spacing: 10
                                Label { text: "или"; color: "#71839c"; font.pixelSize: 10 }
                                GlassButton {
                                    text: "Выбрать файл"
                                    enabled: !backend.busy
                                    onClicked: backend.chooseBatch()
                                }
                            }
                        }
                        DropArea {
                            anchors.fill: parent
                            onEntered: function(drag) {
                                drag.accepted = true
                            }
                            onExited: function(drag) {
                                drag.accepted = false
                            }
                            onDropped: {
                                if (drop.hasUrls && drop.urls.length > 0) {
                                    backend.startBatch(drop.urls[0].toLocalFile())
                                    drop.acceptProposedAction()
                                }
                            }
                        }
                    }

                    Rectangle {
                        visible: backend.mode === "batch" && backend.batch.length > 0
                        Layout.fillWidth: true
                        Layout.minimumHeight: visible ? 230 : 0
                        Layout.preferredHeight: visible ? 270 : 0
                        Layout.maximumHeight: visible ? 360 : 0
                        radius: 16
                        color: "#1a2230"
                        border.color: "#35445a"
                        ColumnLayout {
                            anchors.fill: parent
                            anchors.margins: 12
                            spacing: 8
                            RowLayout {
                                Layout.fillWidth: true
                                Label {
                                    text: "Результаты файла"
                                    color: "#f1f2f4"
                                    font.pixelSize: 13
                                    font.bold: true
                                    Layout.fillWidth: true
                                }
                                GlassButton { text: "CSV"; onClicked: backend.exportBatch("csv") }
                                GlassButton { text: "JSON"; onClicked: backend.exportBatch("json") }
                                GlassButton { text: "CEF"; onClicked: backend.exportBatch("cef") }
                            }
                            RowLayout {
                                Layout.fillWidth: true
                                height: 22
                                spacing: 8
                                Label { text: "#"; color: "#71839c"; font.pixelSize: 10; width: 24 }
                                Label { text: "Вердикт"; color: "#71839c"; font.pixelSize: 10; width: 92 }
                                Label { text: "Score"; color: "#71839c"; font.pixelSize: 10; width: 44 }
                                Label { text: "URL"; color: "#71839c"; font.pixelSize: 10; Layout.fillWidth: true }
                            }
                            ListView {
                                Layout.fillWidth: true
                                Layout.fillHeight: true
                                model: backend.batch
                                clip: true
                                spacing: 2
                                delegate: Rectangle {
                                    width: ListView.view.width
                                    height: 27
                                    radius: 5
                                    color: index % 2 === 0 ? "#182333" : "#141d2a"
                                    RowLayout {
                                        anchors.fill: parent
                                        anchors.leftMargin: 8
                                        anchors.rightMargin: 8
                                        spacing: 8
                                        Label { text: modelData.index; color: "#71839c"; font.pixelSize: 10; width: 24 }
                                        Label {
                                            text: modelData.verdict
                                            color: window.verdictColor(modelData.verdict)
                                            font.pixelSize: 10
                                            font.bold: true
                                            width: 92
                                        }
                                        Label { text: modelData.score; color: "#c5d2e2"; font.pixelSize: 10; width: 44 }
                                        Label {
                                            text: modelData.url
                                            color: "#c5d2e2"
                                            font.pixelSize: 10
                                            elide: Text.ElideRight
                                            Layout.fillWidth: true
                                        }
                                    }
                                    ToolTip.visible: rowMouse.containsMouse
                                    ToolTip.text: modelData.reason || modelData.url
                                    MouseArea { id: rowMouse; anchors.fill: parent; hoverEnabled: true }
                                }
                            }
                        }
                    }

                    RowLayout {
                        visible: backend.mode === "batch"
                        Layout.fillWidth: true
                        Label {
                            text: backend.busy
                                ? "Обработка: " + backend.progress + "%"
                                : backend.batch.length > 0
                                    ? "Обработано строк: " + backend.batch.length
                                    : "Файл не выбран"
                            color: "#89909d"
                            font.pixelSize: 11
                            Layout.fillWidth: true
                        }
                        GlassButton {
                            id: fileCheckButton
                            text: "Проверить файл"
                            enabled: !backend.busy
                            onClicked: backend.chooseBatch()
                            ToolTip.visible: hovered
                            ToolTip.delay: 350
                            ToolTip.text: "TXT: каждая строка — отдельная ссылка\nCSV: первая строка должна быть url\nПример: url → https://example.com"
                        }
                        GlassButton { text: "Отменить"; enabled: backend.busy; onClicked: backend.cancelBatch() }
                    }
                }
            }
        }
    }

    Popup {
        id: databasePopup
        parent: Overlay.overlay
        anchors.centerIn: Overlay.overlay
        width: 430
        padding: 20
        modal: true
        focus: true
        background: Rectangle {
            color: "#1a2230"
            border.color: "#536987"
            radius: 14
        }
        ColumnLayout {
            anchors.fill: parent
            spacing: 12
            Label {
                text: "Локальная проверка"
                color: "#f1f2f4"
                font.pixelSize: 18
                font.bold: true
            }
            Label {
                Layout.fillWidth: true
                text: "Во время анализа сетевые запросы не выполняются."
                color: "#c4d0df"
                wrapMode: Text.WordWrap
            }
            Label {
                Layout.fillWidth: true
                text: "FraudURL — локальная модель\n" +
                      "Tranco — база популярных доменов\n" +
                      "OpenPhish + PhishTank — локальный threat feed\n" +
                      "TXT/CSV не отправляются наружу"
                color: "#9aa8bc"
                lineHeight: 1.3
                wrapMode: Text.WordWrap
            }
            GlassButton {
                Layout.alignment: Qt.AlignRight
                text: "Закрыть"
                onClicked: databasePopup.close()
            }
        }
    }

    Rectangle {
        id: toast
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.bottom: parent.bottom
        anchors.bottomMargin: 18
        width: toastText.implicitWidth + 32
        height: 36
        radius: 18
        color: "#303238"
        visible: toastText.text.length > 0
        Label { id: toastText; anchors.centerIn: parent; color: "#f1f2f4"; font.pixelSize: 11 }
        Timer { id: toastTimer; interval: 2400; onTriggered: toastText.text = "" }
    }

    Connections {
        target: backend
        function onErrorRaised(message) { toastText.text = message; toastTimer.restart() }
        function onToastChanged(message) { toastText.text = message; toastTimer.restart() }
    }
}


