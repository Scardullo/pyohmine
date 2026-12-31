pragma ComponentBehavior: Bound
import QtQuick
import Quickshell
import Quickshell.Io
import Quickshell.Wayland

// Slanted-card wallpaper picker, in the style of Ryoku's Ryogami / skwd-wall.
// Started by ~/.local/bin/wallpaper-picker, which writes the list this reads.
ShellRoot {
    id: root

    readonly property var data: JSON.parse(listFile.text() || "{}")
    readonly property var walls: data.walls || []
    readonly property color bg: data.bg || "#14141c"
    readonly property color fg: data.fg || "#e8e8f0"
    readonly property color accent: data.accent || "#8aadf4"

    property int selected: 0
    property real pos: 0            // animated position in the row; cards are laid out from it
    property bool shown: false
    property bool animate: false

    Behavior on pos {
        enabled: root.animate
        NumberAnimation { duration: 260; easing.type: Easing.OutCubic }
    }

    Component.onCompleted: {
        selected = Math.max(0, Math.min(walls.length - 1, data.current || 0));
        pos = selected;
        animate = true;
        shown = true;
    }

    function go(i) {
        if (!shown || walls.length === 0)
            return;
        selected = Math.max(0, Math.min(walls.length - 1, i));
        pos = selected;
    }
    function close() {
        shown = false;
        quit.start();
    }
    function apply() {
        if (!shown || walls.length === 0)
            return;
        Quickshell.execDetached(["setsid", "wallpp", walls[selected].path]);
        close();
    }
    Timer { id: quit; interval: 200; onTriggered: Qt.quit() }

    FileView {
        id: listFile
        path: Quickshell.env("XDG_RUNTIME_DIR") + "/wallpaper-picker.json"
        blockLoading: true
    }

    IpcHandler {
        target: "picker"
        function next(): void { root.go(root.selected + 1); }
        function prev(): void { root.go(root.selected - 1); }
        function select(i: int): void { root.go(i); }
        function apply(): void { root.apply(); }
        function close(): void { root.close(); }
        function current(): string { return root.walls.length ? root.walls[root.selected].path : ""; }
    }

    PanelWindow {
        id: win
        // The focused monitor when the picker was started.
        screen: Quickshell.screens.find(s => s.name === root.data.monitor) ?? Quickshell.screens[0]
        anchors { top: true; bottom: true; left: true; right: true }
        exclusionMode: ExclusionMode.Ignore
        color: "transparent"
        WlrLayershell.namespace: "wallpaper-picker"
        WlrLayershell.layer: WlrLayer.Overlay
        WlrLayershell.keyboardFocus: WlrKeyboardFocus.Exclusive

        Item {
            id: stage
            anchors.fill: parent
            focus: true
            opacity: root.shown ? 1 : 0
            Behavior on opacity { NumberAnimation { duration: 180 } }

            readonly property real slant: 0.18
            readonly property real wide: Math.min(width * 0.42, 1100)
            readonly property real narrow: wide * 0.16
            readonly property real tall: wide * 9 / 16
            readonly property real gap: 12
            readonly property int side: Math.ceil((width - wide) / 2 / (narrow + gap)) + 2
            readonly property int centre: Math.round(root.pos)

            Keys.onPressed: event => {
                event.accepted = true;
                switch (event.key) {
                case Qt.Key_Left: case Qt.Key_Up: case Qt.Key_H: case Qt.Key_K: case Qt.Key_Backtab:
                    root.go(root.selected - 1); break;
                case Qt.Key_Right: case Qt.Key_Down: case Qt.Key_L: case Qt.Key_J: case Qt.Key_Tab:
                    root.go(root.selected + 1); break;
                case Qt.Key_PageUp: root.go(root.selected - 8); break;
                case Qt.Key_PageDown: root.go(root.selected + 8); break;
                case Qt.Key_Home: root.go(0); break;
                case Qt.Key_End: root.go(root.walls.length - 1); break;
                case Qt.Key_Return: case Qt.Key_Enter: case Qt.Key_Space: root.apply(); break;
                case Qt.Key_Escape: case Qt.Key_Q: root.close(); break;
                default: event.accepted = false;
                }
            }

            Rectangle { anchors.fill: parent; color: root.bg; opacity: 0.72 }

            // Clicking outside the cards closes; the wheel moves one card per notch.
            MouseArea {
                anchors.fill: parent
                property real turned: 0
                onClicked: root.close()
                onWheel: wheel => {
                    turned += wheel.angleDelta.y || wheel.angleDelta.x;
                    var steps = turned > 0 ? Math.floor(turned / 120) : Math.ceil(turned / 120);
                    if (steps !== 0) {
                        turned -= steps * 120;
                        root.go(root.selected - steps);
                    }
                }
            }

            // Only the cards that fit on screen exist. Each slot keeps its wallpaper until it
            // scrolls off, then is reused at the other end.
            Repeater {
                model: 2 * stage.side + 1

                Item {
                    id: card
                    required property int index
                    readonly property int first: stage.centre - stage.side
                    readonly property int count: 2 * stage.side + 1
                    readonly property int wall: first + (((index - first) % count) + count) % count
                    readonly property bool real: wall >= 0 && wall < root.walls.length
                    readonly property real off: wall - root.pos
                    readonly property real near: Math.min(1, Math.abs(off))    // 0 selected, 1 not
                    readonly property bool current: wall === root.selected

                    visible: real
                    width: stage.wide + (stage.narrow - stage.wide) * near
                    height: stage.tall * (1 - 0.1 * near)
                    y: (stage.height - height) / 2
                    x: stage.width / 2 - width / 2 + (off < 0 ? -1 : 1)
                       * (near * ((stage.wide + stage.narrow) / 2 + stage.gap)
                          + Math.max(0, Math.abs(off) - 1) * (stage.narrow + stage.gap))
                    transform: Matrix4x4 {
                        matrix: Qt.matrix4x4(1, -stage.slant, 0, stage.slant * card.height / 2,
                                             0, 1, 0, 0,  0, 0, 1, 0,  0, 0, 0, 1)
                    }

                    Rectangle {
                        anchors.fill: parent
                        color: Qt.lighter(root.bg, 1.4)
                        clip: true

                        Image {
                            id: pic
                            property int tries: 0
                            // Full size always, so a narrow card is a window onto the picture.
                            width: stage.wide + stage.slant * stage.tall
                            height: stage.tall
                            anchors.centerIn: parent
                            fillMode: Image.PreserveAspectCrop
                            asynchronous: true
                            source: card.real ? "file://" + root.walls[card.wall].thumb + (tries ? "?" + tries : "") : ""
                            transform: Matrix4x4 {
                                matrix: Qt.matrix4x4(1, stage.slant, 0, -stage.slant * pic.height / 2,
                                                     0, 1, 0, 0,  0, 0, 1, 0,  0, 0, 0, 1)
                            }
                            // The launcher may still be making this thumbnail.
                            Timer {
                                interval: 700
                                repeat: true
                                running: card.real && pic.status === Image.Error && pic.tries < 60
                                onTriggered: pic.tries++
                            }
                        }
                        Rectangle {
                            anchors.fill: parent
                            color: root.bg
                            opacity: hover.containsMouse ? 0.15 * card.near : 0.45 * card.near
                        }
                    }
                    Rectangle {
                        anchors.fill: parent
                        color: "transparent"
                        antialiasing: true
                        border.width: card.current ? 4 : 2
                        border.color: card.current ? root.accent : Qt.lighter(root.bg, 1.8)
                    }
                    MouseArea {
                        id: hover
                        anchors.fill: parent
                        hoverEnabled: true
                        onClicked: card.current ? root.apply() : root.go(card.wall)
                    }
                }
            }

            Column {
                anchors.horizontalCenter: parent.horizontalCenter
                y: (stage.height + stage.tall) / 2 + 28
                spacing: 6
                Text {
                    anchors.horizontalCenter: parent.horizontalCenter
                    text: root.walls.length ? root.walls[root.selected].name : "No wallpapers found"
                    color: root.fg
                    font { family: "JetBrainsMono Nerd Font"; pixelSize: 20; bold: true }
                }
                Text {
                    anchors.horizontalCenter: parent.horizontalCenter
                    visible: root.walls.length > 0
                    text: (root.selected + 1) + " / " + root.walls.length
                    color: root.accent
                    font { family: "JetBrainsMono Nerd Font"; pixelSize: 14 }
                }
            }
        }
    }
}
