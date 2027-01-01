pragma ComponentBehavior: Bound
import QtQuick
import Quickshell
import Quickshell.Io
import Quickshell.Wayland

// Slanted-card nvim colorscheme picker: theme-picker's carousel, with each template's nvim colors as bars.
// Started by ~/.local/bin/nvim-picker, which writes the list this reads.
ShellRoot {
    id: root

    readonly property var data: JSON.parse(listFile.text() || "{}")
    readonly property var themes: data.themes || []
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
        selected = Math.max(0, Math.min(themes.length - 1, data.current || 0));
        pos = selected;
        animate = true;
        shown = true;
    }

    function go(i) {
        if (!shown || themes.length === 0)
            return;
        selected = Math.max(0, Math.min(themes.length - 1, i));
        pos = selected;
    }
    function close() {
        shown = false;
        quit.start();
    }
    function apply() {
        if (!shown || themes.length === 0)
            return;
        Quickshell.execDetached(["setsid", Quickshell.env("HOME") + "/.local/bin/nvim-picker", "--apply", themes[selected].script]);
        close();
    }
    Timer { id: quit; interval: 200; onTriggered: Qt.quit() }

    FileView {
        id: listFile
        path: Quickshell.env("XDG_RUNTIME_DIR") + "/nvim-picker.json"
        blockLoading: true
    }

    IpcHandler {
        target: "picker"
        function next(): void { root.go(root.selected + 1); }
        function prev(): void { root.go(root.selected - 1); }
        function select(i: int): void { root.go(i); }
        function apply(): void { root.apply(); }
        function close(): void { root.close(); }
        function current(): string { return root.themes.length ? root.themes[root.selected].script : ""; }
    }

    PanelWindow {
        id: win
        // The focused monitor when the picker was started.
        screen: Quickshell.screens.find(s => s.name === root.data.monitor) ?? Quickshell.screens[0]
        anchors { top: true; bottom: true; left: true; right: true }
        exclusionMode: ExclusionMode.Ignore
        color: "transparent"
        WlrLayershell.namespace: "nvim-picker"
        WlrLayershell.layer: WlrLayer.Overlay
        WlrLayershell.keyboardFocus: WlrKeyboardFocus.Exclusive

        Item {
            id: stage
            anchors.fill: parent
            focus: true
            opacity: root.shown ? 1 : 0
            Behavior on opacity { NumberAnimation { duration: 180 } }

            readonly property real slant: 0.18
            readonly property real wide: Math.min(width * 0.36, 940)
            readonly property real small: 0.4      // size of the side cards, relative to the selected one
            readonly property real narrow: wide * small
            readonly property real tall: wide * 9 / 16
            readonly property real gap: 12
            readonly property int side: 2          // cards shown on each side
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
                case Qt.Key_End: root.go(root.themes.length - 1); break;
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

            // Only the cards shown exist, plus one each side to fade in and out. Each slot keeps its theme until it
            // scrolls off, then is reused at the other end.
            Repeater {
                model: 2 * stage.side + 3

                Item {
                    id: card
                    required property int index
                    readonly property int first: stage.centre - stage.side - 1
                    readonly property int count: 2 * stage.side + 3
                    readonly property int theme: first + (((index - first) % count) + count) % count
                    readonly property bool real: theme >= 0 && theme < root.themes.length
                    readonly property real off: theme - root.pos
                    readonly property real near: Math.min(1, Math.abs(off))    // 0 selected, 1 not
                    readonly property bool current: theme === root.selected
                    readonly property var palette: real ? root.themes[theme] : null

                    readonly property real size: 1 - (1 - stage.small) * near

                    opacity: Math.max(0, Math.min(1, stage.side + 1 - Math.abs(off)))
                    visible: real && opacity > 0
                    width: stage.wide * size
                    height: stage.tall * size
                    y: (stage.height - height) / 2
                    x: stage.width / 2 - width / 2 + (off < 0 ? -1 : 1)
                       * (near * ((stage.wide + stage.narrow) / 2 + stage.gap)
                          + Math.max(0, Math.abs(off) - 1) * (stage.narrow + stage.gap))
                    transform: Matrix4x4 {
                        matrix: Qt.matrix4x4(1, -stage.slant, 0, stage.slant * card.height / 2,
                                             0, 1, 0, 0,  0, 0, 1, 0,  0, 0, 0, 1)
                    }

                    // The colorscheme's background, with a bar for each of its seven colors.
                    Rectangle {
                        anchors.fill: parent
                        antialiasing: true
                        color: card.palette?.bg ?? root.bg

                        Row {
                            id: bars
                            readonly property real pad: 36 * card.size
                            anchors { fill: parent; leftMargin: pad; rightMargin: pad; topMargin: pad; bottomMargin: pad }
                            spacing: 12 * card.size

                            Repeater {
                                model: 7
                                Rectangle {
                                    id: bar
                                    required property int index
                                    width: (bars.width - 6 * bars.spacing) / 7
                                    height: bars.height
                                    antialiasing: true
                                    color: card.palette?.colors[bar.index] ?? "transparent"
                                }
                            }
                        }
                        Rectangle {
                            anchors.fill: parent
                            antialiasing: true
                            color: root.bg
                            opacity: hover.containsMouse ? 0.1 * card.near : 0.3 * card.near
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
                        onClicked: card.current ? root.apply() : root.go(card.theme)
                    }
                }
            }

            Column {
                anchors.horizontalCenter: parent.horizontalCenter
                y: (stage.height + stage.tall) / 2 + 28
                spacing: 6
                Text {
                    anchors.horizontalCenter: parent.horizontalCenter
                    text: root.themes.length ? root.themes[root.selected].name : "No nvim templates found"
                    color: root.fg
                    font { family: "JetBrainsMono Nerd Font"; pixelSize: 20; bold: true }
                }
                Text {
                    anchors.horizontalCenter: parent.horizontalCenter
                    visible: root.themes.length > 0
                    text: (root.selected + 1) + " / " + root.themes.length
                    color: root.accent
                    font { family: "JetBrainsMono Nerd Font"; pixelSize: 14 }
                }
            }
        }
    }
}
