//@ pragma UseQApplication
pragma ComponentBehavior: Bound
import QtQuick
import Quickshell
import Quickshell.Hyprland
import Quickshell.Io
import Quickshell.Wayland

// The icon theme comes from QS_ICON_THEME, which ~/.local/bin/dock sets from config.json.
ShellRoot {
    id: root

    property color bg: "#14141c"
    property color fg: "#e8e8f0"
    property color accent: "#8aadf4"
    property int radius: 12
    property bool peeking: false

    FileView {
        path: Quickshell.shellPath("config.json")
        blockLoading: true
        watchChanges: true
        onFileChanged: reload()
        JsonAdapter {
            id: cfg
            property string iconTheme: "candy-icons"
            property int iconSize: 48
            property string position: "bottom"
            property bool autoHide: true
            property real zoom: 1.25
            property int spacing: 10
            property int margin: 8
            property real opacity: 0.85
            property bool showRunning: true
            property bool labels: true
            property list<string> monitors: []
            property list<string> pinned: []
        }
    }

    // Theme colours, from the same helper as the volume/clock overlays. Theme scripts write
    // several files in turn, so wait a moment before reading.
    Process {
        id: colors
        running: true
        command: [Quickshell.env("HOME") + "/.local/bin/volume-osd-colors"]
        stdout: StdioCollector {
            onStreamFinished: {
                var c = text.trim().split(/\s+/);
                if (c.length < 4)
                    return;
                root.bg = c[0];
                root.fg = c[1];
                root.accent = c[2];
                root.radius = parseInt(c[3]) || 0;
            }
        }
    }
    Timer { id: recolor; interval: 1000; onTriggered: colors.running = true }
    FileView {
        path: Quickshell.env("HOME") + "/.local/state/current-theme"
        watchChanges: true
        printErrors: false
        onFileChanged: { reload(); recolor.restart(); }
    }
    FileView {
        path: Quickshell.env("HOME") + "/.config/kitty/kitty.conf"
        watchChanges: true
        printErrors: false
        onFileChanged: { reload(); recolor.restart(); }
    }

    // `dock peek`: slide out for a moment without the mouse.
    IpcHandler {
        target: "dock"
        function peek(): void { root.peeking = true; peekTimer.restart(); }
    }
    Timer { id: peekTimer; interval: 3000; onTriggered: root.peeking = false }

    // Pinned apps first, then a divider and whatever else is open. One entry per app.
    readonly property var apps: {
        DesktopEntries.applications.values;   // re-evaluate once desktop files are loaded
        var out = [], byId = {};
        for (var i = 0; i < cfg.pinned.length; i++) {
            var e = DesktopEntries.byId(cfg.pinned[i]);
            if (e && !byId[e.id]) {
                byId[e.id] = { id: e.id, entry: e, windows: [], divider: false };
                out.push(byId[e.id]);
            }
        }
        var pins = out.length;
        var tops = ToplevelManager.toplevels.values;
        for (var j = 0; j < tops.length; j++) {
            var t = tops[j];
            if (!t.appId)
                continue;
            var d = DesktopEntries.heuristicLookup(t.appId);
            var id = d ? d.id : t.appId;
            if (!byId[id]) {
                if (!cfg.showRunning)
                    continue;
                byId[id] = { id: id, entry: d, windows: [], divider: pins > 0 && out.length === pins };
                out.push(byId[id]);
            }
            byId[id].windows.push(t);
        }
        return out;
    }

    function launch(entry) {
        if (!entry)
            return;
        if (entry.runInTerminal)
            Quickshell.execDetached(["kitty", "-e"].concat(entry.command));
        else
            entry.execute();
    }

    // Focus the app; when it already has focus, step to its next window.
    function activate(app) {
        var w = app.windows;
        if (w.length === 0)
            return launch(app.entry);
        var cur = -1;
        for (var i = 0; i < w.length; i++)
            if (w[i].activated)
                cur = i;
        focusWindow(w[(cur + 1) % w.length]);
    }

    // Hyprland ignores a plain activate() unless misc:focus_on_activate is set, so ask it directly.
    function focusWindow(t) {
        var h = t.HyprlandToplevel, a = h ? h.address : "";
        if (!a)
            return t.activate();
        a = "address:" + (a.indexOf("0x") === 0 ? a : "0x" + a);
        Hyprland.dispatch(Hyprland.usingLua ? 'hl.dsp.focus({ window = "' + a + '" })' : "focuswindow " + a);
    }

    function iconFor(app) {
        var names = [app.entry ? app.entry.icon : "", app.id, app.id.toLowerCase()];
        for (var i = 0; i < names.length; i++) {
            if (!names[i])
                continue;
            if (names[i][0] === "/")
                return "file://" + names[i];
            var p = Quickshell.iconPath(names[i], true);
            if (p)
                return p;
        }
        return Quickshell.iconPath("application-x-executable", true);
    }

    Variants {
        model: Quickshell.screens.filter(s => cfg.monitors.length === 0 || cfg.monitors.indexOf(s.name) >= 0)

        PanelWindow {
            id: win
            required property var modelData

            readonly property bool left: cfg.position === "left"
            readonly property bool right: cfg.position === "right"
            readonly property bool vertical: left || right
            readonly property int pad: 10
            readonly property int thick: cfg.iconSize + 2 * pad + 4        // the bar, across
            readonly property int depth: thick + cfg.margin                // bar plus gap to the edge
            readonly property int extra: Math.ceil(cfg.iconSize * Math.max(0, cfg.zoom - 1)) + (vertical ? 200 : 36)
            readonly property int along: vertical ? bar.height : bar.width
            readonly property bool shown: !cfg.autoHide || hover.hovered || linger.running || root.peeking

            screen: modelData
            visible: root.apps.length > 0
            color: "transparent"
            anchors { bottom: !win.vertical; left: win.left; right: win.right }
            implicitWidth: vertical ? depth + extra : along + 220
            implicitHeight: vertical ? along + 60 : depth + extra
            exclusionMode: cfg.autoHide ? ExclusionMode.Ignore : ExclusionMode.Normal
            exclusiveZone: cfg.autoHide ? 0 : depth
            WlrLayershell.layer: WlrLayer.Top
            WlrLayershell.namespace: "dock"
            WlrLayershell.keyboardFocus: WlrKeyboardFocus.None
            // Hidden, only a thin strip at the screen edge reacts; everything else is click-through.
            mask: Region { item: win.shown ? zone : strip }

            Item {
                id: zone
                width: win.vertical ? win.depth : win.along
                height: win.vertical ? win.along : win.depth
                x: win.left ? 0 : (win.right ? win.width - width : (win.width - width) / 2)
                y: win.vertical ? (win.height - height) / 2 : win.height - height
            }
            Item {
                id: strip
                width: win.vertical ? 3 : win.along
                height: win.vertical ? win.along : 3
                x: win.left ? 0 : (win.right ? win.width - width : (win.width - width) / 2)
                y: win.vertical ? (win.height - height) / 2 : win.height - height
            }

            Item {
                anchors.fill: parent
                HoverHandler {
                    id: hover
                    onHoveredChanged: if (!hovered) linger.restart()
                }
                Timer { id: linger; interval: 350 }

                Rectangle {
                    id: bar
                    readonly property real away: win.shown ? 0 : win.depth + 4
                    property real slide: away
                    Behavior on slide { NumberAnimation { duration: 180; easing.type: Easing.OutCubic } }

                    width: win.vertical ? win.thick : icons.width + 2 * win.pad
                    height: win.vertical ? icons.height + 2 * win.pad : win.thick
                    x: win.left ? cfg.margin - slide
                        : (win.right ? win.width - width - cfg.margin + slide : (win.width - width) / 2)
                    y: win.vertical ? (win.height - height) / 2 : win.height - height - cfg.margin + slide
                    radius: root.radius
                    color: Qt.rgba(root.bg.r, root.bg.g, root.bg.b, cfg.opacity)
                    border.width: 1
                    border.color: Qt.rgba(root.accent.r, root.accent.g, root.accent.b, 0.5)

                    Grid {
                        id: icons
                        x: win.pad
                        y: win.pad
                        columns: win.vertical ? 1 : Math.max(1, root.apps.length)
                        spacing: cfg.spacing

                        Repeater {
                            model: root.apps

                            Item {
                                id: slot
                                required property var modelData
                                readonly property int lead: modelData.divider ? cfg.spacing + 1 : 0
                                readonly property bool active: modelData.windows.some(w => w.activated)
                                // Addresses arrive a moment after first use: ask now, so the first click has them.
                                readonly property var addresses: modelData.windows.map(w => w.HyprlandToplevel ? w.HyprlandToplevel.address : "")

                                width: cfg.iconSize + (win.vertical ? 4 : lead)
                                height: cfg.iconSize + (win.vertical ? lead : 4)

                                Rectangle {   // divider between pinned and other open apps
                                    visible: slot.lead > 0
                                    width: win.vertical ? cfg.iconSize : 1
                                    height: win.vertical ? 1 : cfg.iconSize
                                    color: Qt.rgba(root.fg.r, root.fg.g, root.fg.b, 0.25)
                                }

                                Item {
                                    id: cell
                                    x: win.vertical ? (win.left ? 4 : 0) : slot.lead
                                    y: win.vertical ? slot.lead : 0
                                    width: cfg.iconSize
                                    height: cfg.iconSize

                                    Image {
                                        anchors.fill: parent
                                        source: root.iconFor(slot.modelData)
                                        // Rendered at the zoomed size, so hovering stays sharp.
                                        sourceSize: Qt.size(Math.ceil(cfg.iconSize * Math.max(1, cfg.zoom)),
                                                            Math.ceil(cfg.iconSize * Math.max(1, cfg.zoom)))
                                        smooth: true
                                        mipmap: true
                                        scale: mouse.containsMouse ? cfg.zoom : 1
                                        transformOrigin: win.left ? Item.Left : (win.right ? Item.Right : Item.Bottom)
                                        Behavior on scale { NumberAnimation { duration: 110; easing.type: Easing.OutQuad } }
                                    }
                                    MouseArea {
                                        id: mouse
                                        anchors.fill: parent
                                        anchors.margins: -cfg.spacing / 2
                                        hoverEnabled: true
                                        cursorShape: Qt.PointingHandCursor
                                        acceptedButtons: Qt.LeftButton | Qt.MiddleButton
                                        onClicked: e => e.button === Qt.MiddleButton
                                            ? root.launch(slot.modelData.entry) : root.activate(slot.modelData)
                                    }
                                }

                                // One mark per open window (up to three), longer when focused.
                                Grid {
                                    columns: win.vertical ? 1 : 3
                                    spacing: 3
                                    x: win.vertical ? (win.left ? -4 : slot.width + 1) : cell.x + (cell.width - width) / 2
                                    y: win.vertical ? cell.y + (cell.height - height) / 2 : slot.height + 1
                                    Repeater {
                                        model: Math.min(3, slot.modelData.windows.length)
                                        Rectangle {
                                            readonly property int len: slot.active ? 8 : 4
                                            width: win.vertical ? 4 : len
                                            height: win.vertical ? len : 4
                                            radius: 2
                                            color: slot.active ? root.accent : root.fg
                                            opacity: slot.active ? 1 : 0.6
                                        }
                                    }
                                }

                                Rectangle {   // name label
                                    visible: cfg.labels && mouse.containsMouse && win.shown
                                    readonly property int off: Math.ceil(cfg.iconSize * (cfg.zoom - 1)) + 14
                                    width: name.width + 16
                                    height: name.height + 8
                                    x: win.left ? cell.x + cell.width + off
                                        : (win.right ? cell.x - width - off : cell.x + (cell.width - width) / 2)
                                    y: win.vertical ? cell.y + (cell.height - height) / 2 : cell.y - height - off + 8
                                    radius: Math.min(root.radius, 6)
                                    color: root.bg
                                    border.width: 1
                                    border.color: root.accent
                                    Text {
                                        id: name
                                        anchors.centerIn: parent
                                        width: Math.min(implicitWidth, 160)
                                        elide: Text.ElideRight
                                        text: slot.modelData.entry ? slot.modelData.entry.name : slot.modelData.id
                                        color: root.fg
                                        font.family: "JetBrainsMono Nerd Font"
                                        font.pixelSize: 13
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
