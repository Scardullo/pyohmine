//@ pragma UseQApplication
pragma ComponentBehavior: Bound
import QtQuick
import Quickshell
import Quickshell.Io
import Quickshell.Wayland

ShellRoot {
    id: root

    property color accent: "#8aadf4"
    property var bands: []
    property bool silent: true
    property string lastFrame: ""

    readonly property color tint: /^#[0-9a-fA-F]{6}$/.test(cfg.color) ? cfg.color : accent
    // Ryoku's gentle dark-to-light walk around one colour, bass to treble.
    readonly property var ramp: {
        var out = [];
        for (var i = 0; i < 8; i++) {
            var f = 1 + (i / 7 - 0.5) * 0.36;
            out.push(f >= 1 ? Qt.lighter(tint, f) : Qt.darker(tint, 1 / f));
        }
        return out;
    }

    FileView {
        path: Quickshell.shellPath("config.json")
        blockLoading: true
        watchChanges: true
        onFileChanged: reload()
        JsonAdapter {
            id: cfg
            property string style: "bars"
            property string shape: "rounded"
            property real height: 0.3
            property real width: 1.0
            property real x: 0
            property real y: 0
            property real tiltX: 0
            property real tiltY: 0
            property real angle: 0
            property int bars: 64
            property real thickness: 0.58
            property real glow: 0.6
            property real gain: 1.0
            property real smoothing: 0.5
            property bool mirror: false
            property bool peaks: false
            property real reflection: 0.1
            property bool idleWave: true
            property real opacity: 0.85
            property real spin: 0
            property string color: ""
            property bool overlay: false
            property int fps: 60
            property list<string> monitors: []
        }
    }

    // Theme colours: same helper the volume/clock overlays use. The theme scripts
    // write several files in turn, so wait for them to finish before reading.
    Process {
        id: colors
        running: true
        command: [Quickshell.env("HOME") + "/.local/bin/volume-osd-colors"]
        stdout: StdioCollector {
            onStreamFinished: {
                var c = text.trim().split(/\s+/)[2];
                if (/^#[0-9a-fA-F]{6}$/.test(c))
                    root.accent = c;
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

    // One cava feeds every monitor. Its config goes in on stdin, so ~/.config/cava is untouched.
    readonly property int cavaBars: Math.max(4, Math.min(128, cfg.bars))
    readonly property int cavaFps: Math.max(10, Math.min(60, cfg.fps))
    readonly property string cavaConfig: "[general]\nframerate=" + cavaFps + "\nbars=" + cavaBars
        + "\nautosens=1\nsleep_timer=5\n[input]\nmethod=pipewire\nsource=auto\n"
        + "[output]\nmethod=raw\nraw_target=/dev/stdout\ndata_format=ascii\nascii_max_range=1000\n"
        + "channels=mono\nmono_option=average\n[smoothing]\nnoise_reduction=25\n"
    onCavaConfigChanged: if (cava.running) cava.running = false

    Process {
        id: cava
        running: true
        command: ["sh", "-c", "printf %s \"$1\" | exec cava -p /dev/stdin", "sh", root.cavaConfig]
        stdout: SplitParser {
            onRead: line => root.frame(line)
        }
        onExited: { root.bands = []; root.silent = true; restart.restart(); }
    }
    Timer { id: restart; interval: 1500; onTriggered: cava.running = true }
    Timer { id: quiet; interval: 1000; onTriggered: { root.silent = true; root.bands = []; } }

    function frame(line) {
        // Live sound never repeats a frame exactly: a repeat is silence or a paused stream.
        if (line === lastFrame)
            return;
        lastFrame = line;
        var parts = line.split(";"), out = [], sum = 0;
        for (var i = 0; i < cavaBars; i++) {
            var v = (parseInt(parts[i]) || 0) / 1000;
            out.push(v);
            sum += v;
        }
        bands = out;
        if (sum > 0) {
            silent = false;
            quiet.restart();
        }
    }

    Motion {
        id: motion
        cfg: cfg
        source: root.bands
        silent: root.silent
    }

    Variants {
        model: Quickshell.screens.filter(s => cfg.monitors.length === 0 || cfg.monitors.indexOf(s.name) >= 0)

        PanelWindow {
            id: win
            required property var modelData
            // Anything moved, turned or leaning may leave the bottom strip.
            readonly property bool full: motion.polar || cfg.style === "frame"
                || cfg.y !== 0 || cfg.angle !== 0 || cfg.tiltX !== 0 || cfg.tiltY !== 0
            readonly property real boxW: motion.polar ? 0.5 : Math.max(0.1, Math.min(1, cfg.width))
            readonly property real boxH: motion.polar ? Math.min(1, cfg.height * 2)
                                                      : Math.min(1, boxPx / height)
            readonly property real boxPx: Math.max(24, cfg.height * modelData.height)
            readonly property real headroom: 60   // room for the glow above the box

            screen: modelData
            color: "transparent"
            anchors { left: true; right: true; bottom: true }
            implicitHeight: full ? modelData.height : Math.ceil(boxPx + headroom)
            exclusionMode: ExclusionMode.Ignore
            WlrLayershell.layer: cfg.overlay ? WlrLayer.Top : WlrLayer.Bottom
            WlrLayershell.namespace: "visualizer"
            WlrLayershell.keyboardFocus: WlrKeyboardFocus.None
            mask: Region {}   // clicks pass straight through

            SpectrumField {
                anchors.fill: parent
                opacity: cfg.opacity
                levels: motion.levels
                peaks: motion.peaks
                energy: motion.energy
                fade: motion.fade
                phase: motion.phase
                spin: motion.spinDeg
                ramp: root.ramp
                style: cfg.style
                shape: cfg.shape
                thickness: cfg.thickness
                glow: cfg.glow
                peakCaps: cfg.peaks && ["bars", "segments", "frame"].indexOf(cfg.style) >= 0
                reflection: cfg.reflection
                grow: cfg.style === "curtain" ? "down" : "up"
                boxW: win.boxW
                boxH: win.boxH
                boxX: (1 - win.boxW) / 2 + cfg.x
                boxY: (motion.polar ? (1 - win.boxH) / 2 : 1 - win.boxH) - cfg.y
                angle: cfg.angle
                tiltX: Math.max(-70, Math.min(70, cfg.tiltX))
                tiltY: Math.max(-70, Math.min(70, cfg.tiltY))
            }
        }
    }
}
