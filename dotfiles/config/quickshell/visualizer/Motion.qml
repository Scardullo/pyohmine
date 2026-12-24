import QtQuick
import "lib/spectrum.js" as SpectrumMath

// Eases raw cava bands into levels. Trimmed from Ryoku's Motion.qml (GPL-3.0).
// The timer stops once silence has settled, so an idle desktop costs nothing.
Item {
    id: motion

    required property var cfg
    property var source: []
    property bool silent: true

    readonly property bool polar: ["radial", "orb", "spiral", "petals"].indexOf(cfg.style) >= 0
    readonly property int bands: Math.max(4, Math.min(128, cfg.bars))
    readonly property bool wantPeaks: cfg.peaks || cfg.style === "sparks"

    property var levels: []
    property var peaks: []
    property real energy: 0
    property real activity: 0
    property real phase: 0
    property real idlePhase: 0
    property real spinDeg: 0
    property bool settled: false
    readonly property real fade: cfg.idleWave ? 1
        : Math.max(0, Math.min(1, (activity - 0.02) / 0.25))

    onSilentChanged: settled = false
    onBandsChanged: { levels = []; peaks = []; settled = false; }
    Connections {
        target: motion.cfg
        function onIdleWaveChanged() { motion.settled = false; }
        function onMirrorChanged() { motion.settled = false; }
    }

    Timer {
        id: ticker
        property real last: 0
        interval: Math.round(1000 / Math.max(10, Math.min(60, motion.cfg.fps)))
        repeat: true
        running: !motion.silent || !motion.settled
        onRunningChanged: last = 0
        onTriggered: {
            var now = Date.now();
            var dt = last > 0 ? (now - last) / 1000 : interval / 1000;
            last = now;
            motion.tick(Math.min(0.05, dt));
        }
    }

    function tick(dt) {
        var goal = silent ? 0 : 1;
        activity += (goal - activity) * (1 - Math.exp(-dt / (goal > activity ? 0.05 : 1.1)));
        phase += dt;
        if (!silent) {
            idlePhase += dt * Math.PI / 3;
            spinDeg = (spinDeg + dt * cfg.spin) % 360;
        }

        var n = bands, fold = cfg.mirror && !polar;
        var idle = cfg.idleWave ? 1 - activity : 0;
        var decay = 0.06 + 0.20 * cfg.smoothing;
        var attack = 0.035 + 0.02 * cfg.smoothing;
        var prev = levels, src = source, oldPeaks = peaks;
        var out = new Array(n), pk = new Array(n), mx = 0, delta = 0;
        for (var i = 0; i < n; i++) {
            var s = SpectrumMath.srcIndex(i, n, fold);
            var raw = s < src.length ? Math.min(1, Math.pow(src[s], 0.72) * cfg.gain) : 0;
            var rest = 0.012 + 0.02 * (0.5 + 0.5 * Math.sin(s * 0.4 + idlePhase));
            var target = activity * raw + idle * rest;
            out[i] = SpectrumMath.ease(i < prev.length ? prev[i] : 0, target, dt, attack, decay);
            delta = Math.max(delta, Math.abs(out[i] - target));
            mx = Math.max(mx, out[i]);
            pk[i] = Math.max(out[i], (i < oldPeaks.length ? oldPeaks[i] : 0) - dt * 0.5);
        }
        levels = out;
        energy = mx;
        peaks = wantPeaks ? pk : [];
        if (silent && activity < 0.003 && delta < 0.0005)
            settled = true;
    }
}
