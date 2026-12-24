Standalone port of the Ryoku desktop visualizer (https://github.com/ryoku-dev/ryoku, commit e5fd360, GPL-3.0).
SpectrumField.qml, lib/ and shaders/ are Ryoku's, unmodified. Motion.qml is trimmed from Ryoku's; shell.qml is new.

Use the menu (SUPER + A, visualizer-menu), or edit config.json and save; changes apply live.
  style       bars split dots segments wave ribbon curtain helix sparks frame radial orb spiral petals
  shape       rounded or square bar ends
  height      fraction of the screen the spectrum covers (round styles: their size)
  width       0.1-1         x, y  shift right / up, as a fraction of the screen
  tiltX       lean back or forward, -70 to 70      tiltY  lean to a side, -70 to 70
  angle       rotate, degrees
  bars        16-128        thickness  0-1 bar width      glow   0-1
  gain        loudness multiplier      smoothing  0-1      mirror  bass in the middle
  peaks       falling peak caps        reflection 0-1      idleWave  faint resting line in silence
  opacity     0-1           spin       degrees/second, round styles only
  color       "" follows the current theme, or "#rrggbb"
  overlay     true draws over windows  fps  up to 60
  monitors    [] means all, or e.g. ["DP-1"]

Undo everything: ~/.local/share/visualizer-backup/undo.sh
