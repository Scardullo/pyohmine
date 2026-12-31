Desktop dock for Quickshell. Settings: SUPER + I (dock-menu), or edit config.json and save (applies live;
iconTheme needs `dock restart`, which the menu does for you).

Left click   launch, or focus the app (click again to cycle through its windows)
Middle click open a new window

Theme scripts end with `~/.local/bin/dock match-rofi`, which sets iconTheme to the one in that theme's SUPER + D rofi file.

pinned holds desktop file names without .desktop. monitors: [] means all, or e.g. ["DP-1"].
Undo everything: ~/.local/share/dock-backup/undo.sh
