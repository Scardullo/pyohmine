#!/usr/bin/env bash

cat <<EOF | rofi -dmenu -i -p "Hyprland Keybinds" \
-theme ~/.config/rofi/themes/hacker_crt.rasi \
-theme-str 'window { width: 500px; }'
SUPER + ENTER   Terminal
SUPER + D       Rofi Launcher
ALT + SPACE     Starship Theme Switcher
SUPER + O       Theme Switcher
SUPER + SPACE   Wallpaper Switcher
SUPER + U       Claude Usage
SUPER + T       Date & Time
SUPER + X       Power Off / Reboot
SUPER + A       Visualizer Settings
SUPER + I       Dock Settings
SUPER + E       Thunar
SUPER + B       Firefox
SUPER + C       VS Code
SUPER + F       Fullscreen
SUPER + Q       Kill Window
SUPER + 1-0     Switch Workspace
SUPER + PG_UP   Previous Workspace
SUPER + PG_DOWN Next Workspace
SUPER + SHIFT + 1-0 Move Window To Workspace
SUPER + V       Toggle Floating
SUPER + S       Toggle Scratchpad
SUPER + PRINT   Screenshot Monitor
EOF
