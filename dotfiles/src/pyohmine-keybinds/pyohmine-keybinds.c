/* Keybind cheatsheet: every keybind on one card, in the style of pyohmine-welcome (same card,
 * mascot and colors; keep the two in step).
 *
 * SUPER+/ runs it; running it again while it is open closes it. Also closes with its
 * button, or Escape / Enter when it has the keyboard.
 *
 * It sits on the "top" layer: above windows, but below rofi and the main menu, so the keybinds can be
 * tried while it is open.
 *
 * The list is written by hand in build_card(): update it when a bind in hypr/<theme>.lua changes.
 *
 * Colors come from ~/.local/bin/volume-osd-colors (the active theme's palette) and follow theme
 * changes while it is open.
 *
 * Build: gcc -O2 pyohmine-keybinds.c -o ~/.local/bin/pyohmine-keybinds -lm \
 *            $(pkg-config --cflags --libs gtk-layer-shell-0 gtk+-3.0)
 */
#include <gtk/gtk.h>
#include <gtk-layer-shell.h>
#include <sys/file.h>
#include <fcntl.h>
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define FONT     "JetBrainsMono Nerd Font"
#define MASCOT   "Pictures/fastfetch_pics/animegirl.png"   /* under $HOME */
#define MASCOT_H 210    /* px; the card's header leaves room for it */
#define DISC_R   82     /* accent disc behind her, so her dark clothes show on dark themes */
#define LEAN_X   36     /* how far she leans out of the card */
#define LEAN_Y   44

static GtkWidget *win;
static GtkCssProvider *css;
static GdkPixbuf *mascot;
static guint reload_id;

static void load_theme(void) {
    g_autofree char *cmd = g_build_filename(g_get_home_dir(), ".local/bin/volume-osd-colors", NULL);
    g_autofree char *out = NULL;
    char bg[32] = "#14141c", fg[32] = "#e8e8f0", acc[32] = "#8aadf4";
    int r = 12;
    if (g_spawn_command_line_sync(cmd, &out, NULL, NULL, NULL) && out)
        sscanf(out, "%31s %31s %31s %d", bg, fg, acc, &r);
    /* Square corners when hyprland rounding is 0, as in the other widgets. */
    g_autofree char *style = g_strdup_printf(
        "@define-color bg %s; @define-color fg %s; @define-color acc %s;"
        "window { background: transparent; }"
        "#card { background: @bg; border: 2px solid @acc; border-radius: %dpx; padding: 22px 30px 24px 30px; }"
        "#mascot { color: @acc; }"
        "label { color: @fg; font: 14px \"" FONT "\"; }"
        "#title { color: @acc; font: bold 30px \"" FONT "\"; }"
        "#heading { color: @acc; font: bold 16px \"" FONT "\"; }"
        "#key { color: @acc; background: alpha(@acc, 0.16); border-radius: %dpx; padding: 3px 9px;"
        "       font: bold 13px \"" FONT "\"; }"
        "#hint { color: alpha(@fg, 0.7); font: 12px \"" FONT "\"; }"
        "button { background: transparent; border: 2px solid @acc; border-radius: %dpx; box-shadow: none;"
        "         text-shadow: none; outline: none; padding: 7px 26px; }"
        "button label { color: @acc; font: bold 15px \"" FONT "\"; }"
        "button:hover, button:focus { background: @acc; }"
        "button:hover label, button:focus label { color: @bg; }",
        bg, fg, acc, r > 0 ? 14 : 0, r > 0 ? 6 : 0, r > 0 ? 10 : 0);
    gtk_css_provider_load_from_data(css, style, -1, NULL);
}

static gboolean reload(gpointer data) {
    reload_id = 0;
    load_theme();
    return G_SOURCE_REMOVE;
}

/* Theme scripts copy several files; wait for the last one. */
static void on_theme_file(GFileMonitor *m, GFile *f, GFile *o, GFileMonitorEvent ev, gpointer data) {
    if (reload_id) g_source_remove(reload_id);
    reload_id = g_timeout_add(300, reload, NULL);
}

static void watch(const char *path) {
    g_autofree char *full = g_build_filename(g_get_home_dir(), path, NULL);
    g_autoptr(GFile) f = g_file_new_for_path(full);
    GFileMonitor *m = g_file_monitor_file(f, G_FILE_MONITOR_NONE, NULL, NULL);   /* kept until exit */
    if (m) g_signal_connect(m, "changed", G_CALLBACK(on_theme_file), NULL);
}

static gboolean on_key(GtkWidget *w, GdkEventKey *e, gpointer data) {
    if (e->keyval != GDK_KEY_Escape) return FALSE;
    gtk_main_quit();
    return TRUE;
}

static gboolean draw_mascot(GtkWidget *w, cairo_t *cr, gpointer data) {
    int ww = gtk_widget_get_allocated_width(w), h = gtk_widget_get_allocated_height(w);
    int s = gtk_widget_get_scale_factor(w);
    GdkRGBA c;
    GtkStyleContext *sc = gtk_widget_get_style_context(w);
    gtk_style_context_get_color(sc, gtk_style_context_get_state(sc), &c);
    gdk_cairo_set_source_rgba(cr, &c);
    cairo_arc(cr, ww / 2.0, h - DISC_R - 4, DISC_R, 0, 2 * M_PI);
    cairo_fill(cr);
    double k = (double)h / gdk_pixbuf_get_height(mascot);
    g_autoptr(GdkPixbuf) p = gdk_pixbuf_scale_simple(mascot, lround(gdk_pixbuf_get_width(mascot) * k * s),
                                                     h * s, GDK_INTERP_HYPER);
    cairo_scale(cr, 1.0 / s, 1.0 / s);
    gdk_cairo_set_source_pixbuf(cr, p, (ww * s - gdk_pixbuf_get_width(p)) / 2.0, 0);
    cairo_paint(cr);
    return FALSE;
}

static GtkWidget *text(const char *markup, const char *name) {
    GtkWidget *l = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(l), markup);
    gtk_label_set_xalign(GTK_LABEL(l), 0);
    if (name) gtk_widget_set_name(l, name);
    return l;
}

static GtkWidget *column(void) { return gtk_box_new(GTK_ORIENTATION_VERTICAL, 9); }

static void add(GtkWidget *b, GtkWidget *w) { gtk_box_pack_start(GTK_BOX(b), w, FALSE, FALSE, 0); }

/* Rows of { key, what it does }, ending with a NULL key. */
static GtkWidget *keys(const char *rows[][2]) {
    GtkWidget *g = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(g), 7);
    gtk_grid_set_column_spacing(GTK_GRID(g), 14);
    for (int i = 0; rows[i][0]; i++) {
        GtkWidget *k = text(rows[i][0], "key");
        gtk_widget_set_halign(k, GTK_ALIGN_START);
        gtk_grid_attach(GTK_GRID(g), k, 0, i, 1, 1);
        gtk_grid_attach(GTK_GRID(g), text(rows[i][1], NULL), 1, i, 1, 1);
    }
    return g;
}

static void section(GtkWidget *col, const char *heading, const char *rows[][2]) {
    GtkWidget *h = text(heading, "heading");
    GList *kids = gtk_container_get_children(GTK_CONTAINER(col));
    if (kids) gtk_widget_set_margin_top(h, 12);
    g_list_free(kids);
    add(col, h);
    add(col, keys(rows));
}

static GtkWidget *build_card(void) {
    static const char *menus[][2] = {
        { "SUPER + X",     "Main menu" },
        { "SUPER + D",     "App launcher" },
        { "SUPER + O",     "Themes (<b>p10k</b>)" },
        { "ALT + SPACE",   "Themes (<b>starship</b>)" },
        { "SUPER + SPACE", "Wallpapers" },
        { "SUPER + N",     "Nvim themes" },
        { "SUPER + T",     "Date &amp; time" },
        { "SUPER + U",     "Claude usage" },
        { "SUPER + A",     "Visualizer settings" },
        { "SUPER + I",     "Dock settings" },
        { "SUPER + /",     "Keybind list" },
        { NULL, NULL } };
    static const char *apps[][2] = {
        { "SUPER + ENTER", "Terminal" },
        { "SUPER + E",     "Files" },
        { "SUPER + B",     "Firefox" },
        { "SUPER + C",     "VS Code" },
        { NULL, NULL } };
    static const char *windows[][2] = {
        { "SUPER + Q",             "Close window" },
        { "SUPER + F",             "Fullscreen" },
        { "SUPER + V",             "Toggle floating" },
        { "SUPER + P",             "Toggle pseudotile" },
        { "SUPER + J",             "Toggle split direction" },
        { "SUPER + ARROWS",        "Move focus" },
        { "SUPER + SHIFT + ←",     "Move window left" },
        { "SUPER + SHIFT + →",     "Move window right" },
        { "SUPER + LEFT DRAG",     "Move window" },
        { "SUPER + RIGHT DRAG",    "Resize window" },
        { NULL, NULL } };
    static const char *system[][2] = {
        { "SUPER + PRINT", "Screenshot main monitor" },
        { "SUPER + M",     "Exit Hyprland" },
        { NULL, NULL } };
    static const char *spaces[][2] = {
        { "SUPER + 1-0",         "Go to workspace 1-10" },
        { "SUPER + SHIFT + 1-0", "Send window to 1-10" },
        { "SUPER + PAGE UP",     "Previous workspace" },
        { "SUPER + PAGE DOWN",   "Next workspace" },
        { "SUPER + SCROLL",      "Cycle open workspaces" },
        { "SUPER + S",           "Toggle scratchpad" },
        { "SUPER + SHIFT + S",   "Send window to scratchpad" },
        { NULL, NULL } };
    static const char *media[][2] = {
        { "VOLUME UP / DOWN",     "Volume" },
        { "MUTE / MIC MUTE",      "Mute sound / microphone" },
        { "PLAY / PAUSE",         "Play or pause" },
        { "NEXT / PREVIOUS",      "Change track" },
        { "BRIGHTNESS UP / DOWN", "Screen brightness" },
        { NULL, NULL } };

    GtkWidget *card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 20);
    gtk_widget_set_name(card, "card");

    GtkWidget *head = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_size_request(head, -1, MASCOT_H - LEAN_Y - 22);
    gtk_widget_set_margin_start(head, mascot ? 160 : 0);
    GtkWidget *title = text("Keybinds", "title");
    GtkWidget *intro = text("Every keybind in one place. Try them right now:\n"
                            "this stays open until you close it.", NULL);
    gtk_box_pack_start(GTK_BOX(head), title, TRUE, TRUE, 0);
    gtk_label_set_yalign(GTK_LABEL(title), 1);
    gtk_box_pack_start(GTK_BOX(head), intro, TRUE, TRUE, 0);
    gtk_label_set_yalign(GTK_LABEL(intro), 0);
    add(card, head);

    GtkWidget *cols = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 40);
    GtkWidget *left = column(), *mid = column(), *right = column();
    section(left, "Menus &amp; widgets", menus);
    section(left, "Apps", apps);
    section(mid, "Windows", windows);
    section(mid, "System", system);
    section(right, "Workspaces", spaces);
    section(right, "Media keys", media);
    add(cols, left);
    add(cols, mid);
    add(cols, right);
    add(card, cols);

    GtkWidget *foot = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_box_pack_start(GTK_BOX(foot), text("Open or close this: <b>SUPER + /</b>", "hint"),
                       TRUE, TRUE, 0);
    GtkWidget *b = gtk_button_new_with_label("Got it!");
    g_signal_connect(b, "clicked", G_CALLBACK(gtk_main_quit), NULL);
    gtk_box_pack_end(GTK_BOX(foot), b, FALSE, FALSE, 0);
    add(card, foot);
    return card;
}

int main(int argc, char **argv) {
    g_autofree char *lock = g_build_filename(g_get_user_runtime_dir(), "pyohmine-keybinds.lock", NULL);
    int lfd = open(lock, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (lfd < 0) return 1;
    if (flock(lfd, LOCK_EX | LOCK_NB) < 0) {   /* already open: close it */
        char pid[16] = "";
        if (read(lfd, pid, sizeof pid - 1) > 0 && atoi(pid) > 1) kill(atoi(pid), SIGTERM);
        return 0;
    }
    if (ftruncate(lfd, 0) == 0) dprintf(lfd, "%d\n", getpid());

    gtk_init(&argc, &argv);

    g_autofree char *img = g_build_filename(g_get_home_dir(), MASCOT, NULL);
    GdkPixbuf *full = gdk_pixbuf_new_from_file(img, NULL);   /* the card works without her */
    if (full) {   /* trim the empty sides: 327px of the 430px image, from x = 51 */
        int w = gdk_pixbuf_get_width(full), h = gdk_pixbuf_get_height(full);
        mascot = gdk_pixbuf_new_subpixbuf(full, w * 51 / 430, 0, w * 327 / 430, h);
    }

    win = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_layer_init_for_window(GTK_WINDOW(win));   /* no anchors: centered */
    gtk_layer_set_namespace(GTK_WINDOW(win), "pyohmine-keybinds");
    gtk_layer_set_layer(GTK_WINDOW(win), GTK_LAYER_SHELL_LAYER_TOP);
    gtk_layer_set_keyboard_mode(GTK_WINDOW(win), GTK_LAYER_SHELL_KEYBOARD_MODE_ON_DEMAND);
    gtk_widget_set_app_paintable(win, TRUE);
    GdkVisual *rgba = gdk_screen_get_rgba_visual(gtk_widget_get_screen(win));
    if (rgba) gtk_widget_set_visual(win, rgba);
    g_signal_connect(win, "key-press-event", G_CALLBACK(on_key), NULL);
    g_signal_connect(win, "destroy", G_CALLBACK(gtk_main_quit), NULL);

    css = gtk_css_provider_new();
    gtk_style_context_add_provider_for_screen(gdk_screen_get_default(), GTK_STYLE_PROVIDER(css),
                                              GTK_STYLE_PROVIDER_PRIORITY_USER);
    load_theme();
    watch(".config/kitty/kitty.conf");
    watch(".config/hypr/hyprland.lua");

    GtkWidget *over = gtk_overlay_new(), *card = build_card();
    if (mascot) {
        gtk_widget_set_margin_start(card, LEAN_X);
        gtk_widget_set_margin_top(card, LEAN_Y);
        GtkWidget *girl = gtk_drawing_area_new();
        gtk_widget_set_name(girl, "mascot");
        gtk_widget_set_size_request(girl, 2 * DISC_R + 8, MASCOT_H);
        gtk_widget_set_halign(girl, GTK_ALIGN_START);
        gtk_widget_set_valign(girl, GTK_ALIGN_START);
        g_signal_connect(girl, "draw", G_CALLBACK(draw_mascot), NULL);
        gtk_overlay_add_overlay(GTK_OVERLAY(over), girl);
    }
    gtk_container_add(GTK_CONTAINER(over), card);
    gtk_container_add(GTK_CONTAINER(win), over);
    gtk_widget_show_all(win);
    gtk_main();
    return 0;
}
