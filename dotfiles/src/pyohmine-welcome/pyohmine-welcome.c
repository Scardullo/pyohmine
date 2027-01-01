/* "Welcome to pyohmine!": a greeter for new installs. A card in the center of the screen, with the
 * animegirl mascot leaning out of its top left corner, that explains the main menu, the widgets,
 * the p10k and starship theme switchers and `p10k configure`.
 *
 * hypr/autostart runs it with --first-run at every login: that shows it until it has been closed
 * once (recorded in ~/.local/state/pyohmine-welcomed), then does nothing. Without arguments it
 * always shows, so `pyohmine-welcome` in a terminal brings it back.
 *
 * It sits on the "top" layer: above windows, but below rofi and the main menu, so the keybinds can be
 * tried while it is open. Closes with its button, or Escape / Enter when it has the keyboard.
 *
 * Colors come from ~/.local/bin/volume-osd-colors (the active theme's palette) and follow theme
 * changes while it is open.
 *
 * Build: gcc -O2 pyohmine-welcome.c -o ~/.local/bin/pyohmine-welcome -lm \
 *            $(pkg-config --cflags --libs gtk-layer-shell-0 gtk+-3.0)
 */
#include <gtk/gtk.h>
#include <gtk-layer-shell.h>
#include <sys/file.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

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

static char *state_file(void) {
    return g_build_filename(g_get_home_dir(), ".local/state/pyohmine-welcomed", NULL);
}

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

static void dismiss(void) {
    g_autofree char *path = state_file(), *dir = g_path_get_dirname(path);
    g_autoptr(GError) err = NULL;
    g_mkdir_with_parents(dir, 0755);
    if (!g_file_set_contents(path, "", 0, &err)) g_printerr("pyohmine-welcome: %s\n", err->message);
    gtk_main_quit();
}

static gboolean on_key(GtkWidget *w, GdkEventKey *e, gpointer data) {
    if (e->keyval != GDK_KEY_Escape) return FALSE;
    dismiss();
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

static GtkWidget *build_card(void) {
    static const char *widgets[][2] = {
        { "SUPER + X",     "Main menu <b>(start here!)</b>" },
        { "SUPER + /",     "List of every keybind" },
        { "SUPER + D",     "Apps" },
        { "SUPER + ENTER", "Terminal" },
        { "SUPER + Q",     "Close window" },
        { "SUPER + SPACE", "Wallpapers" },
        { "SUPER + N",     "Nvim themes" },
        { "SUPER + T",     "Date &amp; time" },
        { "SUPER + U",     "Claude usage" },
        { "SUPER + A",     "Visualizer settings" },
        { "SUPER + I",     "Dock settings" },
        { NULL, NULL } };
    static const char *themes[][2] = {
        { "SUPER + O",   "Themes with a <b>p10k</b> prompt" },
        { "ALT + SPACE", "Themes with a <b>starship</b> prompt" },
        { NULL, NULL } };

    GtkWidget *card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 20);
    gtk_widget_set_name(card, "card");

    GtkWidget *head = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_size_request(head, -1, MASCOT_H - LEAN_Y - 22);
    gtk_widget_set_margin_start(head, mascot ? 160 : 0);
    GtkWidget *title = text("Welcome to pyohmine!", "title");
    GtkWidget *intro = text("Here's a quick tour to get you started. Try the keybinds right now:\n"
                            "this stays open until you close it.", NULL);
    gtk_box_pack_start(GTK_BOX(head), title, TRUE, TRUE, 0);
    gtk_label_set_yalign(GTK_LABEL(title), 1);
    gtk_box_pack_start(GTK_BOX(head), intro, TRUE, TRUE, 0);
    gtk_label_set_yalign(GTK_LABEL(intro), 0);
    add(card, head);

    GtkWidget *cols = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 40);
    GtkWidget *left = column(), *right = column();
    add(left, text("Menu &amp; widgets", "heading"));
    add(left, keys(widgets));
    add(left, text("The main menu, clock and Claude usage also open when\n"
                   "you hover the Arch logo, clock and Claude icon in the bar.", "hint"));

    add(right, text("Themes", "heading"));
    add(right, keys(themes));
    add(right, text("Both change the wallpaper, colors and bar. The difference\n"
                    "is the prompt in your terminal. Open a new terminal to see it.", "hint"));
    GtkWidget *p10k = text("Make the p10k prompt yours", "heading");
    gtk_widget_set_margin_top(p10k, 12);
    add(right, p10k);
    add(right, text("1. Pick a p10k theme with <b>SUPER + O</b>\n"
                    "2. Open a new terminal with <b>SUPER + ENTER</b>\n"
                    "3. Run this and answer the questions:", NULL));
    GtkWidget *cmd = text("p10k configure", "key");
    gtk_widget_set_halign(cmd, GTK_ALIGN_START);
    gtk_widget_set_margin_start(cmd, 26);
    add(right, cmd);
    add(right, text("Say yes to overwriting ~/.p10k.zsh at the end. Your prompt is\n"
                    "kept when you switch p10k themes. Run it again any time.", "hint"));
    gtk_box_pack_start(GTK_BOX(cols), left, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(cols), right, FALSE, FALSE, 0);
    add(card, cols);

    GtkWidget *foot = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_box_pack_start(GTK_BOX(foot), text("See this again: run <b>pyohmine-welcome</b> in a terminal", "hint"),
                       TRUE, TRUE, 0);
    GtkWidget *b = gtk_button_new_with_label("Let's go!");
    g_signal_connect(b, "clicked", G_CALLBACK(dismiss), NULL);
    gtk_box_pack_end(GTK_BOX(foot), b, FALSE, FALSE, 0);
    add(card, foot);
    return card;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--first-run") == 0) {
        g_autofree char *seen = state_file();
        if (g_file_test(seen, G_FILE_TEST_EXISTS)) return 0;
    }
    g_autofree char *lock = g_build_filename(g_get_user_runtime_dir(), "pyohmine-welcome.lock", NULL);
    int lfd = open(lock, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (lfd < 0 || flock(lfd, LOCK_EX | LOCK_NB) < 0) return 0;   /* already open */

    gtk_init(&argc, &argv);

    g_autofree char *img = g_build_filename(g_get_home_dir(), MASCOT, NULL);
    GdkPixbuf *full = gdk_pixbuf_new_from_file(img, NULL);   /* the card works without her */
    if (full) {   /* trim the empty sides: 327px of the 430px image, from x = 51 */
        int w = gdk_pixbuf_get_width(full), h = gdk_pixbuf_get_height(full);
        mascot = gdk_pixbuf_new_subpixbuf(full, w * 51 / 430, 0, w * 327 / 430, h);
    }

    win = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_layer_init_for_window(GTK_WINDOW(win));   /* no anchors: centered */
    gtk_layer_set_namespace(GTK_WINDOW(win), "pyohmine-welcome");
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
