/* Main menu: the block-letter ARCH banner from the fastfetch config, above buttons for the
 * app launcher, theme switcher, wallpaper switcher, keybind cheatsheet, power off and reboot.
 *
 * The surface fills the space the bar and dock leave free, with the menu in its top left corner,
 * under waybar's logo. The menu drops down from the bar's bottom edge and goes back up into it: a
 * GtkRevealer moves it inside the surface, whose top edge clips it, with Hyprland's own layer
 * animation turned off (that one would slide it in from the top of the screen, over the bar).
 * It takes the keyboard while open.
 *
 * Opens when:
 *   - the pointer rests on waybar's logo module (polled from Hyprland's socket, the module found
 *     through waybar's accessibility tree by its U+F303 glyph);
 *   - it gets SIGUSR1 (`pkill -USR1 -x arch-osd`, bound to SUPER+X in hyprland.lua), which toggles
 *     it on the focused monitor.
 * Closes on Escape, SUPER+X, a click outside the menu, or picking something.
 *
 * Arrow keys / Tab move between buttons and Enter picks one. The buttons act at once, with no
 * confirmation. Apps and Keybinds run whatever SUPER+D and SUPER+/ are bound to in the live
 * hyprland.lua, so they always follow the active theme.
 *
 * Colors come from ~/.local/bin/volume-osd-colors (the active theme's palette), re-read on each show.
 *
 * Build: gcc -O2 arch-osd.c -o ~/.local/bin/arch-osd -lm \
 *            $(pkg-config --cflags --libs gtk-layer-shell-0 gtk+-3.0 atspi-2 json-glib-1.0)
 */
#include <gtk/gtk.h>
#include <gtk-layer-shell.h>
#include <atspi/atspi.h>
#include <json-glib/json-glib.h>
#include <glib-unix.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <fcntl.h>
#include <math.h>
#include <signal.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define FONT        "JetBrainsMono Nerd Font Mono"
#define CELL_W      10     /* banner character cell, px */
#define CELL_H      20
#define LINE_OFF    2      /* half the distance between the two strokes of a double line */
#define BANNER_COLS 32
#define BANNER_ROWS 6
#define EDGE_GAP    6      /* px from the bar and the screen's left edge, as waybar's logo module */
#define HOVER_POLLS 2      /* polls in a row on the logo before it opens, so passing over it doesn't */
#define POLL_MS     100    /* pointer poll interval */
#define SLIDE_MS    220    /* drop-down / roll-up time */

/* Overridable at build time (-DPOWEROFF_CMD=...) so the buttons can be tested harmlessly. */
#ifndef POWEROFF_CMD
#define POWEROFF_CMD "systemctl poweroff"
#endif
#ifndef REBOOT_CMD
#define REBOOT_CMD "systemctl reboot"
#endif

#define THEMES_CMD     "~/.local/bin/theme-picker"
#define WALLPAPERS_CMD "~/.local/bin/wallpaper-picker"
/* Used only if the bind can't be found in hyprland.lua. */
#define APPS_FALLBACK  "~/.local/bin/rofi-slide top -show drun"
#define KEYS_FALLBACK  "~/.local/bin/pyohmine-keybinds"

#define APPS_ICON   "\U000f003b"   /* nf-md-apps */
#define THEMES_ICON "\uf1fc"       /* nf-fa-paint_brush, as in theme-switcher */
#define WALLS_ICON  "\uf03e"       /* nf-fa-image, as in wallpaper-switcher */
#define KEYS_ICON   "\U000f030c"   /* nf-md-keyboard */
#define POWER_ICON  "\U000f0425"   /* nf-md-power */
#define REBOOT_ICON "\U000f0709"   /* nf-md-restart */

static const char *BANNER =
    " █████╗ ██████╗  ██████╗██╗  ██╗\n"
    "██╔══██╗██╔══██╗██╔════╝██║  ██║\n"
    "███████║██████╔╝██║     ███████║\n"
    "██╔══██║██╔══██╗██║     ██╔══██║\n"
    "██║  ██║██║  ██║╚██████╗██║  ██║\n"
    "╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝";

typedef struct { char name[64]; int x, y, w, h, bar; gboolean focused; } Mon;
typedef struct { int frame_w, x, w; } Mod;

static Mon mons[8];
static int nmons;
static gint64 mons_at;
static Mod mods[8];
static int nmods;
static gint64 mods_at;

static GtkWidget *win, *revealer, *box, *first_button;
static GtkCssProvider *css;
static int hover_polls;
static gboolean was_in_bar;
static GRegex *logo_re;

/* ---------- Hyprland ---------- */

static JsonNode *hypr(const char *cmd) {
    const char *rt = g_getenv("XDG_RUNTIME_DIR"), *sig = g_getenv("HYPRLAND_INSTANCE_SIGNATURE");
    if (!rt || !sig) return NULL;
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    snprintf(a.sun_path, sizeof a.sun_path, "%s/hypr/%s/.socket.sock", rt, sig);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return NULL;
    struct timeval tv = { 0, 200000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    if (connect(fd, (struct sockaddr *)&a, sizeof a) < 0 || write(fd, cmd, strlen(cmd)) < 0) {
        close(fd);
        return NULL;
    }
    GString *s = g_string_new(NULL);
    char buf[4096];
    ssize_t n;
    while ((n = read(fd, buf, sizeof buf)) > 0) g_string_append_len(s, buf, n);
    close(fd);
    JsonNode *node = json_from_string(s->str, NULL);
    g_string_free(s, TRUE);
    return node;
}

static double num(JsonObject *o, const char *key) {
    JsonNode *n = o ? json_object_get_member(o, key) : NULL;
    if (!n || !JSON_NODE_HOLDS_VALUE(n)) return 0;
    GType t = json_node_get_value_type(n);
    return t == G_TYPE_INT64 ? json_node_get_int(n) : t == G_TYPE_DOUBLE ? json_node_get_double(n) : 0;
}

static void load_monitors(void) {
    JsonNode *n = hypr("j/monitors");
    if (!n) return;
    if (JSON_NODE_HOLDS_ARRAY(n)) {
        JsonArray *arr = json_node_get_array(n);
        nmons = 0;
        for (guint i = 0; i < json_array_get_length(arr) && nmons < 8; i++) {
            JsonObject *o = json_array_get_object_element(arr, i);
            Mon *m = &mons[nmons++];
            double scale = num(o, "scale");
            if (scale <= 0) scale = 1;
            int w = num(o, "width"), h = num(o, "height");
            if ((int)num(o, "transform") % 2) { int t = w; w = h; h = t; }
            m->w = lround(w / scale);
            m->h = lround(h / scale);
            m->x = num(o, "x");
            m->y = num(o, "y");
            JsonArray *r = json_object_get_array_member(o, "reserved");
            m->bar = (r && json_array_get_length(r) > 1) ? json_array_get_int_element(r, 1) : 0;
            m->focused = json_object_get_boolean_member(o, "focused");
            g_strlcpy(m->name, json_object_get_string_member(o, "name"), sizeof m->name);
        }
    }
    json_node_unref(n);
    mons_at = g_get_monotonic_time();
}

static Mon *monitor_at(int x, int y) {
    for (int i = 0; i < nmons; i++)
        if (x >= mons[i].x && x < mons[i].x + mons[i].w && y >= mons[i].y && y < mons[i].y + mons[i].h)
            return &mons[i];
    return NULL;
}

static Mon *focused_monitor(void) {
    for (int i = 0; i < nmons; i++) if (mons[i].focused) return &mons[i];
    return nmons ? &mons[0] : NULL;
}

/* ---------- waybar's logo module, via accessibility ---------- */

static void find_label(AtspiAccessible *a, int frame_w, int depth) {
    if (depth > 12 || nmods >= 8) return;
    if (atspi_accessible_get_role(a, NULL) == ATSPI_ROLE_LABEL) {
        gchar *name = atspi_accessible_get_name(a, NULL);
        if (name && g_regex_match(logo_re, name, 0, NULL)) {
            AtspiComponent *c = atspi_accessible_get_component_iface(a);
            if (c) {
                AtspiRect *e = atspi_component_get_extents(c, ATSPI_COORD_TYPE_WINDOW, NULL);
                if (e && e->width > 0) mods[nmods++] = (Mod){ frame_w, e->x, e->width };
                g_free(e);
                g_object_unref(c);
            }
        }
        g_free(name);
        return;
    }
    int k = atspi_accessible_get_child_count(a, NULL);
    for (int i = 0; i < k; i++) {
        AtspiAccessible *ch = atspi_accessible_get_child_at_index(a, i, NULL);
        if (ch) { find_label(ch, frame_w, depth + 1); g_object_unref(ch); }
    }
}

static int waybar_pids(guint *pids, int max) {
    int n = 0;
    GDir *d = g_dir_open("/proc", 0, NULL);
    if (!d) return 0;
    const char *e;
    while ((e = g_dir_read_name(d)) && n < max) {
        if (!g_ascii_isdigit(e[0])) continue;
        g_autofree char *path = g_strdup_printf("/proc/%s/comm", e), *comm = NULL;
        if (g_file_get_contents(path, &comm, NULL, NULL) && strcmp(g_strchomp(comm), "waybar") == 0)
            pids[n++] = strtoul(e, NULL, 10);
    }
    g_dir_close(d);
    return n;
}

/* Only waybar is ever queried (see claude-osd.c for why). */
static void load_modules(void) {
    nmods = 0;
    mods_at = g_get_monotonic_time();
    guint pids[8];
    int npids = waybar_pids(pids, 8);
    if (!npids) return;
    AtspiAccessible *desk = atspi_get_desktop(0);
    if (!desk) return;
    int napps = atspi_accessible_get_child_count(desk, NULL);
    for (int i = 0; i < napps; i++) {
        AtspiAccessible *app = atspi_accessible_get_child_at_index(desk, i, NULL);
        if (!app) continue;
        guint pid = atspi_accessible_get_process_id(app, NULL);
        gboolean is_waybar = FALSE;
        for (int p = 0; p < npids; p++) if (pids[p] == pid) is_waybar = TRUE;
        if (is_waybar) {
            int nf = atspi_accessible_get_child_count(app, NULL);
            for (int f = 0; f < nf; f++) {
                AtspiAccessible *frame = atspi_accessible_get_child_at_index(app, f, NULL);
                if (!frame) continue;
                AtspiComponent *c = atspi_accessible_get_component_iface(frame);
                if (c) {
                    AtspiRect *e = atspi_component_get_extents(c, ATSPI_COORD_TYPE_SCREEN, NULL);
                    if (e) find_label(frame, e->width, 0);
                    g_free(e);
                    g_object_unref(c);
                }
                g_object_unref(frame);
            }
        }
        g_object_unref(app);
    }
    g_object_unref(desk);
}

static Mod *module_for(Mon *m) {
    for (int i = 0; i < nmods; i++) if (mods[i].frame_w == m->w) return &mods[i];
    return NULL;
}

/* ---------- overlay ---------- */

static void load_theme(void) {
    gchar *out = NULL;
    gchar *cmd = g_build_filename(g_get_home_dir(), ".local/bin/volume-osd-colors", NULL);
    char bg[32] = "#14141c", fg[32] = "#e8e8f0", acc[32] = "#8aadf4";
    int r = 12;
    if (g_spawn_command_line_sync(cmd, &out, NULL, NULL, NULL) && out)
        sscanf(out, "%31s %31s %31s %d", bg, fg, acc, &r);
    g_free(out);
    g_free(cmd);
    /* Radius 14 like clock-osd, or 0 when hyprland rounding is 0. */
    g_autofree char *style = g_strdup_printf(
        "window { background: transparent; }"
        "#osd { background: %s; border: 2px solid %s; border-radius: %dpx; padding: 24px 28px; }"
        "#banner { color: %s; }"
        "button { background: transparent; border: 2px solid %s; border-radius: %dpx;"
        "         box-shadow: none; text-shadow: none; outline: none; padding: 10px 14px; }"
        "button label { color: %s; font: bold 15px \"" FONT "\"; }"
        "button:focus { background: %s; }"
        "button:focus label { color: %s; }",
        bg, acc, r > 0 ? 14 : 0, acc, acc, r > 0 ? 10 : 0, acc, acc, bg);
    gtk_css_provider_load_from_data(css, style, -1, NULL);
}

static GdkMonitor *gdk_monitor_for(Mon *m) {
    GdkDisplay *d = gdk_display_get_default();
    for (int i = 0; i < gdk_display_get_n_monitors(d); i++) {
        GdkMonitor *gm = gdk_display_get_monitor(d, i);
        GdkRectangle g;
        gdk_monitor_get_geometry(gm, &g);
        if (g.x == m->x && g.y == m->y) return gm;
    }
    return NULL;
}

static gboolean is_open(void) {
    return gtk_widget_get_visible(win) && gtk_revealer_get_reveal_child(GTK_REVEALER(revealer));
}

/* Rolls the menu up; on_revealed then unmaps the surface. The keyboard is let go at once, so
 * whatever a button started can take it. */
static void hide(void) {
    if (!is_open()) return;
    gtk_layer_set_keyboard_mode(GTK_WINDOW(win), GTK_LAYER_SHELL_KEYBOARD_MODE_NONE);
    gtk_revealer_set_reveal_child(GTK_REVEALER(revealer), FALSE);
}

static void on_revealed(GObject *r, GParamSpec *ps, gpointer data) {
    if (!gtk_revealer_get_reveal_child(GTK_REVEALER(r)) && !gtk_revealer_get_child_revealed(GTK_REVEALER(r)))
        gtk_widget_hide(win);
}

static void show_on(Mon *m) {
    if (is_open()) return;
    if (gtk_widget_get_visible(win)) gtk_widget_hide(win);   /* still rolling up, maybe elsewhere */
    load_theme();
    /* Sent on every show, as rofi-slide does, because a Hyprland config reload drops the rule. */
    JsonNode *n = hypr("eval hl.layer_rule({ name = \"arch-osd-slide\", enabled = true, "
                       "match = { namespace = \"^arch-osd$\" }, no_anim = true })");
    if (n) json_node_unref(n);
    gtk_layer_set_monitor(GTK_WINDOW(win), gdk_monitor_for(m));
    gtk_layer_set_keyboard_mode(GTK_WINDOW(win), GTK_LAYER_SHELL_KEYBOARD_MODE_EXCLUSIVE);
    gtk_widget_grab_focus(first_button);
    gtk_widget_show(win);
    /* After the show: a revealer only animates while mapped. */
    gtk_revealer_set_reveal_child(GTK_REVEALER(revealer), TRUE);
}

static gboolean on_toggle(gpointer data) {
    if (is_open()) { hide(); return G_SOURCE_CONTINUE; }
    load_monitors();
    Mon *m = focused_monitor();
    if (m) show_on(m);
    return G_SOURCE_CONTINUE;
}

/* The command hyprland.lua binds to a key ("D", "slash"), or NULL. */
static char *bound_command(const char *key) {
    g_autofree char *path = g_build_filename(g_get_user_config_dir(), "hypr/hyprland.lua", NULL);
    g_autofree char *conf = NULL;
    if (!g_file_get_contents(path, &conf, NULL, NULL)) return NULL;
    g_autofree char *pat = g_strdup_printf(
        "^[ \\t]*hl\\.bind\\([^,\\n]*\\+ %s\",\\s*hl\\.dsp\\.exec_cmd\\(\"([^\"\\n]+)\"\\)", key);
    g_autoptr(GRegex) re = g_regex_new(pat, G_REGEX_MULTILINE, 0, NULL);
    g_autoptr(GMatchInfo) mi = NULL;
    return re && g_regex_match(re, conf, 0, &mi) ? g_match_info_fetch(mi, 1) : NULL;
}

static void run(const char *cmd) {
    GError *err = NULL;
    char *argv[] = { "/bin/sh", "-c", (char *)cmd, NULL };
    hide();
    if (!g_spawn_async(g_get_home_dir(), argv, NULL, G_SPAWN_DEFAULT, NULL, NULL, NULL, &err)) {
        g_printerr("arch-osd: %s: %s\n", cmd, err->message);
        g_error_free(err);
    }
}

static void on_button(GtkButton *b, gpointer cmd) { run(cmd); }

static void on_apps(GtkButton *b, gpointer data) {
    g_autofree char *cmd = bound_command("D");
    run(cmd ? cmd : APPS_FALLBACK);
}

static void on_keybinds(GtkButton *b, gpointer data) {
    g_autofree char *cmd = bound_command("slash");
    run(cmd ? cmd : KEYS_FALLBACK);
}

static gboolean on_key(GtkWidget *w, GdkEventKey *e, gpointer data) {
    if (e->keyval != GDK_KEY_Escape) return FALSE;
    hide();
    return TRUE;
}

/* Clicks on the buttons never get here. */
static gboolean on_click(GtkWidget *w, GdkEventButton *e, gpointer data) {
    GtkAllocation a;
    gtk_widget_get_allocation(box, &a);
    if (e->x < a.x || e->x >= a.x + a.width || e->y < a.y || e->y >= a.y + a.height) hide();
    return TRUE;
}

/* One highlight for both keyboard and mouse. On motion rather than enter, so a menu that slides
 * in under a resting pointer doesn't change the selection. */
static gboolean on_motion(GtkWidget *b, GdkEventMotion *e, gpointer data) {
    if (!gtk_widget_has_focus(b)) gtk_widget_grab_focus(b);
    return FALSE;
}

static gboolean tick(gpointer data) {
    gint64 now = g_get_monotonic_time();
    if (now - mons_at > 2 * G_USEC_PER_SEC) load_monitors();

    JsonNode *n = hypr("j/cursorpos");
    if (n && JSON_NODE_HOLDS_OBJECT(n)) {
        JsonObject *o = json_node_get_object(n);
        int cx = num(o, "x"), cy = num(o, "y");
        Mon *m = monitor_at(cx, cy);
        gboolean on_logo = FALSE;
        gboolean in_bar = m && m->bar > 0 && cy - m->y < m->bar;
        if (in_bar) {
            if (!was_in_bar || now - mods_at > G_USEC_PER_SEC) load_modules();
            Mod *md = module_for(m);
            /* The logo is the first module, so the margin left of it counts too. */
            on_logo = md && cx - m->x < md->x + md->w;
        }
        /* Only on arrival: the pointer must leave the logo before it can open the menu again. */
        hover_polls = on_logo ? MIN(hover_polls + 1, HOVER_POLLS + 1) : 0;
        if (hover_polls == HOVER_POLLS) show_on(m);
        was_in_bar = in_bar;
    }
    if (n) json_node_unref(n);
    return G_SOURCE_CONTINUE;
}

/* The banner is drawn cell by cell, as terminals do: as label text, the font's antialiased block
 * glyphs leave seams between the cells. */
static gboolean draw_banner(GtkWidget *w, cairo_t *cr, gpointer data) {
    GdkRGBA c;
    GtkStyleContext *sc = gtk_widget_get_style_context(w);
    gtk_style_context_get_color(sc, gtk_style_context_get_state(sc), &c);
    gdk_cairo_set_source_rgba(cr, &c);
    cairo_set_line_width(cr, 1);
    int x = 0, y = 0;
    for (const char *p = BANNER; *p; p = g_utf8_next_char(p)) {
        gunichar ch = g_utf8_get_char(p);
        if (ch == '\n') { x = 0; y += CELL_H; continue; }
        if (ch == 0x2588) {   /* full block */
            cairo_rectangle(cr, x, y, CELL_W, CELL_H);
            cairo_fill(cr);
        } else if (ch != ' ') {
            /* Double lines: one stroke each side of the cell's centre. dx/dy: where a corner's
             * arms point (right/down = 1). */
            double mx = x + CELL_W / 2 + 0.5, my = y + CELL_H / 2 + 0.5;
            int dx = (ch == 0x2554 || ch == 0x255A) ? 1 : -1;   /* ╔ ╚ */
            int dy = (ch == 0x2554 || ch == 0x2557) ? 1 : -1;   /* ╔ ╗ */
            for (int o = -LINE_OFF; o <= LINE_OFF; o += 2 * LINE_OFF) {
                if (ch == 0x2550) {          /* ═ */
                    cairo_move_to(cr, x, my + o);
                    cairo_line_to(cr, x + CELL_W, my + o);
                } else if (ch == 0x2551) {   /* ║ */
                    cairo_move_to(cr, mx + o, y);
                    cairo_line_to(cr, mx + o, y + CELL_H);
                } else {
                    cairo_move_to(cr, dx > 0 ? x + CELL_W : x, my + o * dy);
                    cairo_line_to(cr, mx + o * dx, my + o * dy);
                    cairo_line_to(cr, mx + o * dx, dy > 0 ? y + CELL_H : y);
                }
            }
            cairo_stroke(cr);
        }
        x += CELL_W;
    }
    return FALSE;
}

static GtkWidget *add_button(GtkWidget *grid, int col, int row, const char *text, GCallback cb, const char *cmd) {
    GtkWidget *b = gtk_button_new_with_label(text);
    gtk_widget_add_events(b, GDK_POINTER_MOTION_MASK);
    g_signal_connect(b, "clicked", cb, (gpointer)cmd);
    g_signal_connect(b, "motion-notify-event", G_CALLBACK(on_motion), NULL);
    gtk_grid_attach(GTK_GRID(grid), b, col, row, 1, 1);
    return b;
}

/* ---------- main ---------- */

int main(int argc, char **argv) {
    g_autofree char *lock = g_build_filename(g_get_user_runtime_dir(), "arch-osd.lock", NULL);
    int lfd = open(lock, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (lfd < 0 || flock(lfd, LOCK_EX | LOCK_NB) < 0) return 0;

    /* waybar's custom/logo text: nf-linux-archlinux */
    logo_re = g_regex_new("^\\s*\\x{F303}\\s*$", 0, 0, NULL);

    gtk_init(&argc, &argv);
    atspi_init();
    atspi_set_timeout(500, 2000);

    win = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_layer_init_for_window(GTK_WINDOW(win));
    gtk_layer_set_namespace(GTK_WINDOW(win), "arch-osd");
    gtk_layer_set_layer(GTK_WINDOW(win), GTK_LAYER_SHELL_LAYER_OVERLAY);
    gtk_layer_set_keyboard_mode(GTK_WINDOW(win), GTK_LAYER_SHELL_KEYBOARD_MODE_EXCLUSIVE);
    gtk_layer_set_exclusive_zone(GTK_WINDOW(win), 0);
    for (int e = 0; e < GTK_LAYER_SHELL_EDGE_ENTRY_NUMBER; e++)
        gtk_layer_set_anchor(GTK_WINDOW(win), e, TRUE);
    gtk_widget_add_events(win, GDK_BUTTON_PRESS_MASK);
    g_signal_connect(win, "key-press-event", G_CALLBACK(on_key), NULL);
    g_signal_connect(win, "button-press-event", G_CALLBACK(on_click), NULL);
    gtk_widget_set_app_paintable(win, TRUE);
    GdkVisual *rgba = gdk_screen_get_rgba_visual(gtk_widget_get_screen(win));
    if (rgba) gtk_widget_set_visual(win, rgba);

    css = gtk_css_provider_new();
    gtk_style_context_add_provider_for_screen(gdk_screen_get_default(), GTK_STYLE_PROVIDER(css),
                                              GTK_STYLE_PROVIDER_PRIORITY_USER);

    box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 20);
    gtk_widget_set_margin_start(box, EDGE_GAP);
    gtk_widget_set_margin_top(box, EDGE_GAP);
    gtk_widget_set_name(box, "osd");
    GtkWidget *banner = gtk_drawing_area_new();
    gtk_widget_set_size_request(banner, BANNER_COLS * CELL_W, BANNER_ROWS * CELL_H);
    gtk_widget_set_halign(banner, GTK_ALIGN_CENTER);
    g_signal_connect(banner, "draw", G_CALLBACK(draw_banner), NULL);
    gtk_widget_set_name(banner, "banner");
    GtkWidget *grid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(grid), 12);
    gtk_grid_set_column_spacing(GTK_GRID(grid), 12);
    gtk_grid_set_column_homogeneous(GTK_GRID(grid), TRUE);
    first_button = add_button(grid, 0, 0, APPS_ICON " Apps", G_CALLBACK(on_apps), NULL);
    add_button(grid, 1, 0, THEMES_ICON " Themes", G_CALLBACK(on_button), THEMES_CMD);
    add_button(grid, 0, 1, WALLS_ICON " Wallpapers", G_CALLBACK(on_button), WALLPAPERS_CMD);
    add_button(grid, 1, 1, KEYS_ICON " Keybinds", G_CALLBACK(on_keybinds), NULL);
    add_button(grid, 0, 2, POWER_ICON " Power Off", G_CALLBACK(on_button), POWEROFF_CMD);
    add_button(grid, 1, 2, REBOOT_ICON " Reboot", G_CALLBACK(on_button), REBOOT_CMD);
    gtk_box_pack_start(GTK_BOX(box), banner, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), grid, FALSE, FALSE, 0);

    revealer = gtk_revealer_new();
    gtk_revealer_set_transition_type(GTK_REVEALER(revealer), GTK_REVEALER_TRANSITION_TYPE_SLIDE_DOWN);
    gtk_revealer_set_transition_duration(GTK_REVEALER(revealer), SLIDE_MS);
    gtk_widget_set_halign(revealer, GTK_ALIGN_START);
    gtk_widget_set_valign(revealer, GTK_ALIGN_START);
    g_signal_connect(revealer, "notify::child-revealed", G_CALLBACK(on_revealed), NULL);
    gtk_container_add(GTK_CONTAINER(revealer), box);
    gtk_container_add(GTK_CONTAINER(win), revealer);
    load_theme();
    gtk_widget_show_all(revealer);
    gtk_widget_realize(win);

    load_monitors();
    g_unix_signal_add(SIGUSR1, on_toggle, NULL);
    g_timeout_add(POLL_MS, tick, NULL);

    gtk_main();
    return 0;
}
