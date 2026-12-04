/*
 * gui_sonar.c — SONAR port/servis tarayıcı paneli
 *
 * Yeni backend (çoklu hedef, T0-T5, gerçek pacing, decoy/MAC spoof,
 * fragmentasyon, IP proto) için yeniden tasarlandı.
 *
 * Tasarım:
 *   Sol  : hedef seçimi (keşfedilen cihazlar + serbest metin/CIDR),
 *          tarama tipi, port modu, timing/rate, başlat/durdur.
 *   Sağ  : hedef listesi (her biri kendi ilerlemesi ve rozetleriyle)
 *          + seçili hedefin port tablosu.
 *
 * Başarım: tam sonuç yapısı her karede kopyalanmaz; yalnız generation
 * değiştiğinde portscan_get_results_if_changed() ile bir kez kopyalanır.
 */
#include "gui_internal.h"

/* ================= Durum ================= */
#define PS_UI_ROW_H        20
#define PS_UI_TARGET_H     42

static int  g_ps_init_done = 0;

/* Hedef seçimi */
static char g_ps_sel_ip[PS_MAX_TARGETS][MAX_IP_LEN];
static int  g_ps_sel_n = 0;
static float g_ps_dev_scroll = 0;
static char g_ps_extra[256] = "";
static char g_ps_extra_ips[PS_MAX_TARGETS][MAX_IP_LEN];
static int  g_ps_extra_n = 0;
static char g_ps_extra_err[128] = "";
static char g_ps_extra_prev[256] = "";

/* Tarama tipi */
static int  g_ps_type_sel = 1;          /* varsayılan: TCP SYN */

/* Port modu */
enum { PS_UI_TOP = 0, PS_UI_RANGE, PS_UI_LIST };
static int  g_ps_port_mode = PS_UI_TOP;
static int  g_ps_preset = 0;            /* 0 yok, 1 1-1024, 3 tümü (2 kaldırıldı) */
static char g_ps_range_a[8] = "1";
static char g_ps_range_b[8] = "1024";
static char g_ps_list[256] = "";   /* kullanıcı yazana kadar boş */
static char g_ps_list_err[128] = "";
static int  g_ps_list_count = 0;
static char g_ps_list_last[256] = "";
static int  g_ps_list_last_type = -1;
static PortSpec g_ps_list_spec;
static int  g_ps_list_spec_valid = 0;
static char g_ps_list_parse_err[128] = "";
static PortSpec g_ps_spec;
static int  g_ps_spec_valid = 0;

/* Timing / stealth */
static int  g_ps_timing = 3;
static int  g_ps_adv_open = 0;
static char g_ps_min_rate[8] = "0";
static char g_ps_max_rate[8] = "0";
static char g_ps_jitter[8] = "0";
static char g_ps_ttl_min[8] = "56";
static char g_ps_ttl_max[8] = "128";
static char g_ps_decoys[8] = "0";
static char g_ps_retrans[8] = "1";
static int  g_ps_mac_spoof = 0;
static int  g_ps_frag = 0;
static int  g_ps_adaptive = 1;

/* Mod + metin kutuları */
static int  g_ps_mode = PS_MODE_PARALLEL;
static int  g_ps_edit_field = 0;        /* aynı anda tek GuiTextBox düzenlenir */
static int  g_ps_combo_open = 0;
static int  g_ps_combo_just_opened = 0;  /* açılış karesinde kapanmayı engeller */
static int  g_ps_input_locked = 0;   /* açılır liste açıkken alt kontroller etkileşimsiz */
static Rectangle g_ps_combo_rect;
static const char *const *g_ps_combo_items = NULL;
static int  g_ps_combo_n = 0;
static int *g_ps_combo_sel = NULL;
static int  g_ps_combo_changed = 0;
static int  g_ps_version = 1;         /* servis/sürüm tespiti */
static int  g_ps_sel_port = 0;
static int  g_ps_cve_only = 0;        /* yalnız CVE eşleşen portları göster */
static float g_ps_cve_scroll = 0.0f;  /* seçili port CVE listesi kaydırma */
static CveDbInfo g_ps_cve_info;       /* yüklü offline CVE veritabanı özeti */
static int  g_ps_cve_info_ready = 0;
static char g_ps_msg[160] = "";
static double g_ps_msg_ts = 0;

/* Sonuçlar */
static PortScanTargetSummary g_ps_sums[PS_MAX_TARGETS];
static int      g_ps_sums_n = 0;
static int      g_ps_sel_target = 0;
static float    g_ps_sum_scroll = 0;
static float    g_ps_port_scroll = 0;

/* Yalnız generation değiştiğinde kopyalanan ağır anlık görüntü */
static PortScanResults g_ps_view;
static uint64_t        g_ps_view_gen = 0;
static char            g_ps_view_ip[MAX_IP_LEN] = "";
static double          g_ps_last_copy = 0;

/* Panel kapanışında ağır anlık görüntüyü serbest bırakır. */
void gui_sonar_cleanup(void) {
    portscan_free_results(&g_ps_view);
    g_ps_view_gen = 0;
    g_ps_view_ip[0] = '\0';
}

/* ================= Yardımcılar ================= */
static void ps_msg(const char *m) {
    snprintf(g_ps_msg, sizeof(g_ps_msg), "%s", m ? m : "");
    g_ps_msg_ts = GetTime();
}

/* Metni verilen piksel genişliğine sığdırır; taşma/üst üste binme olmaz. */
static void ps_text_clip(int x, int y, int size, Color col, int maxw,
                         const char *s) {
    if (!s || !*s || maxw <= 0) return;
    char buf[288];
    size_t n = strlen(s);
    if (n >= sizeof(buf)) n = sizeof(buf) - 1;
    memcpy(buf, s, n);
    buf[n] = '\0';

    if (ui_text_w(buf, size) <= maxw) {
        DrawTextC(buf, x, y, size, col);
        return;
    }
    int dots = ui_text_w("...", size);
    while (n > 0 && ui_text_w(buf, size) > maxw - dots) {
        n--;
        buf[n] = '\0';
    }
    if (n > 0) snprintf(buf + n, sizeof(buf) - n, "...");
    else       snprintf(buf, sizeof(buf), "...");
    DrawTextC(buf, x, y, size, col);
}

static int ps_selected(const char *ip) {
    for (int i = 0; i < g_ps_sel_n; i++)
        if (strcmp(g_ps_sel_ip[i], ip) == 0) return 1;
    return 0;
}

static void ps_toggle_target(const char *ip) {
    for (int i = 0; i < g_ps_sel_n; i++) {
        if (strcmp(g_ps_sel_ip[i], ip) == 0) {
            for (int j = i; j < g_ps_sel_n - 1; j++)
                memcpy(g_ps_sel_ip[j], g_ps_sel_ip[j + 1], MAX_IP_LEN);
            g_ps_sel_n--;
            return;
        }
    }
    if (g_ps_sel_n >= PS_MAX_TARGETS) {
        ps_msg("Hedef sınırı aşıldı");
        return;
    }
    strncpy(g_ps_sel_ip[g_ps_sel_n], ip, MAX_IP_LEN - 1);
    g_ps_sel_ip[g_ps_sel_n][MAX_IP_LEN - 1] = '\0';
    g_ps_sel_n++;
}

void gui_sonar_focus_ip(const char *ip) {
    if (!ip || !ip[0]) return;
    g_ps_sel_n = 1;
    snprintf(g_ps_sel_ip[0], MAX_IP_LEN, "%.45s", ip);
    snprintf(g_ps_view_ip, MAX_IP_LEN, "%.45s", ip);
    g_active_tab = TAB_SONAR;
}

/* Küçük buton; tıklanırsa 1 */
static int ps_chip(Rectangle r, const char *label, int active, Color col,
                   int enabled) {
    int hov = enabled && !g_ps_input_locked &&
              CheckCollisionPointRec(GetMousePosition(), r);
    Color bg = active ? ui_alpha(col, 70) : (hov ? COLOR_PANEL_HOVER : COLOR_SURFACE2);
    Color bd = active ? ui_alpha(col, 220) : ui_alpha(COLOR_BORDER, 150);
    Color tx = active ? col : (enabled ? COLOR_TEXT_SEC : ui_alpha(COLOR_TEXT_DIM, 120));
    DrawRectangleRounded(r, 0.28f, 6, bg);
    DrawRectangleRoundedLinesEx(r, 0.28f, 6, 1.0f, bd);
    DrawTextC(label, (int)(r.x + (r.width - ui_text_w(label, 8)) / 2),
              (int)(r.y + (r.height - 8) / 2), 8, tx);
    if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) return 1;
    return 0;
}

/* Aç/kapa anahtarı */
static int ps_switch(Rectangle r, int on, const char *label) {
    int hov = !g_ps_input_locked && CheckCollisionPointRec(GetMousePosition(), r);
    DrawTextC(label, (int)(r.x - ui_text_w(label, 8) - 8),
              (int)(r.y + (r.height - 8) / 2), 8, COLOR_TEXT_SEC);
    DrawRectangleRounded(r, 0.5f, 8, on ? ui_alpha(COLOR_GREEN, 60)
                                        : (Color){255, 255, 255, 12});
    DrawRectangleRoundedLinesEx(r, 0.5f, 8, 1.0f,
                                on ? ui_alpha(COLOR_GREEN, 200)
                                   : ui_alpha(COLOR_BORDER, 160));
    float kx = on ? r.x + r.width - r.height + 2 : r.x + 2;
    DrawCircle((int)(kx + (r.height - 4) / 2), (int)(r.y + r.height / 2),
               r.height / 2 - 3, on ? COLOR_GREEN : COLOR_TEXT_DIM);
    if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) return !on;
    return on;
}

/* Bölüm başlığı */
static void ps_section(int x, int y, int w, const char *title, const char *hint) {
    DrawRectangle(x, y + 2, 3, 9, COLOR_ACCENT);
    DrawTextC(title, x + 9, y, 9, COLOR_TEXT);
    if (hint && hint[0])
        DrawTextC(hint, x + w - ui_text_w(hint, 7), y + 2, 7, COLOR_TEXT_DIM);
}

/* Aynı anda tek alan düzenlenebilen metin kutusu */
static int ps_textbox(int id, Rectangle r, char *buf, int sz) {
    if (g_ps_input_locked) {
        /* Liste açıkken alan yalnız çizilir, tıklama yutulmaz. */
        DrawRectangleRounded(r, 0.12f, 4, COLOR_SURFACE2);
        DrawRectangleRoundedLinesEx(r, 0.12f, 4, 1.0f,
                                    ui_alpha(COLOR_BORDER, 140));
        DrawTextC(buf, (int)(r.x + 6), (int)(r.y + (r.height - 8) / 2), 8,
                  COLOR_TEXT_SEC);
        return 0;
    }
    int edit = (g_ps_edit_field == id);
    if (GuiTextBox(r, buf, sz, edit)) {
        g_ps_edit_field = edit ? 0 : id;
        return 1;
    }
    return 0;
}

/*
 * Açılır liste: kapalı kutu burada çizilir. Liste, TÜM paneller çizildikten
 * sonra ps_combo_overlay() ile en üstte ve tamamen opak olarak çizilir;
 * böylece alttaki seçeneklerle karışmaz ve onların tıklamalarını yutmaz.
 */
static int ps_combo(Rectangle r, const char *const *items, int n, int *sel) {
    int hov = !g_ps_combo_open && CheckCollisionPointRec(GetMousePosition(), r);

    DrawRectangleRounded(r, 0.15f, 4,
                         hov || g_ps_combo_open ? COLOR_PANEL_HOVER : COLOR_SURFACE2);
    DrawRectangleRoundedLinesEx(r, 0.15f, 4, 1.0f,
                                g_ps_combo_open ? ui_alpha(COLOR_ACCENT, 200)
                                                : ui_alpha(COLOR_BORDER, 160));
    DrawTextC(items[*sel], (int)(r.x + 8), (int)(r.y + (r.height - 9) / 2),
              9, COLOR_TEXT);
    DrawTextC("\xE2\x96\xBC", (int)(r.x + r.width - 14),
              (int)(r.y + (r.height - 9) / 2), 8, COLOR_TEXT_DIM);

    if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        g_ps_combo_open = 1;
        /* Aynı karedeki basış overlay tarafından "dışarı tıklama" olarak
         * yorumlanıp listeyi kapatmamalı. */
        g_ps_combo_just_opened = 1;
        g_ps_combo_rect = r;
        g_ps_combo_items = items;
        g_ps_combo_n = n;
        g_ps_combo_sel = sel;
    }
    return 0;
}

/* Tüm panellerden sonra: opak liste + tek noktadan girdi yönetimi. */
static void ps_combo_overlay(void) {
    if (!g_ps_combo_open || !g_ps_combo_items || !g_ps_combo_sel) return;

    Rectangle r = g_ps_combo_rect;
    int n = g_ps_combo_n;
    float row = 17.0f;
    float lh = row * n + 6.0f;
    float ly = r.y - lh - 3.0f;
    if (ly < 80.0f) ly = r.y + r.height + 3.0f;   /* yer yoksa aşağı aç */

    Rectangle area = {r.x, ly, r.width, lh};
    Vector2 m = GetMousePosition();
    int pressed = IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
    int handled = 0;

    if (g_ps_combo_just_opened) {
        g_ps_combo_just_opened = 0;
        pressed = 0;   /* açan tıklama bu karede yok sayılır */
    }

    /* gölge + tamamen opak gövde (alpha 255): alttaki widget'lar görünmez */
    DrawRectangleRounded((Rectangle){area.x + 2, area.y + 4,
                                     area.width, area.height},
                         0.06f, 6, (Color){0, 0, 0, 110});
    DrawRectangleRounded(area, 0.06f, 6, (Color){24, 24, 27, 255});
    DrawRectangleRoundedLinesEx(area, 0.06f, 6, 1.0f,
                                ui_alpha(COLOR_ACCENT, 190));

    for (int i = 0; i < n; i++) {
        Rectangle ir = {r.x + 3, ly + 3 + i * row, r.width - 6, row};
        int ih = CheckCollisionPointRec(m, ir);
        if (i == *g_ps_combo_sel || ih)
            DrawRectangleRounded(ir, 0.25f, 4,
                                 i == *g_ps_combo_sel ? ui_alpha(COLOR_ACCENT, 55)
                                                      : (Color){255, 255, 255, 14});
        DrawTextC(g_ps_combo_items[i], (int)(ir.x + 8), (int)(ir.y + 4), 8,
                  i == *g_ps_combo_sel ? COLOR_TEXT : COLOR_TEXT_SEC);
        if (ih && pressed) {
            *g_ps_combo_sel = i;
            g_ps_combo_changed = 1;
            g_ps_combo_open = 0;
            handled = 1;
        }
    }

    /* Listeye değil de kutuya/dışarıya tıklama yalnızca listeyi kapatır; */
    /* alttaki kontrol bu karede tetiklenmez.                                */
    if (!handled && pressed) g_ps_combo_open = 0;
}

/* ================= PortSpec çözümü ================= */
static int ps_ports_are_protocols(void) {
    return g_ps_type_sel == 10;   /* IP Protokol */
}

static void ps_resolve_spec(void) {
    char err[128] = {0};
    int maxp = ps_ports_are_protocols() ? 255 : 65535;
    g_ps_spec_valid = 0;

    if (g_ps_port_mode == PS_UI_TOP) {
        portscan_spec_top(&g_ps_spec, PS_TOP_PORTS_COUNT);
        g_ps_spec_valid = 1;
    } else if (g_ps_port_mode == PS_UI_RANGE) {
        int a = atoi(g_ps_range_a);
        int b = atoi(g_ps_range_b);
        if (a < 1 || a > maxp || b < 1 || b > maxp || b < a) {
            snprintf(err, sizeof(err), "Geçersiz aralık (1-%d)", maxp);
        } else {
            portscan_spec_range(&g_ps_spec, a, b);
            g_ps_spec_valid = 1;   /* backend 1-65535 aralığını destekler */
        }
    } else {
        /* Metin ve tip değişmedikçe yeniden ayrıştırma (her karede 64KB
         * ayırma yapılmasın). Sonuç ayrı bir yapıda tutulur; böylece
         * range/top modundan dönüldüğünde bayat spec kullanılmaz. */
        if (strcmp(g_ps_list_last, g_ps_list) != 0 ||
            g_ps_list_last_type != g_ps_type_sel) {
            strncpy(g_ps_list_last, g_ps_list, sizeof(g_ps_list_last) - 1);
            g_ps_list_last[sizeof(g_ps_list_last) - 1] = '\0';
            g_ps_list_last_type = g_ps_type_sel;

            g_ps_list_spec_valid = 0;
            g_ps_list_parse_err[0] = '\0';
            char perr[128] = {0};
            if (!portscan_parse_ports(g_ps_list, &g_ps_list_spec, perr,
                                      sizeof(perr))) {
                snprintf(g_ps_list_parse_err, sizeof(g_ps_list_parse_err),
                         "%s", perr);
            } else if (ps_ports_are_protocols()) {
                int bad = 0;
                for (int i = 0; i < g_ps_list_spec.count; i++)
                    if (g_ps_list_spec.ports[i] > 255) bad++;
                if (bad)
                    snprintf(g_ps_list_parse_err, sizeof(g_ps_list_parse_err),
                             "%d değer 255 üstünde", bad);
                else
                    g_ps_list_spec_valid = 1;
            } else {
                g_ps_list_spec_valid = 1;
            }
        }

        if (g_ps_list_spec_valid) {
            g_ps_spec = g_ps_list_spec;   /* kopya: mod değişiminde güvenli */
            g_ps_spec_valid = 1;
            g_ps_list_count = g_ps_spec.count;
        } else {
            g_ps_list_count = 0;
            snprintf(err, sizeof(err), "%s", g_ps_list_parse_err);
        }
    }

    if (!g_ps_spec_valid) snprintf(g_ps_list_err, sizeof(g_ps_list_err), "%s", err);
    else g_ps_list_err[0] = '\0';
}

/* ================= Başlat ================= */
static void ps_start(void) {
    if (portscan_is_running()) {
        ps_msg("Tarama zaten çalışıyor");
        return;
    }

    /* 1) Hedefleri birleştir: seçili cihazlar + serbest metin */
    char (*targets)[MAX_IP_LEN] = NULL;
    const char **list = NULL;
    int n = 0;

    targets = calloc(PS_MAX_TARGETS, MAX_IP_LEN);
    list = calloc(PS_MAX_TARGETS, sizeof(char *));
    if (!targets || !list) {
        free(targets); free(list);
        ps_msg("Bellek yetersiz");
        return;
    }

    for (int i = 0; i < g_ps_sel_n && n < PS_MAX_TARGETS; i++) {
        int dup = 0;
        for (int j = 0; j < n; j++)
            if (strcmp(targets[j], g_ps_sel_ip[i]) == 0) dup = 1;
        if (!dup) {
            strncpy(targets[n], g_ps_sel_ip[i], MAX_IP_LEN - 1);
            n++;
        }
    }
    for (int i = 0; i < g_ps_extra_n && n < PS_MAX_TARGETS; i++) {
        int dup = 0;
        for (int j = 0; j < n; j++)
            if (strcmp(targets[j], g_ps_extra_ips[i]) == 0) dup = 1;
        if (!dup) {
            strncpy(targets[n], g_ps_extra_ips[i], MAX_IP_LEN - 1);
            n++;
        }
    }

    if (n == 0) {
        free(targets); free(list);
        ps_msg("Hedef seçilmedi (cihaz işaretleyin veya IP/CIDR yazın)");
        return;
    }

    /* 2) PortSpec */
    ps_resolve_spec();
    if (!g_ps_spec_valid) {
        free(targets); free(list);
        ps_msg(g_ps_list_err[0] ? g_ps_list_err : "Port seçimi geçersiz");
        return;
    }

    /* 3) Stealth */
    StealthConfig cfg = (StealthConfig)STEALTH_CONFIG_DEFAULT;
    cfg.timing_template = g_ps_timing;
    cfg.fragment_ip     = g_ps_frag || (g_ps_type_sel == 2);
    cfg.spoof_mac_enabled = g_ps_mac_spoof;
    cfg.adaptive_timeout  = g_ps_adaptive;
    cfg.service_detect    = g_ps_version;
    if (g_ps_adv_open) {
        cfg.min_rate        = atoi(g_ps_min_rate);
        cfg.max_rate        = atoi(g_ps_max_rate);
        cfg.jitter_percent  = atoi(g_ps_jitter);
        cfg.ttl_min         = atoi(g_ps_ttl_min);
        cfg.ttl_max         = atoi(g_ps_ttl_max);
        cfg.decoy_count     = atoi(g_ps_decoys);
        cfg.max_retransmits = atoi(g_ps_retrans);
        if (cfg.min_rate < 0) cfg.min_rate = 0;
        if (cfg.max_rate < 0) cfg.max_rate = 0;
    }
    portscan_set_stealth(cfg);

    /* 4) Tip eşlemesi (SYN+Frag ayrı bir backend tipi değildir) */
    static const PortScanType map[] = {
        PS_SCAN_CONNECT, PS_SCAN_SYN, PS_SCAN_SYN, PS_SCAN_FIN, PS_SCAN_NULL,
        PS_SCAN_XMAS, PS_SCAN_ACK, PS_SCAN_WINDOW, PS_SCAN_MAIMON,
        PS_SCAN_UDP, PS_SCAN_IP_PROTO
    };
    PortScanType type = map[g_ps_type_sel];

    for (int i = 0; i < n; i++) list[i] = targets[i];

    if (!portscan_start_multi(list, n, type, &g_ps_spec, (ScanConcurrencyMode)g_ps_mode)) {
        ps_msg("Tarama başlatılamadı (hedef/port doğrulaması)");
    } else {
        char m[160];
        snprintf(m, sizeof(m), "%d hedef, %s, %s modunda başlatıldı",
                 n, portscan_type_name(type),
                 g_ps_mode == PS_MODE_PARALLEL ? "paralel" : "sıralı");
        ps_msg(m);
        g_ps_sel_target = 0;
        g_ps_view_gen = 0;
        g_ps_view_ip[0] = '\0';
    }

    free(targets);
    free(list);
}

/* ================= Sonuç önbelleği ================= */
static void ps_sync_results(void) {
    g_ps_sums_n = portscan_get_all_results(g_ps_sums, PS_MAX_TARGETS);
    if (g_ps_sums_n <= 0) {
        g_ps_sel_target = 0;
        return;
    }
    if (g_ps_sel_target >= g_ps_sums_n) g_ps_sel_target = g_ps_sums_n - 1;

    const char *ip = g_ps_sums[g_ps_sel_target].target_ip;
    if (strcmp(ip, g_ps_view_ip) != 0) {
        portscan_free_results(&g_ps_view);
        g_ps_view_gen = 0;
        g_ps_sel_port = 0;
        g_ps_port_scroll = 0;
        g_ps_cve_scroll = 0;
        strncpy(g_ps_view_ip, ip, MAX_IP_LEN - 1);
        g_ps_view_ip[MAX_IP_LEN - 1] = '\0';
    }
    /* Yalnız değiştiyse ve en fazla 4 kez/sn kopyala: ağır struct
     * her karede taşınmaz, tarama yokken hiç taşınmaz. */
    double now = GetTime();
    if (now - g_ps_last_copy >= 0.25) {
        g_ps_last_copy = now;
        portscan_get_results_if_changed(ip, &g_ps_view_gen, &g_ps_view);
    }
}

/* ================= Sol panel ================= */
static void ps_draw_left(int x, int y, int w, int h) {
    DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                     COLOR_SURFACE, ui_alpha(COLOR_BORDER, 120));

    int cx = x + 12;
    int cw = w - 24;
    int cy = y + 10;

    /* --- Başlık --- */
    DrawTextC("SONAR", cx, cy, 12, COLOR_TEXT);
    int run = portscan_is_running();
    draw_led((float)(x + w - 62), (float)(cy + 8), 3.0f,
             run ? COLOR_GREEN : COLOR_TEXT_DIM, run);
    DrawTextC(run ? "TARANIYOR" : "HAZIR", x + w - 54, cy + 4, 7,
              run ? COLOR_GREEN : COLOR_TEXT_DIM);
    cy += 22;

    /* --- 1. Hedefler --- */
    char hint[48];
    snprintf(hint, sizeof(hint), "%d seçili", g_ps_sel_n);
    ps_section(cx, cy, cw, "HEDEFLER", hint);
    cy += 14;

    int list_h = 102;
    Rectangle lb = {(float)cx, (float)cy, (float)cw, (float)list_h};
    DrawRectangleRounded(lb, 0.03f, 4, (Color){18, 18, 20, 255});
    DrawRectangleRoundedLinesEx(lb, 0.03f, 4, 1.0f, ui_alpha(COLOR_BORDER, 120));

    int dev_n = g_scan.device_count;
    int rows_visible = list_h / PS_UI_ROW_H;
    float content_h = (float)dev_n * PS_UI_ROW_H;
    float max_sc = content_h - (float)list_h;
    if (max_sc < 0) max_sc = 0;
    if (g_ps_dev_scroll > max_sc) g_ps_dev_scroll = max_sc;

    if (!g_ps_input_locked && CheckCollisionPointRec(GetMousePosition(), lb) &&
        max_sc > 0) {
        g_ps_dev_scroll -= GetMouseWheelMove() * 24;
        if (g_ps_dev_scroll < 0) g_ps_dev_scroll = 0;
        if (g_ps_dev_scroll > max_sc) g_ps_dev_scroll = max_sc;
    }

    BeginScissorModeScaled(cx + 1, cy + 1, cw - 8, list_h - 2);
    if (dev_n == 0) {
        DrawTextC("Keşfedilen cihaz yok — aşağıya IP/CIDR yazın",
                  cx + 8, cy + 8, 8, COLOR_TEXT_DIM);
    }
    int first = (int)(g_ps_dev_scroll / PS_UI_ROW_H);
    for (int i = first; i < dev_n && i < first + rows_visible + 1; i++) {
        const char *ip = g_scan.devices[i].ip;
        int ry = cy + 2 + (int)(i * PS_UI_ROW_H - g_ps_dev_scroll);
        Rectangle row = {(float)(cx + 2), (float)ry, (float)(cw - 12), PS_UI_ROW_H - 2};
        int hov = !g_ps_input_locked && CheckCollisionPointRec(GetMousePosition(), row);
        int sel = ps_selected(ip);

        if (hov) DrawRectangleRounded(row, 0.2f, 4, (Color){255, 255, 255, 8});

        Rectangle cb = {(float)(row.x + 6), (float)(row.y + 4), 11, 11};
        DrawRectangleRounded(cb, 0.25f, 3,
                             sel ? ui_alpha(COLOR_ACCENT, 90) : (Color){255, 255, 255, 10});
        DrawRectangleRoundedLinesEx(cb, 0.25f, 3, 1.0f,
                                    sel ? COLOR_ACCENT : ui_alpha(COLOR_BORDER, 200));
        if (sel) {
            DrawLineEx((Vector2){cb.x + 2.5f, cb.y + 5.5f},
                       (Vector2){cb.x + 4.5f, cb.y + 7.5f}, 1.6f, COLOR_TEXT);
            DrawLineEx((Vector2){cb.x + 4.5f, cb.y + 7.5f},
                       (Vector2){cb.x + 8.5f, cb.y + 2.5f}, 1.6f, COLOR_TEXT);
        }
        DrawTextC(ip, (int)row.x + 24, (int)row.y + 3, 8, COLOR_TEXT);
        const char *nm = g_scan.devices[i].hostname[0]
                             ? g_scan.devices[i].hostname
                             : g_scan.devices[i].vendor;
        if (nm && nm[0]) {
            int nw = cw - 30 - ui_text_w(ip, 8) - 10;
            if (nw > 60) {
                char cut[48];
                snprintf(cut, sizeof(cut), "%.24s", nm);
                DrawTextC(cut, (int)row.x + cw - ui_text_w(cut, 7) - 14,
                          (int)row.y + 4, 7, COLOR_TEXT_DIM);
            }
        }
        if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) ps_toggle_target(ip);
    }
    EndScissorMode();
    if (max_sc > 0)
        draw_custom_scrollbar((float)(cx + cw - 5), (float)cy, 5, (float)list_h,
                              content_h, &g_ps_dev_scroll);
    cy += list_h + 5;

    /* Serbest metin hedef */
    Rectangle tb = {(float)cx, (float)cy, (float)cw, 22};
    ps_textbox(1, tb, g_ps_extra, (int)sizeof(g_ps_extra));
    if (!g_ps_extra[0] && g_ps_edit_field != 1)
        DrawTextC("Ek hedef: 10.0.0.5, 10.0.0.0/24, 10.0.0.10-20",
                  cx + 6, cy + 7, 7, ui_alpha(COLOR_TEXT_DIM, 150));

    if (strcmp(g_ps_extra_prev, g_ps_extra) != 0) {
        strncpy(g_ps_extra_prev, g_ps_extra, sizeof(g_ps_extra_prev) - 1);
        g_ps_extra_prev[sizeof(g_ps_extra_prev) - 1] = '\0';
        if (g_ps_extra[0]) {
            g_ps_extra_n = portscan_expand_targets(g_ps_extra, g_ps_extra_ips,
                                                   PS_MAX_TARGETS,
                                                   g_ps_extra_err,
                                                   sizeof(g_ps_extra_err));
            if (g_ps_extra_n < 0) g_ps_extra_n = 0;
        } else {
            g_ps_extra_n = 0;
            g_ps_extra_err[0] = '\0';
        }
    }
    cy += 24;
    if (g_ps_extra[0] && g_ps_extra_n > 0) {
        char b[64];
        snprintf(b, sizeof(b), "+%d hedef geçerli", g_ps_extra_n);
        DrawTextC(b, cx + 1, cy, 7, COLOR_GREEN);
    } else if (g_ps_extra[0]) {
        DrawTextC(g_ps_extra_err, cx + 1, cy, 7, COLOR_RED);
    }
    cy += 14;

    /* --- 2. Tarama tipi --- */
    ps_section(cx, cy, cw, "TARAMA TİPİ", "gerçek protokol");
    cy += 14;

    static const char *const types[] = {
        "TCP Connect", "TCP SYN", "TCP SYN + Frag", "TCP FIN", "TCP NULL",
        "TCP XMAS", "TCP ACK", "TCP Window", "TCP Maimon", "UDP",
        "IP Protokol (nmap -sO)"
    };
    /* Secici satirin tamamini doldurmaz: metin + ok ikonu icin ~64px dolgu,
     * 200-250px araliginda sabit genislik, sola yasli. */
    int tidx = (g_ps_type_sel >= 0 && g_ps_type_sel < 11) ? g_ps_type_sel : 0;
    int tyw = ui_text_w(types[tidx], 9) + 64;
    if (tyw < 200) tyw = 200;
    if (tyw > 250) tyw = 250;
    if (tyw > cw) tyw = cw;
    Rectangle tr = {(float)cx, (float)cy, (float)tyw, 22};
    ps_combo(tr, types, 11, &g_ps_type_sel);
    if (g_ps_combo_changed) {
        /* Seçim overlay'de yapıldı; SYN+Frag girdisi fragment bayrağını açar. */
        g_ps_combo_changed = 0;
        if (g_ps_type_sel == 2) g_ps_frag = 1;
        ps_resolve_spec();
    }
    cy += 38;

    /* --- 3. Portlar --- */
    char phint[48];
    if (g_ps_port_mode == PS_UI_LIST) {
        if (g_ps_spec_valid) snprintf(phint, sizeof(phint), "%d port (özel)", g_ps_list_count);
        else                 snprintf(phint, sizeof(phint), "özel");
    } else if (g_ps_port_mode == PS_UI_TOP) {
        snprintf(phint, sizeof(phint), ps_ports_are_protocols() ? "top protokol" : "top 100");
    } else {
        snprintf(phint, sizeof(phint), "aralık");
    }
    ps_section(cx, cy, cw, "PORTLAR", phint);
    cy += 14;

    int prot = ps_ports_are_protocols();
    int bw = (cw - 3 * 4) / 4;
    const char *p1 = prot ? "Top Prot." : "Top 100";
    const char *p2 = prot ? "1-255" : "1-1024";
    const char *p4 = "Tümü";

    if (ps_chip((Rectangle){(float)cx, (float)cy, (float)bw, 18}, p1,
                g_ps_port_mode == PS_UI_TOP, COLOR_ACCENT2, 1)) {
        g_ps_port_mode = PS_UI_TOP;
        if (g_ps_edit_field == 4) g_ps_edit_field = 0;
        ps_resolve_spec();
    }
    if (ps_chip((Rectangle){(float)(cx + bw + 4), (float)cy, (float)bw, 18}, p2,
                g_ps_port_mode == PS_UI_RANGE && g_ps_preset == 1, COLOR_ACCENT2, 1)) {
        g_ps_port_mode = PS_UI_RANGE; g_ps_preset = 1;
        if (g_ps_edit_field == 4) g_ps_edit_field = 0;
        snprintf(g_ps_range_a, sizeof(g_ps_range_a), "1");
        snprintf(g_ps_range_b, sizeof(g_ps_range_b), prot ? "255" : "1024");
        ps_resolve_spec();
    }
    /* ÖZEL: diğer butonlar gibi yalnızca tıklanınca açılır. Port kutusu
     * sadece bu moddayken görünür; tıklama kutuyu odaklar. */
    if (ps_chip((Rectangle){(float)(cx + 2 * (bw + 4)), (float)cy, (float)bw, 18},
                "ÖZEL", g_ps_port_mode == PS_UI_LIST, COLOR_ACCENT2, 1)) {
        if (g_ps_port_mode != PS_UI_LIST) {
            g_ps_port_mode = PS_UI_LIST;
            g_ps_edit_field = 4;   /* kutu açılır ve odaklanır */
        }
        ps_resolve_spec();
    }
    if (ps_chip((Rectangle){(float)(cx + 3 * (bw + 4)), (float)cy, (float)bw, 18}, p4,
                g_ps_port_mode == PS_UI_RANGE && g_ps_preset == 3, COLOR_ACCENT2, 1)) {
        g_ps_port_mode = PS_UI_RANGE; g_ps_preset = 3;
        if (g_ps_edit_field == 4) g_ps_edit_field = 0;
        snprintf(g_ps_range_a, sizeof(g_ps_range_a), "1");
        snprintf(g_ps_range_b, sizeof(g_ps_range_b), prot ? "255" : "65535");
        ps_resolve_spec();
    }
    cy += 22;

    if (g_ps_port_mode == PS_UI_RANGE) {
        int iw = (cw - 34) / 2;
        ps_textbox(2, (Rectangle){(float)cx, (float)cy, (float)iw, 20},
                   g_ps_range_a, (int)sizeof(g_ps_range_a));
        DrawTextC("-", cx + iw + 6, cy + 5, 9, COLOR_TEXT_DIM);
        ps_textbox(3, (Rectangle){(float)(cx + iw + 16), (float)cy,
                                  (float)iw, 20},
                   g_ps_range_b, (int)sizeof(g_ps_range_b));
        /* aralık değişince spec'i tazele */
        int a = atoi(g_ps_range_a), b = atoi(g_ps_range_b);
        int maxp = prot ? 255 : 65535;
        if (a >= 1 && b >= a && b <= maxp) {
            portscan_spec_range(&g_ps_spec, a, b);
            g_ps_spec_valid = 1;
            g_ps_list_err[0] = 0;
        } else {
            g_ps_spec_valid = 0;
            snprintf(g_ps_list_err, sizeof(g_ps_list_err),
                     "Geçersiz aralık (1-%d)", maxp);
        }
        cy += 22;
    }

    /* ÖZEL port kutusu yalnızca bu moddayken görünür. */
    if (g_ps_port_mode == PS_UI_LIST) {
        Rectangle orow = {(float)cx, (float)cy, (float)cw, 20};
        ps_textbox(4, orow, g_ps_list, (int)sizeof(g_ps_list));
        DrawRectangleRoundedLinesEx(orow, 0.12f, 4, 1.4f,
                                    ui_alpha(COLOR_ACCENT2, 220));
        if (!g_ps_list[0] && g_ps_edit_field != 4)
            DrawTextC("ör. 80   443   5984   (boşluk ya da virgül)",
                      cx + 6, cy + 7, 7, ui_alpha(COLOR_TEXT_DIM, 160));
        cy += 22;

        ps_resolve_spec();
        if (g_ps_list_err[0]) {
            ps_text_clip(cx + 1, cy, 7, COLOR_RED, cw, g_ps_list_err);
        } else {
            char b[96];
            snprintf(b, sizeof(b), "YALNIZ BU %d PORT TARANACAK", g_ps_list_count);
            DrawTextC(b, cx + 1, cy, 7, COLOR_GREEN);
        }
    } else if (g_ps_port_mode == PS_UI_RANGE) {
        if (g_ps_list_err[0])
            ps_text_clip(cx + 1, cy, 7, COLOR_RED, cw, g_ps_list_err);
    } else if (prot) {
        DrawTextC("IP proto: top 13 protokol", cx + 1, cy, 7, COLOR_TEXT_DIM);
    }
    cy += 12;

    /* --- 4. Timing --- */
    ps_section(cx, cy, cw, "ZAMANLAMA", portscan_timing_name(g_ps_timing));
    cy += 14;

    int tw = (cw - 5 * 3) / 6;
    for (int i = 0; i < 6; i++) {
        char lbl[4] = { 'T', (char)('0' + i), 0, 0 };
        if (ps_chip((Rectangle){(float)(cx + i * (tw + 3)), (float)cy,
                                (float)tw, 18}, lbl, g_ps_timing == i,
                    COLOR_ACCENT2, 1))
            g_ps_timing = i;
    }
    cy += 30;

    int adv = ps_switch((Rectangle){(float)(cx + cw - 30), (float)cy, 30, 14},
                        g_ps_adv_open, "Gelişmiş (rate/decoy/MAC/frag)");
    if (adv != g_ps_adv_open) g_ps_adv_open = adv;
    cy += 18;

    if (g_ps_adv_open) {
        int colw = (cw - 10) / 2;
        struct {
            const char *lbl;
            char *buf;
            int   sz;
            int   id;
        } fields[8] = {
            { "min-rate pps", g_ps_min_rate, (int)sizeof(g_ps_min_rate), 10 },
            { "max-rate pps", g_ps_max_rate, (int)sizeof(g_ps_max_rate), 11 },
            { "jitter %",     g_ps_jitter,   (int)sizeof(g_ps_jitter),   12 },
            { "retry",        g_ps_retrans,  (int)sizeof(g_ps_retrans),  13 },
            { "TTL min",      g_ps_ttl_min,  (int)sizeof(g_ps_ttl_min),  14 },
            { "TTL max",      g_ps_ttl_max,  (int)sizeof(g_ps_ttl_max),  15 },
            { "decoy",        g_ps_decoys,   (int)sizeof(g_ps_decoys),   16 },
        };
        for (int i = 0; i < 7; i++) {
            int c = i % 2;
            int r = i / 2;
            int fx = cx + c * (colw + 10);
            int fy = cy + r * 22;
            DrawTextC(fields[i].lbl, fx, fy + 5, 7, COLOR_TEXT_DIM);
            ps_textbox(fields[i].id,
                       (Rectangle){(float)(fx + 58), (float)fy,
                                   (float)(colw - 58), 18},
                       fields[i].buf, fields[i].sz);
        }
        int fy = cy + 4 * 22;
        g_ps_mac_spoof = ps_switch((Rectangle){(float)(cx + colw - 30),
                                               (float)(fy + 2), 30, 14},
                                   g_ps_mac_spoof, "MAC spoof");
        g_ps_adaptive = ps_switch((Rectangle){(float)(cx + cw - 30),
                                              (float)(fy + 2), 30, 14},
                                  g_ps_adaptive, "Adaptif RTT timeout");
        fy += 20;
        int frag_eff = (g_ps_frag || g_ps_type_sel == 2);
        int frag_new = ps_switch((Rectangle){(float)(cx + colw - 30),
                                             (float)(fy + 2), 30, 14},
                                 frag_eff, "Fragment");
        if (frag_new != frag_eff) {
            if (!frag_new && g_ps_type_sel == 2) g_ps_type_sel = 1; /* düz SYN */
            g_ps_frag = frag_new;
        }
        g_ps_version = ps_switch((Rectangle){(float)(cx + cw - 30),
                                             (float)(fy + 2), 30, 14},
                                 g_ps_version, "Sürüm tespiti (nmap -sV)");
        cy = fy + 20;
    }

    /* --- Alt: mod (çizginin üstünde) + başlat/durdur (çizginin altında) --- */
    int by = y + h - 38;
    int div_y = by - 8;
    int mode_y = cy + 8;
    if (mode_y + 20 > div_y - 6) mode_y = div_y - 26;

    /* Mod secicileri satiri ikiye bolmez: metin + 32px dolgu, sola yasli. */
    int mpw = ui_text_w("PARALEL", 8) + 32;
    int mqw = ui_text_w("SIRALI KUYRUK", 8) + 32;
    if (mpw < 90) mpw = 90;
    if (mqw < 104) mqw = 104;
    if (ps_chip((Rectangle){(float)cx, (float)mode_y, (float)mpw, 20},
                "PARALEL", g_ps_mode == PS_MODE_PARALLEL, COLOR_ACCENT2, 1))
        g_ps_mode = PS_MODE_PARALLEL;
    if (ps_chip((Rectangle){(float)(cx + mpw + 6), (float)mode_y, (float)mqw, 20},
                "SIRALI KUYRUK", g_ps_mode == PS_MODE_SEQUENTIAL, COLOR_ACCENT2, 1))
        g_ps_mode = PS_MODE_SEQUENTIAL;

    DrawRectangle((float)cx, (float)div_y, (float)cw, 1,
                  ui_alpha(COLOR_BORDER, 90));

    run = portscan_is_running();
    /* Iki dugme de metne gore boyutlanir ve sola yasli durur:
     * TARAMAYI BASLAT = etiket + 56px, DURDUR = etiket + 40px.
     * Satirin sagi bilincli olarak bos birakilir. */
    const char *sl = run ? "TARAMA SÜRÜYOR..." : "TARAMAYI BAŞLAT";
    int startw = ui_text_w(sl, 9) + 56;
    if (startw < 170) startw = 170;
    int stopw = ui_text_w("DURDUR", 8) + 40;
    if (stopw < 100) stopw = 100;
    if (startw + stopw + 8 > cw) startw = cw - stopw - 8;
    if (startw < 120) startw = 120;
    Rectangle startb = {(float)cx, (float)by, (float)startw, 26};
    Rectangle stopb = {(float)(cx + startw + 8), (float)by, (float)stopw, 26};
    int sh = !g_ps_input_locked && CheckCollisionPointRec(GetMousePosition(), startb);
    DrawRectangleRounded(startb, 0.28f, 6,
                         run ? (Color){255, 255, 255, 10}
                             : ui_alpha(COLOR_ACCENT, sh ? 90 : 60));
    DrawRectangleRoundedLinesEx(startb, 0.28f, 6, 1.0f,
                                run ? ui_alpha(COLOR_BORDER, 120)
                                    : ui_alpha(COLOR_ACCENT, 230));
    DrawTextC(sl, (int)(startb.x + (startb.width - ui_text_w(sl, 9)) / 2),
              (int)(startb.y + 8), 9, run ? COLOR_TEXT_DIM : COLOR_TEXT);
    if (!run && sh && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) ps_start();

    int sthov = !g_ps_input_locked && CheckCollisionPointRec(GetMousePosition(), stopb);
    DrawRectangleRounded(stopb, 0.28f, 6,
                         run ? ui_alpha(COLOR_RED, sthov ? 90 : 55)
                             : (Color){255, 255, 255, 8});
    DrawRectangleRoundedLinesEx(stopb, 0.28f, 6, 1.0f,
                                run ? ui_alpha(COLOR_RED, 220)
                                    : ui_alpha(COLOR_BORDER, 100));
    DrawTextC("DURDUR", (int)(stopb.x + (stopb.width - ui_text_w("DURDUR", 8)) / 2),
              (int)(stopb.y + 9), 8, run ? COLOR_TEXT : COLOR_TEXT_DIM);
    if (run && sthov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        portscan_stop();
        ps_msg("Durdurma isteği gönderildi");
    }
}

/* ================= Sağ panel ================= */
static Color ps_status_color(PortStatus s) {
    switch (s) {
    case PORT_OPEN:          return COLOR_GREEN;
    case PORT_CLOSED:        return COLOR_TEXT_DIM;
    case PORT_FILTERED:      return COLOR_AMBER;
    case PORT_OPEN_FILTERED: return COLOR_SOFT_ORANGE;
    case PORT_UNFILTERED:    return COLOR_ACCENT2;
    default:                 return COLOR_TEXT_DIM;
    }
}

static const char *ps_cve_sev_tr(const char *sev) {
    if (!sev) return "DÜŞÜK";
    if (strcmp(sev, "CRITICAL") == 0) return "KRİTİK";
    if (strcmp(sev, "HIGH") == 0)     return "YÜKSEK";
    if (strcmp(sev, "MEDIUM") == 0)   return "ORTA";
    return "DÜŞÜK";
}

static Color ps_cvss_color(float cvss) {
    if (cvss >= 9.0f) return COLOR_RED;
    if (cvss >= 7.0f) return COLOR_ORANGE;
    if (cvss >= 4.0f) return COLOR_YELLOW;
    return COLOR_GREEN;
}

static void ps_badge(int *bx, int y, const char *text, Color c) {
    int w = ui_text_w(text, 7) + 10;
    DrawRectangleRounded((Rectangle){(float)*bx, (float)y, (float)w, 12},
                         0.5f, 4, ui_alpha(c, 30));
    DrawRectangleRoundedLinesEx(
        (Rectangle){(float)*bx, (float)y, (float)w, 12}, 0.5f, 4, 1.0f,
        ui_alpha(c, 130));
    DrawTextC(text, *bx + 5, y + 3, 7, c);
    *bx += w + 5;
}

static void ps_reload_cve_db(void) {
    int rc = cve_db_reload();
    cve_db_get_info(&g_ps_cve_info);
    g_ps_cve_info_ready = 1;
    int hits = portscan_recheck_vulns();
    g_ps_view_gen = 0;   /* anlık görüntüyü hemen yenile */
    g_ps_last_copy = 0;
    char msg[160];
    if (rc >= 0 && g_ps_cve_info.loaded) {
        snprintf(msg, sizeof(msg),
                 "CVE DB yenilendi: %d kural (v%s) · %d eşleşme",
                 g_ps_cve_info.rule_count,
                 g_ps_cve_info.version[0] ? g_ps_cve_info.version : "-",
                 hits);
    } else {
        snprintf(msg, sizeof(msg),
                 "CVE DB bulunamadı (assets/cve_db.tsv kontrol edin)");
    }
    ps_msg(msg);
}

static void ps_draw_target_list(int x, int y, int w, int h) {
    if (!g_ps_cve_info_ready) {
        cve_db_get_info(&g_ps_cve_info);
        g_ps_cve_info_ready = 1;
    }

    DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                     COLOR_SURFACE, ui_alpha(COLOR_BORDER, 120));
    DrawTextC("SONUÇLAR", x + 10, y + 8, 9, COLOR_ACCENT);

    /* Sağ üst: CVE DB durumu + yenile düğmesi (yeniden derlemeden güncelleme) */
    int rw = ui_text_w("CVE YENİLE", 8) + 16;
    Rectangle rbtn = {(float)(x + w - rw - 8), (float)(y + 4), (float)rw, 16};
    if (ps_chip(rbtn, "CVE YENİLE", 0, COLOR_ACCENT2, 1))
        ps_reload_cve_db();

    char dbtxt[96];
    if (g_ps_cve_info.loaded) {
        if (g_ps_cve_info.user_rule_count > 0)
            snprintf(dbtxt, sizeof(dbtxt), "CVE DB: %d kural (+%d özel) · %s",
                     g_ps_cve_info.rule_count, g_ps_cve_info.user_rule_count,
                     g_ps_cve_info.version);
        else
            snprintf(dbtxt, sizeof(dbtxt), "CVE DB: %d kural · %s",
                     g_ps_cve_info.rule_count, g_ps_cve_info.version);
    } else {
        snprintf(dbtxt, sizeof(dbtxt), "CVE DB: yüklenemedi");
    }
    int dbw = ui_text_w(dbtxt, 7);
    int dbx = (int)rbtn.x - dbw - 10;
    if (dbx > x + 84)
        DrawTextC(dbtxt, dbx, y + 9, 7,
                  g_ps_cve_info.loaded ? COLOR_TEXT_DIM : COLOR_AMBER);

    if (g_ps_sums_n == 0) {
        DrawTextC("Henüz tarama yok", x + 82, y + 9, 7, COLOR_TEXT_DIM);
        return;
    }
    char b[64];
    snprintf(b, sizeof(b), "%d hedef", g_ps_sums_n);
    DrawTextC(b, x + 78, y + 9, 7, COLOR_TEXT_DIM);
    DrawRectangle(x + 6, y + 22, w - 12, 1, ui_alpha(COLOR_BORDER, 100));

    int top = y + 26;
    int rows = h - 30;
    float content = (float)g_ps_sums_n * PS_UI_TARGET_H;
    float max_sc = content - (float)rows;
    if (max_sc < 0) max_sc = 0;
    if (g_ps_sum_scroll > max_sc) g_ps_sum_scroll = max_sc;

    Rectangle area = {(float)x, (float)top, (float)w, (float)rows};
    if (!g_ps_input_locked && CheckCollisionPointRec(GetMousePosition(), area) &&
        max_sc > 0) {
        g_ps_sum_scroll -= GetMouseWheelMove() * 30;
        if (g_ps_sum_scroll < 0) g_ps_sum_scroll = 0;
        if (g_ps_sum_scroll > max_sc) g_ps_sum_scroll = max_sc;
    }

    BeginScissorModeScaled(x + 1, top, w - 2, rows);
    for (int i = 0; i < g_ps_sums_n; i++) {
        int ry = top + (int)(i * PS_UI_TARGET_H - g_ps_sum_scroll);
        if (ry > top + rows || ry + PS_UI_TARGET_H < top) continue;

        Rectangle row = {(float)(x + 5), (float)ry, (float)(w - 10),
                         PS_UI_TARGET_H - 4};
        int sel = (i == g_ps_sel_target);
        int hov = CheckCollisionPointRec(GetMousePosition(), row);
        DrawRectangleRounded(row, 0.12f, 5,
                             sel ? ui_alpha(COLOR_ACCENT, 30)
                                 : (hov ? (Color){255, 255, 255, 10}
                                        : (Color){255, 255, 255, 4}));
        if (sel)
            DrawRectangleRoundedLinesEx(row, 0.12f, 5, 1.0f,
                                        ui_alpha(COLOR_ACCENT, 110));

        DrawTextC(g_ps_sums[i].target_ip, (int)row.x + 8, (int)row.y + 5, 9,
                  COLOR_TEXT);
        const char *st = g_ps_sums[i].versioning
                             ? "sürüm tespiti"
                             : (g_ps_sums[i].is_scanning
                                    ? "taranıyor"
                                    : (g_ps_sums[i].cancelled ? "iptal"
                                                              : "tamamlandı"));
        Color stc = (g_ps_sums[i].versioning || g_ps_sums[i].is_scanning)
                        ? COLOR_ACCENT2
                        : (g_ps_sums[i].cancelled ? COLOR_RED : COLOR_GREEN);
        draw_led((float)(row.x + 10), (float)(row.y + 22), 2.5f, stc,
                 g_ps_sums[i].is_scanning);
        DrawTextC(st, (int)row.x + 18, (int)row.y + 18, 7, stc);

        /* açık port vurgusu */
        char oc[32];
        snprintf(oc, sizeof(oc), "%d açık", g_ps_sums[i].open_count);
        DrawTextC(oc, (int)(row.x + 96), (int)row.y + 5, 8,
                  g_ps_sums[i].open_count ? COLOR_GREEN : COLOR_TEXT_DIM);

        int bx = (int)(row.x + 150);
        if (g_ps_sums[i].total_vulns_found > 0) {
            char vb[48];
            snprintf(vb, sizeof(vb), "%d CVE · CVSS %.1f",
                     g_ps_sums[i].total_vulns_found, g_ps_sums[i].max_cvss);
            ps_badge(&bx, (int)row.y + 4, vb,
                     ps_cvss_color(g_ps_sums[i].max_cvss));
            if (g_ps_sums[i].crit_vuln_count > 0) {
                char cb[24];
                snprintf(cb, sizeof(cb), "%d KRİTİK",
                         g_ps_sums[i].crit_vuln_count);
                ps_badge(&bx, (int)row.y + 4, cb, COLOR_RED);
            }
        }
        if (g_ps_sums[i].degraded_mask & PS_DEGRADE_CONNECT)
            ps_badge(&bx, (int)row.y + 4, "CONNECT'E DÜŞTÜ", COLOR_RED);
        if (g_ps_sums[i].degraded_mask & PS_DEGRADE_MAC)
            ps_badge(&bx, (int)row.y + 4, "MAC SPOOF YOK", COLOR_AMBER);
        if (g_ps_sums[i].degraded_mask & PS_DEGRADE_RAW)
            ps_badge(&bx, (int)row.y + 4, "RAW KISITLI", COLOR_AMBER);
        if (g_ps_sums[i].results_overflow) {
            char ob[64];
            snprintf(ob, sizeof(ob), "+%d gösterilmiyor",
                     g_ps_sums[i].results_overflow);
            ps_badge(&bx, (int)row.y + 4, ob, COLOR_ORANGE);
        }

        /* ilerleme çubuğu */
        float pw = row.width - 16;
        float frac = 0.0f;
        if (g_ps_sums[i].total_target_ports > 0)
            frac = (float)g_ps_sums[i].total_scanned /
                   (float)g_ps_sums[i].total_target_ports;
        if (frac > 1.0f) frac = 1.0f;
        Rectangle pbg = {row.x + 8, row.y + 30, pw, 3};
        DrawRectangleRounded(pbg, 0.6f, 4, (Color){255, 255, 255, 14});
        if (frac > 0.0f)
            DrawRectangleRounded((Rectangle){pbg.x, pbg.y, pw * frac, 3},
                                 0.6f, 4,
                                 g_ps_sums[i].is_scanning ? COLOR_ACCENT2
                                                          : COLOR_GREEN);

        if (hov && !g_ps_input_locked &&
            IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
            g_ps_sel_target = i;
            g_ps_sel_port = 0;
            g_ps_port_scroll = 0;
            g_ps_cve_scroll = 0;
        }
    }
    EndScissorMode();
    if (max_sc > 0)
        draw_custom_scrollbar((float)(x + w - 6), (float)top, 5, (float)rows,
                              content, &g_ps_sum_scroll);
}

static void ps_draw_detail(int x, int y, int w, int h) {
    DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                     COLOR_SURFACE, ui_alpha(COLOR_BORDER, 120));

    if (g_ps_sums_n == 0) {
        DrawTextC("Hedef seçin ve taramayı başlatın", x + 12, y + 12, 9,
                  COLOR_TEXT_DIM);
        DrawTextC("Keşfedilen cihazları işaretleyebilir veya serbest metinle",
                  x + 12, y + 28, 7, ui_alpha(COLOR_TEXT_DIM, 160));
        DrawTextC("IP / CIDR / aralık girebilirsiniz.", x + 12, y + 40, 7,
                  ui_alpha(COLOR_TEXT_DIM, 160));
        return;
    }

    PortScanTargetSummary *s = &g_ps_sums[g_ps_sel_target];

    DrawTextC(s->target_ip, x + 10, y + 8, 11, COLOR_TEXT);
    DrawTextC(portscan_type_name(s->scan_type),
              x + 10 + ui_text_w(s->target_ip, 11) + 12, y + 10, 8,
              COLOR_TEXT_DIM);

    /* Sağ üst filtre düğmesi: Yalnız CVE'li portlar */
    char flbl[48];
    snprintf(flbl, sizeof(flbl), "Yalnız CVE'li (%d)",
             g_ps_view.vuln_ports_count);
    int fw = ui_text_w(flbl, 8) + 16;
    Rectangle fbtn = {(float)(x + w - fw - 10), (float)(y + 6), (float)fw, 16};
    if (ps_chip(fbtn, flbl, g_ps_cve_only,
                g_ps_view.total_vulns_found > 0 ? COLOR_RED : COLOR_ACCENT2, 1)) {
        g_ps_cve_only = !g_ps_cve_only;
        g_ps_port_scroll = 0;
        g_ps_cve_scroll = 0;
    }

    int bx = x + 10 + ui_text_w(s->target_ip, 11) +
             ui_text_w(portscan_type_name(s->scan_type), 8) + 22;
    int bx_lim = (int)fbtn.x - 8;

    if (g_ps_view.total_vulns_found > 0) {
        char vsum[56];
        snprintf(vsum, sizeof(vsum), "%d CVE · maks %.1f",
                 g_ps_view.total_vulns_found, g_ps_view.max_cvss);
        if (bx + ui_text_w(vsum, 7) + 12 <= bx_lim)
            ps_badge(&bx, y + 8, vsum, ps_cvss_color(g_ps_view.max_cvss));
        if (g_ps_view.crit_vuln_count > 0) {
            char cb[24];
            snprintf(cb, sizeof(cb), "%d KRİTİK", g_ps_view.crit_vuln_count);
            if (bx + ui_text_w(cb, 7) + 12 <= bx_lim)
                ps_badge(&bx, y + 8, cb, COLOR_RED);
        }
        if (g_ps_view.high_vuln_count > 0) {
            char hb[24];
            snprintf(hb, sizeof(hb), "%d YÜKSEK", g_ps_view.high_vuln_count);
            if (bx + ui_text_w(hb, 7) + 12 <= bx_lim)
                ps_badge(&bx, y + 8, hb, COLOR_ORANGE);
        }
    }
    if ((s->degraded_mask & PS_DEGRADE_CONNECT) &&
        bx + ui_text_w("RAW YOK: CONNECT İLE TARANDI", 7) + 12 <= bx_lim)
        ps_badge(&bx, y + 8, "RAW YOK: CONNECT İLE TARANDI", COLOR_RED);
    if ((s->degraded_mask & PS_DEGRADE_MAC) &&
        bx + ui_text_w("MAC SPOOF UYGULANAMADI", 7) + 12 <= bx_lim)
        ps_badge(&bx, y + 8, "MAC SPOOF UYGULANAMADI", COLOR_AMBER);
    if ((s->degraded_mask & PS_DEGRADE_RAW) &&
        bx + ui_text_w("RAW/ICMP KISITLI", 7) + 12 <= bx_lim)
        ps_badge(&bx, y + 8, "RAW/ICMP KISITLI", COLOR_AMBER);
    if (s->results_overflow) {
        char ob[96];
        snprintf(ob, sizeof(ob), "%d port daha bulundu, gösterilmiyor",
                 s->results_overflow);
        if (bx + ui_text_w(ob, 7) + 12 <= bx_lim)
            ps_badge(&bx, y + 8, ob, COLOR_ORANGE);
    }

    /* istatistik satırı */
    char line[300];
    snprintf(line, sizeof(line),
             "açık %d   kapalı %d   filtered %d   open|filtered %d   zafiyetli port %d (%d CVE)   taranan %d/%d   %.1fs   %.0f pps",
             s->open_count, s->closed_count, s->filtered_count,
             s->open_filtered_count, g_ps_view.vuln_ports_count,
             g_ps_view.total_vulns_found, s->total_scanned,
             s->total_target_ports, s->scan_time_sec, g_ps_view.actual_pps);
    ps_text_clip(x + 10, y + 26, 7, COLOR_TEXT_SEC, w - 20, line);

    DrawRectangle(x + 6, y + 40, w - 12, 1, ui_alpha(COLOR_BORDER, 100));

    /* başlıklar: VERSİYON ve ayrı CVE / CVSS sütunu */
    int hy = y + 46;
    int prot = (s->scan_type == PS_SCAN_IP_PROTO);
    DrawTextC(prot ? "PROTO" : "PORT", x + 12, hy, 7, COLOR_TEXT_DIM);
    DrawTextC("SERVİS", x + 52, hy, 7, COLOR_TEXT_DIM);
    DrawTextC("VERSİYON", x + 114, hy, 7, COLOR_ACCENT2);
    DrawTextC("CVE / CVSS", x + 276, hy, 7, COLOR_RED);
    DrawTextC("DURUM", x + 424, hy, 7, COLOR_TEXT_DIM);
    DrawTextC("YÖNTEM", x + 492, hy, 7, COLOR_TEXT_DIM);
    DrawTextC("RTT", x + 562, hy, 7, COLOR_TEXT_DIM);
    DrawTextC("TTL", x + 600, hy, 7, COLOR_TEXT_DIM);
    DrawTextC("BANNER / BİLGİ", x + 634, hy, 7, COLOR_TEXT_DIM);
    DrawRectangle(x + 6, hy + 12, w - 12, 1, ui_alpha(COLOR_BORDER, 60));

    int top = hy + 16;

    /* Görünür satır indekslerini hazırla (Yalnız CVE'li filtresi dahil) */
    int vis_idx[PS_MAX_RESULTS];
    int vis_n = 0;
    for (int i = 0; i < g_ps_view.ports_count && vis_n < PS_MAX_RESULTS; i++) {
        if (g_ps_cve_only && g_ps_view.ports[i].vuln_count <= 0) continue;
        vis_idx[vis_n++] = i;
    }

    if (g_ps_view.ports_count == 0) {
        if (s->versioning)
            DrawTextC("Sürüm tespiti ve CVE eşleştirmesi yapılıyor...",
                      x + 12, top + 4, 8, COLOR_ACCENT2);
        else if (s->is_scanning)
            DrawTextC("Taranıyor...", x + 12, top + 4, 8, COLOR_TEXT_DIM);
        else
            DrawTextC("İlgi çekici port bulunamadı (açık / open|filtered / unfiltered)",
                      x + 12, top + 4, 8, COLOR_TEXT_DIM);
        return;
    }

    if (vis_n == 0) {
        DrawTextC("Bu hedefte eşleşen offline CVE bulunan port yok (filtreyi kapatarak tüm portları görebilirsiniz).",
                  x + 12, top + 6, 8, COLOR_TEXT_DIM);
        return;
    }

    /* Seçili portun görünür listede geçerli olduğundan emin ol */
    int sel_valid = 0;
    for (int vi = 0; vi < vis_n; vi++) {
        if (vis_idx[vi] == g_ps_sel_port) { sel_valid = 1; break; }
    }
    if (!sel_valid) {
        g_ps_sel_port = vis_idx[0];
        g_ps_cve_scroll = 0;
    }

    PortResult *selp = &g_ps_view.ports[g_ps_sel_port];
    int card_h = (selp->vuln_count > 0) ? 156 : 66;
    if (card_h > h - (top - y) - 70) {
        card_h = h - (top - y) - 70;
        if (card_h < 62) card_h = 62;
    }
    int rows_h = h - (top - y) - card_h - 8;
    if (rows_h < PS_UI_ROW_H) rows_h = PS_UI_ROW_H;

    float content = (float)vis_n * PS_UI_ROW_H;
    float max_sc = content - (float)rows_h;
    if (max_sc < 0) max_sc = 0;
    if (g_ps_port_scroll > max_sc) g_ps_port_scroll = max_sc;

    Rectangle area = {(float)x, (float)top, (float)w, (float)rows_h};
    if (!g_ps_input_locked && CheckCollisionPointRec(GetMousePosition(), area) &&
        max_sc > 0) {
        g_ps_port_scroll -= GetMouseWheelMove() * 30;
        if (g_ps_port_scroll < 0) g_ps_port_scroll = 0;
        if (g_ps_port_scroll > max_sc) g_ps_port_scroll = max_sc;
    }

    BeginScissorModeScaled(x + 2, top, w - 6, rows_h);
    for (int vi = 0; vi < vis_n; vi++) {
        int idx = vis_idx[vi];
        PortResult *p = &g_ps_view.ports[idx];
        int ry = top + (int)(vi * PS_UI_ROW_H - g_ps_port_scroll);
        if (ry > top + rows_h || ry + PS_UI_ROW_H < top) continue;

        int row_hov = !g_ps_input_locked &&
                      CheckCollisionPointRec(GetMousePosition(),
                                             (Rectangle){(float)(x + 4), (float)ry,
                                                         (float)(w - 10), PS_UI_ROW_H});
        if (vi & 1)
            DrawRectangle(x + 4, ry, w - 10, PS_UI_ROW_H,
                          (Color){255, 255, 255, 4});
        if (p->vuln_count > 0 && idx != g_ps_sel_port)
            DrawRectangle(x + 4, ry, w - 10, PS_UI_ROW_H,
                          ui_alpha(cve_severity_color(p->vulns[0].severity), 12));
        if (idx == g_ps_sel_port)
            DrawRectangle(x + 4, ry, w - 10, PS_UI_ROW_H,
                          ui_alpha(COLOR_ACCENT, 26));
        else if (row_hov)
            DrawRectangle(x + 4, ry, w - 10, PS_UI_ROW_H,
                          (Color){255, 255, 255, 8});

        if (p->vuln_count > 0)
            DrawRectangle(x + 4, ry + 1, 3, PS_UI_ROW_H - 2,
                          cve_severity_color(p->vulns[0].severity));

        if (row_hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
            if (g_ps_sel_port != idx) {
                g_ps_sel_port = idx;
                g_ps_cve_scroll = 0;
            }
        }

        char num[16];
        snprintf(num, sizeof(num), "%d", p->port);
        DrawTextC(num, x + 12, ry + 5, 8, COLOR_TEXT);

        ps_text_clip(x + 52, ry + 5, 8, COLOR_TEXT_SEC, 58, p->service);

        /* VERSİYON: ürün + sürüm, güven oranına göre renkli */
        char ver[128];
        if (p->product[0] && p->version[0])
            snprintf(ver, sizeof(ver), "%s %s", p->product, p->version);
        else if (p->product[0])
            snprintf(ver, sizeof(ver), "%s", p->product);
        else if (p->version[0])
            snprintf(ver, sizeof(ver), "%s", p->version);
        else
            snprintf(ver, sizeof(ver), "-");
        Color vc = COLOR_TEXT_DIM;
        if (p->version_confidence >= 90)      vc = COLOR_GREEN;
        else if (p->version_confidence >= 70) vc = COLOR_TEXT_SEC;
        else if (p->version_confidence > 0)   vc = COLOR_AMBER;
        if (p->is_ssl)
            DrawCircle(x + 108, ry + 9, 3, COLOR_SOFT_ORANGE);
        ps_text_clip(x + 114, ry + 5, 7, vc, 156, ver);

        /* CVE / CVSS ayrı sütunu */
        if (p->vuln_count > 0) {
            Color vcve = cve_severity_color(p->vulns[0].severity);
            char score[12];
            snprintf(score, sizeof(score), "%.1f", p->vulns[0].cvss);
            int sw = ui_text_w(score, 7) + 8;
            DrawRectangleRounded((Rectangle){(float)(x + 276), (float)(ry + 3),
                                             (float)sw, 13},
                                 0.4f, 4, ui_alpha(vcve, 38));
            DrawRectangleRoundedLinesEx(
                (Rectangle){(float)(x + 276), (float)(ry + 3), (float)sw, 13},
                0.4f, 4, 1.0f, ui_alpha(vcve, 170));
            DrawTextC(score, x + 280, ry + 6, 7, vcve);

            char cid[48];
            if (p->vuln_count > 1)
                snprintf(cid, sizeof(cid), "%s +%d",
                         p->vulns[0].cve_id, p->vuln_count - 1);
            else
                snprintf(cid, sizeof(cid), "%s", p->vulns[0].cve_id);
            ps_text_clip(x + 276 + sw + 5, ry + 5, 7, vcve, 144 - sw - 6, cid);
        } else if (p->version[0]) {
            DrawTextC("temiz", x + 276, ry + 5, 7, ui_alpha(COLOR_GREEN, 160));
        } else {
            DrawTextC("-", x + 276, ry + 5, 7, COLOR_TEXT_DIM);
        }

        Color sc = ps_status_color(p->status);
        DrawTextC(portscan_status_name(p->status), x + 424, ry + 5, 7, sc);

        const char *mth = portscan_method_name(p->actual_method);
        Color mc = (p->actual_method == PS_METHOD_CONNECT &&
                    (s->degraded_mask & PS_DEGRADE_CONNECT))
                       ? COLOR_RED
                       : COLOR_TEXT_DIM;
        DrawTextC(mth, x + 492, ry + 5, 7, mc);

        char rtt[24];
        if (p->rtt_ms > 0.0) snprintf(rtt, sizeof(rtt), "%.1f", p->rtt_ms);
        else                 snprintf(rtt, sizeof(rtt), "-");
        DrawTextC(rtt, x + 562, ry + 5, 7, COLOR_TEXT_SEC);

        char ttl[12];
        if (p->ttl > 0) snprintf(ttl, sizeof(ttl), "%d", p->ttl);
        else            snprintf(ttl, sizeof(ttl), "-");
        DrawTextC(ttl, x + 600, ry + 5, 7, COLOR_TEXT_SEC);

        /* BANNER / BİLGİ: CVE tarafından ezilmez */
        int bmaxw = w - 648;
        const char *txt = p->info[0] ? p->info : p->banner;
        ps_text_clip(x + 634, ry + 5, 7,
                     txt[0] ? COLOR_TEXT_SEC : COLOR_TEXT_DIM, bmaxw,
                     txt[0] ? txt : "-");
    }
    EndScissorMode();
    if (max_sc > 0)
        draw_custom_scrollbar((float)(x + w - 6), (float)top, 5, (float)rows_h,
                              content, &g_ps_port_scroll);

    /* --- Seçili port zafiyet & detay kartı --- */
    selp = &g_ps_view.ports[g_ps_sel_port];
    Rectangle card = {(float)(x + 8), (float)(y + h - card_h),
                      (float)(w - 16), (float)(card_h - 6)};
    Color card_bd = (selp->vuln_count > 0)
                        ? ui_alpha(cve_severity_color(selp->vulns[0].severity), 140)
                        : ui_alpha(COLOR_ACCENT, 90);
    DrawRectangleRounded(card, 0.05f, 6, (Color){255, 255, 255, 5});
    DrawRectangleRoundedLinesEx(card, 0.05f, 6, 1.0f, card_bd);

    char l1[192];
    snprintf(l1, sizeof(l1), "%d/%s  ·  %.20s  ·  %.20s", selp->port,
             prot ? "proto" : "tcp", selp->service,
             portscan_status_name(selp->status));
    ps_text_clip((int)card.x + 8, (int)card.y + 6, 8, COLOR_TEXT,
                 (int)card.width - 16, l1);

    int cbx = (int)card.x + 8 + ui_text_w(l1, 8) + 10;
    int cb_lim = (int)(card.x + card.width) - 8;
    if (selp->is_ssl && cbx + ui_text_w("TLS", 7) + 10 <= cb_lim)
        ps_badge(&cbx, (int)card.y + 4, "TLS", COLOR_SOFT_ORANGE);
    if (selp->is_auth_required && cbx + ui_text_w("AUTH", 7) + 10 <= cb_lim)
        ps_badge(&cbx, (int)card.y + 4, "AUTH", COLOR_AMBER);
    if (selp->version_confidence > 0) {
        char vb[32];
        snprintf(vb, sizeof(vb), "güven %%%d", selp->version_confidence);
        if (cbx + ui_text_w(vb, 7) + 10 <= cb_lim)
            ps_badge(&cbx, (int)card.y + 4, vb,
                     selp->version_confidence >= 90 ? COLOR_GREEN : COLOR_AMBER);
    }
    if (selp->vuln_count > 0) {
        char vc[48];
        snprintf(vc, sizeof(vc), "%d CVE · maks CVSS %.1f",
                 selp->vuln_count, selp->vulns[0].cvss);
        if (cbx + ui_text_w(vc, 7) + 10 <= cb_lim)
            ps_badge(&cbx, (int)card.y + 4, vc,
                     cve_severity_color(selp->vulns[0].severity));
    }

    /* 2. satır: ürün/sürüm + banner/bilgi (CVE varken de görünür) */
    char l2[320];
    const char *bn = selp->info[0] ? selp->info
                                   : (selp->banner[0] ? selp->banner : "");
    if (selp->product[0] || selp->version[0]) {
        if (bn[0])
            snprintf(l2, sizeof(l2), "%.55s %.30s  ·  %.180s",
                     selp->product, selp->version, bn);
        else
            snprintf(l2, sizeof(l2), "%.55s %.30s",
                     selp->product, selp->version);
    } else if (bn[0]) {
        snprintf(l2, sizeof(l2), "%.220s", bn);
    } else {
        snprintf(l2, sizeof(l2), "sürüm bilgisi alınamadı");
    }
    ps_text_clip((int)card.x + 8, (int)card.y + 21, 7,
                 (selp->product[0] || selp->version[0]) ? COLOR_TEXT_SEC
                                                        : COLOR_TEXT_DIM,
                 (int)card.width - 16, l2);

    if (selp->vuln_count <= 0) {
        const char *note = selp->version[0]
            ? "Bilinen offline CVE eşleşmesi yok (doğrulanmış sürüm kontrol edildi)"
            : "Sürüm tespit edilemediği için CVE eşleştirmesi yapılmadı";
        ps_text_clip((int)card.x + 8, (int)card.y + 37, 7,
                     selp->version[0] ? ui_alpha(COLOR_GREEN, 180)
                                      : COLOR_TEXT_DIM,
                     (int)card.width - 16, note);
        return;
    }

    /* 3. bölüm: tüm eşleşen CVE'lerin kaydırılabilir listesi */
    int ctop = (int)card.y + 36;
    DrawRectangle((int)card.x + 6, ctop - 3, (int)card.width - 12, 1,
                  ui_alpha(COLOR_BORDER, 70));
    int ch = (int)(card.y + card.height) - ctop - 4;
    if (ch < 24) return;

    const int item_h = 34;
    float ccontent = (float)selp->vuln_count * item_h;
    float cmax = ccontent - (float)ch;
    if (cmax < 0) cmax = 0;
    if (g_ps_cve_scroll > cmax) g_ps_cve_scroll = cmax;

    Rectangle carea = {card.x + 4, (float)ctop, card.width - 8, (float)ch};
    if (!g_ps_input_locked && CheckCollisionPointRec(GetMousePosition(), carea) &&
        cmax > 0) {
        g_ps_cve_scroll -= GetMouseWheelMove() * 26;
        if (g_ps_cve_scroll < 0) g_ps_cve_scroll = 0;
        if (g_ps_cve_scroll > cmax) g_ps_cve_scroll = cmax;
    }

    BeginScissorModeScaled((int)card.x + 4, ctop, (int)card.width - 14, ch);
    for (int k = 0; k < selp->vuln_count; k++) {
        const VulnerabilityNote *vn = &selp->vulns[k];
        int iy = ctop + (int)(k * item_h - g_ps_cve_scroll);
        if (iy > ctop + ch || iy + item_h < ctop) continue;

        Color sc = cve_severity_color(vn->severity);
        if (k > 0)
            DrawRectangle((int)card.x + 8, iy, (int)card.width - 24, 1,
                          ui_alpha(COLOR_BORDER, 40));

        int ix = (int)card.x + 8;
        int ixlim = (int)(card.x + card.width) - 16;

        /* Şiddet rozeti + CVSS rozeti + CVE kimliği + aralık + açıklama */
        ps_badge(&ix, iy + 3, ps_cve_sev_tr(vn->severity), sc);

        char cvss_s[20];
        snprintf(cvss_s, sizeof(cvss_s), "CVSS %.1f", vn->cvss);
        ps_badge(&ix, iy + 3, cvss_s, sc);

        DrawTextC(vn->cve_id, ix, iy + 5, 8, COLOR_TEXT);
        ix += ui_text_w(vn->cve_id, 8) + 8;

        if (vn->affected_range[0] && ix + 60 < ixlim) {
            char rb[80];
            snprintf(rb, sizeof(rb), "[%s]", vn->affected_range);
            int rw = ui_text_w(rb, 7);
            if (rw > 180) rw = 180;
            ps_text_clip(ix, iy + 6, 7, COLOR_TEXT_DIM, rw, rb);
            ix += rw + 8;
        }

        if (ix + 40 < ixlim)
            ps_text_clip(ix, iy + 6, 7, COLOR_TEXT_SEC, ixlim - ix,
                         vn->description);

        /* 2. satır: düzeltme önerisi */
        char rec[300];
        snprintf(rec, sizeof(rec), "Öneri: %s",
                 vn->recommendation[0] ? vn->recommendation : "-");
        ps_text_clip((int)card.x + 12, iy + 19, 7, ui_alpha(COLOR_ACCENT2, 220),
                     (int)card.width - 28, rec);
    }
    EndScissorMode();
    if (cmax > 0)
        draw_custom_scrollbar(card.x + card.width - 8, (float)ctop, 5,
                              (float)ch, ccontent, &g_ps_cve_scroll);
}

/* ================= Ana giriş ================= */
void draw_panel_sonar(int W, int H) {
    if (!g_ps_init_done) {
        g_ps_init_done = 1;
        memset(&g_ps_view, 0, sizeof(g_ps_view));
        ps_resolve_spec();
    }

    int y = GUI_CONTENT_Y;
    int h = H - y - 12;
    int left_w = 392;
    int gap = 12;

    /* Açılır liste açıkken alttaki tüm kontroller etkileşimsiz kalır. */
    g_ps_input_locked = g_ps_combo_open;

    ps_sync_results();
    ps_draw_left(12, y, left_w, h);
    ps_draw_target_list(12 + left_w + gap, y, W - left_w - gap - 24, 178);

    int dy = y + 178 + gap;
    ps_draw_detail(12 + left_w + gap, dy, W - left_w - gap - 24, h - 178 - gap);

    /* En üst katman: opak açılır liste. */
    ps_combo_overlay();

    /* Durum mesajı (6 sn) */
    if (g_ps_msg[0] && GetTime() - g_ps_msg_ts < 6.0) {
        int mw = ui_text_w(g_ps_msg, 8) + 20;
        int mx = 12 + left_w + gap;
        int my = H - 12 - 24;
        Color mc = (strstr(g_ps_msg, "başlatıldı") || strstr(g_ps_msg, "Durdurma") ||
                    strstr(g_ps_msg, "yenilendi"))
                       ? COLOR_GREEN : COLOR_ACCENT2;
        if (strstr(g_ps_msg, "Geçersiz") || strstr(g_ps_msg, "seçilmedi") ||
            strstr(g_ps_msg, "başlatılamadı") || strstr(g_ps_msg, "sınırı") ||
            strstr(g_ps_msg, "bulunamadı"))
            mc = COLOR_RED;
        DrawRectangleRounded((Rectangle){(float)mx, (float)my, (float)mw, 20},
                             0.5f, 6, (Color){20, 20, 22, 240});
        DrawRectangleRoundedLinesEx((Rectangle){(float)mx, (float)my,
                                               (float)mw, 20},
                                    0.5f, 6, 1.0f, ui_alpha(mc, 150));
        DrawTextC(g_ps_msg, mx + 10, my + 6, 8, mc);
    }

}
