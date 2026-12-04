/*
 * gui_aegis.c — AEGIS Otonom Mudahale & Kural Motoru (Mini SOAR) Arayuzu
 *
 * 3 alt sekme (Sonar / Audit / Arbiter tasarim diliyle birebir uyumlu):
 *  - KURALLAR      : Hazir playbook kurallari + canli kural olusturucu/duzenleyici
 *  - ONAY & GECMIS : Yari-otonom onay kuyrugu + sureli (TTL) geri alinabilir gecmis
 *  - BEYAZ LISTE   : Sistem kilitli (GW/Yerel) + kullanici dokunulmazlari + baseline MAC
 */
#include "gui_internal.h"

/* ===== Modul durumu ===== */
static int   g_ag_subtab = 0;         /* 0=KURALLAR, 1=ONAY & GECMIS, 2=BEYAZ LISTE */
static float g_ag_scroll_rules = 0.0f;
static float g_ag_scroll_pend  = 0.0f;
static float g_ag_scroll_hist  = 0.0f;
static float g_ag_scroll_safe  = 0.0f;
static float g_ag_scroll_base  = 0.0f;
static int   g_ag_hist_filter  = 0;   /* 0=TUMU, 1=AKTIF, 2=SIMULE, 3=GERI/SURE, 4=KORUNDU */

/* Bildirim seridi */
static char   g_ag_notice[160] = "";
static double g_ag_notice_ts   = -10.0;

/* Kural olusturucu / duzenleyici durumu */
static int       g_ed_open     = 0;
static AegisRule g_ed_rule;
static int       g_ed_edit_box = 0;   /* 0=yok, 1=name, 2=pattern */

/* Beyaz liste giris kutulari */
static char g_sf_val[64]  = "";
static char g_sf_note[64] = "";
static int  g_sf_edit     = 0;        /* 0=yok, 1=val, 2=note */

/* ===== Yardimcilar ===== */
static void ag_ui_msg(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_ag_notice, sizeof(g_ag_notice), fmt, ap);
    va_end(ap);
    g_ag_notice_ts = GetTime();
}

static Color ag_mode_color(AegisMode m) {
    switch (m) {
    case AEGIS_MODE_OFF:      return COLOR_TEXT_DIM;
    case AEGIS_MODE_DRYRUN:   return COLOR_SOFT_ORANGE;
    case AEGIS_MODE_APPROVAL: return COLOR_ACCENT2;
    case AEGIS_MODE_AUTO:     return COLOR_GREEN;
    default:                  return COLOR_TEXT_DIM;
    }
}

static Color ag_status_color(AegisEventStatus s) {
    switch (s) {
    case AEGIS_EV_PENDING:      return COLOR_ACCENT2;
    case AEGIS_EV_SIMULATED:    return COLOR_SOFT_ORANGE;
    case AEGIS_EV_ACTIVE:       return COLOR_GREEN;
    case AEGIS_EV_REVERTED:     return COLOR_TEXT_DIM;
    case AEGIS_EV_EXPIRED:      return COLOR_YELLOW;
    case AEGIS_EV_REJECTED:     return COLOR_TEXT_DIM;
    case AEGIS_EV_BLOCKED_SAFE: return COLOR_ACCENT2;
    case AEGIS_EV_FAILED:       return COLOR_RED;
    default:                    return COLOR_TEXT_SEC;
    }
}

static const char *ag_sev_label(int sev) {
    if (sev >= 4) return "KRİTİK";
    if (sev == 3) return "YÜKSEK+";
    if (sev == 2) return "ORTA+";
    return "DÜŞÜK+";
}

static void ag_fmt_ttl(int sec, char *out, size_t sz) {
    if (sec <= 0)        snprintf(out, sz, "Süresiz");
    else if (sec < 60)   snprintf(out, sz, "%ds", sec);
    else if (sec < 3600) snprintf(out, sz, "%d dk", sec / 60);
    else                 snprintf(out, sz, "%d sa", sec / 3600);
}

static void ag_fmt_hms(time_t ts, char *out, size_t sz) {
    struct tm tm_s;
    localtime_r(&ts, &tm_s);
    snprintf(out, sz, "%02d:%02d:%02d", tm_s.tm_hour, tm_s.tm_min, tm_s.tm_sec);
}

static void ag_fmt_trigger_summary(const AegisRule *r, char *out, size_t sz) {
    switch (r->trigger) {
    case AEGIS_TRG_IDS_ALERT:
        snprintf(out, sz, "WARDEN · %s · Güven ≥ %%%d%s%s",
                 ag_sev_label(r->min_sev), r->min_conf,
                 r->pattern[0] ? " · " : "", r->pattern);
        break;
    case AEGIS_TRG_NEW_DEVICE:
        snprintf(out, sz, "Yeni MAC (baseline sonrası)%s%s",
                 r->pattern[0] ? " · " : "", r->pattern);
        break;
    case AEGIS_TRG_DOMAIN:
        snprintf(out, sz, "Domain / SNI · %s",
                 r->pattern[0] ? r->pattern : "(tümü)");
        break;
    case AEGIS_TRG_SONAR_CVE:
        snprintf(out, sz, "SONAR · CVSS ≥ %.1f%s%s",
                 r->threshold_val,
                 r->pattern[0] ? " veya Port: " : "", r->pattern);
        break;
    case AEGIS_TRG_TRAFFIC_SPIKE:
        snprintf(out, sz, "Trafik ≥ %.0f KB/s (%.1f MB/s)",
                 r->threshold_val, r->threshold_val / 1024.0f);
        break;
    case AEGIS_TRG_NEW_CAMERA:
        snprintf(out, sz, "SENTINEL Yeni Kamera · Güven ≥ %%%d", r->min_conf);
        break;
    default:
        snprintf(out, sz, "-");
        break;
    }
}

static void ag_draw_action_pills(int x, int y, int max_x, unsigned acts,
                                 int dn_kbps, int up_kbps) {
    int cx = x;
    struct { unsigned bit; const char *lbl; Color col; } items[] = {
        { AEGIS_ACT_ARP_BLOCK,   "ARP KES", COLOR_RED },
        { AEGIS_ACT_RATE_LIMIT,  NULL,      COLOR_ACCENT2 },
        { AEGIS_ACT_ARBITER_BLK, "ARBITER", COLOR_ACCENT },
        { AEGIS_ACT_WATCHLIST,   "İZLEME",  COLOR_GREEN },
        { AEGIS_ACT_SONAR_SCAN,  "SONAR",   COLOR_SOFT_ORANGE },
        { AEGIS_ACT_PCAP_REC,    "PCAP",    COLOR_YELLOW },
        { AEGIS_ACT_NOTIFY,      "UYAR",    COLOR_TEXT_SEC },
    };
    char rl_buf[32];
    for (int i = 0; i < (int)(sizeof(items) / sizeof(items[0])); i++) {
        if (!(acts & items[i].bit)) continue;
        const char *lbl = items[i].lbl;
        if (items[i].bit == AEGIS_ACT_RATE_LIMIT) {
            snprintf(rl_buf, sizeof(rl_buf), "HIZ %.1f/%.1fM",
                     (double)(dn_kbps > 0 ? dn_kbps : 1000) / 1000.0,
                     (double)(up_kbps > 0 ? up_kbps : 500) / 1000.0);
            lbl = rl_buf;
        }
        int pw = ui_text_w(lbl, 7) + 10;
        if (cx + pw > max_x) break;
        cx += ui_pill_badge(cx, y, lbl, 7, items[i].col) + 4;
    }
}

static void ag_ed_start_new(void) {
    memset(&g_ed_rule, 0, sizeof(g_ed_rule));
    g_ed_rule.id           = 0;
    snprintf(g_ed_rule.name, sizeof(g_ed_rule.name), "Yeni Savunma Kuralı");
    g_ed_rule.enabled      = 1;
    g_ed_rule.trigger      = AEGIS_TRG_IDS_ALERT;
    g_ed_rule.min_sev      = 3;
    g_ed_rule.min_conf     = 65;
    g_ed_rule.threshold_val = 8.0f;
    g_ed_rule.actions      = AEGIS_ACT_WATCHLIST | AEGIS_ACT_RATE_LIMIT;
    g_ed_rule.rl_down_kbps = 1000;
    g_ed_rule.rl_up_kbps   = 500;
    g_ed_rule.ttl_sec      = 300;
    g_ed_rule.cooldown_sec = 60;
    g_ed_open              = 1;
    g_ed_edit_box          = 1;
}

/* ===== Sol Ortak Omurga Paneli ===== */
static void ag_draw_left_backbone(int x, int y, int w, int h,
                                  const AegisStats *st,
                                  const AegisEvent *events, int ev_n) {
    DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                     COLOR_PANEL, COLOR_BORDER);
    int cx = x + 12, cy = y + 12, cw = w - 24;

    /* Baslik + aktif mod LED'i */
    Color mc = ag_mode_color(st->mode);
    ui_section_header(cx, cy, cw, "AEGIS · OTONOM SAVUNMA", COLOR_ACCENT,
                      aegis_mode_name(st->mode), mc);
    cy += 18;

    /* 4 Calisma Modu Secici (2x2 ferah cip) */
    int bw = (cw - 6) / 2;
    const int bh = 22;
    if (ui_toggle_chip((Rectangle){(float)cx, (float)cy, (float)bw, (float)bh},
                       "KAPALI", st->mode == AEGIS_MODE_OFF, COLOR_TEXT_DIM, 1, 8)) {
        aegis_set_mode(AEGIS_MODE_OFF);
        ag_ui_msg("AEGIS durduruldu.");
    }
    if (ui_toggle_chip((Rectangle){(float)(cx + bw + 6), (float)cy, (float)bw, (float)bh},
                       "GÖZLEM (DRY-RUN)", st->mode == AEGIS_MODE_DRYRUN, COLOR_SOFT_ORANGE, 1, 7)) {
        aegis_set_mode(AEGIS_MODE_DRYRUN);
        ag_ui_msg("Gözlem modu: kurallar simüle edilir, ağa dokunulmaz.");
    }
    cy += bh + 5;
    if (ui_toggle_chip((Rectangle){(float)cx, (float)cy, (float)bw, (float)bh},
                       "ONAY BEKLE", st->mode == AEGIS_MODE_APPROVAL, COLOR_ACCENT2, 1, 8)) {
        aegis_set_mode(AEGIS_MODE_APPROVAL);
        ag_ui_msg("Yarı-otonom mod: eşleşen aksiyonlar onay kuyruğuna düşer.");
    }
    if (ui_toggle_chip((Rectangle){(float)(cx + bw + 6), (float)cy, (float)bw, (float)bh},
                       "TAM OTONOM", st->mode == AEGIS_MODE_AUTO, COLOR_GREEN, 1, 8)) {
        aegis_set_mode(AEGIS_MODE_AUTO);
        ag_ui_msg("Tam otonom aktif! Beyaz liste ve TTL korumaları devrede.");
    }
    cy += bh + 8;

    /* Aktif mod aciklama kutusu */
    const char *mdesc =
        (st->mode == AEGIS_MODE_OFF)
            ? "Motor pasif. Süreli engeller yine de zamanında açılır."
        : (st->mode == AEGIS_MODE_DRYRUN)
            ? "Güvenli test: eşleşmeler simüle edilip geçmişe yazılır."
        : (st->mode == AEGIS_MODE_APPROVAL)
            ? "Yarı-otonom: her müdahale tek tık onayınızı bekler."
            : "Otonom savunma aktif: kurallar anında uygulanır (geri alınabilir).";
    DrawRectangleRounded((Rectangle){(float)cx, (float)cy, (float)cw, 24},
                         0.18f, 4, ui_alpha(mc, 22));
    DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)cy, (float)cw, 24},
                                0.18f, 4, 1.0f, ui_alpha(mc, 110));
    draw_led((float)(cx + 10), (float)(cy + 12), 2.8f, mc, st->mode != AEGIS_MODE_OFF);
    ui_clip_text(cx + 20, cy + 8, 7, COLOR_TEXT_SEC, cw - 26, mdesc);
    cy += 32;

    /* 2x2 Canli Metrik Kartlari (52px ferah yukseklik) */
    const int kh = 52;
    char v1[24], v2[24], v3[24], v4[24], s1[32], s4[32];
    snprintf(v1, sizeof(v1), "%d / %d", st->enabled_rules, st->rule_count);
    snprintf(s1, sizeof(s1), "kayıtlı playbook");
    snprintf(v2, sizeof(v2), "%d", st->pending_count);
    snprintf(v3, sizeof(v3), "%d", st->active_count);
    snprintf(v4, sizeof(v4), "%llu", (unsigned long long)st->total_triggers);
    snprintf(s4, sizeof(s4), "%llu uyg · %llu geri",
             (unsigned long long)st->total_auto_applied,
             (unsigned long long)st->total_reverted);

    draw_stat_card((Rectangle){(float)cx, (float)cy, (float)bw, (float)kh},
                   "AKTİF KURAL", v1, COLOR_TEXT, s1);
    draw_stat_card((Rectangle){(float)(cx + bw + 6), (float)cy, (float)bw, (float)kh},
                   "ONAY BEKLEYEN", v2, st->pending_count > 0 ? COLOR_ACCENT2 : COLOR_TEXT_DIM,
                   st->pending_count > 0 ? "aksiyon hazır" : "kuyruk boş");
    cy += kh + 7;
    draw_stat_card((Rectangle){(float)cx, (float)cy, (float)bw, (float)kh},
                   "AKTİF MÜDAHALE", v3, st->active_count > 0 ? COLOR_RED : COLOR_GREEN,
                   st->active_count > 0 ? "geri alınabilir" : "engel yok");
    draw_stat_card((Rectangle){(float)(cx + bw + 6), (float)cy, (float)bw, (float)kh},
                   "TOPLAM TETİK", v4, COLOR_SOFT_ORANGE, s4);
    cy += kh + 12;

    /* Acil Durum Freni & Baseline Kontrolleri */
    ui_section_header(cx, cy, cw, "EMNİYET & KONTROL", COLOR_ACCENT2, "", COLOR_TEXT_DIM);
    cy += 16;

    if (ui_action_btn((Rectangle){(float)cx, (float)cy, (float)cw, 24},
                      "TÜM MÜDAHALELERİ GERİ AL (ACİL FREN)",
                      COLOR_RED, st->active_count > 0, 8)) {
        int n = aegis_revert_all_active();
        blocklist_refresh();
        ag_ui_msg("Acil fren: %d aktif AEGIS müdahalesi geri alındı.", n);
    }
    cy += 30;

    char base_lbl[36];
    snprintf(base_lbl, sizeof(base_lbl), "BASELINE (%d MAC)", st->baseline_count);
    if (ui_action_btn((Rectangle){(float)cx, (float)cy, (float)bw, 22},
                      base_lbl, COLOR_ACCENT2, g_scan.device_count > 0, 7)) {
        aegis_refresh_baseline(&g_scan);
        ag_ui_msg("Mevcut %d cihaz baseline olarak kaydedildi.", g_scan.device_count);
    }
    if (ui_action_btn((Rectangle){(float)(cx + bw + 6), (float)cy, (float)bw, 22},
                      "VARSAYILAN KURALLAR", COLOR_TEXT_SEC, 1, 7)) {
        aegis_reset_default_rules();
        g_ed_open = 0;
        ag_ui_msg("6 hazır playbook kuralı geri yüklendi.");
    }
    cy += 28;

    /* Durum bildirimi (varsa) */
    if (g_ag_notice[0] && (GetTime() - g_ag_notice_ts) < 5.0) {
        ui_clip_text(cx, cy, 7, COLOR_GREEN, cw, g_ag_notice);
        cy += 14;
    }

    /* Alt Kutu: Son Tetiklemeler Mini Akisi */
    cy += 4;
    ui_section_header(cx, cy, cw, "SON TETİKLEMELER", COLOR_SOFT_ORANGE,
                      ev_n > 0 ? "en yeni üstte" : "boş", COLOR_TEXT_DIM);
    cy += 15;

    int feed_h = (y + h - 12) - cy;
    if (feed_h >= 44) {
        Rectangle fr = {(float)cx, (float)cy, (float)cw, (float)feed_h};
        DrawRectangleRounded(fr, 0.04f, 5, COLOR_TERMINAL_BG);
        DrawRectangleRoundedLinesEx(fr, 0.04f, 5, 1.0f, ui_alpha(COLOR_BORDER, 120));

        if (ev_n == 0) {
            ui_clip_text(cx + 8, cy + 10, 8, COLOR_TEXT_DIM, cw - 16,
                         "Henüz kural tetiklenmedi.");
            ui_clip_text(cx + 8, cy + 24, 7, COLOR_TEXT_DIM, cw - 16,
                         "Kurallar sekmesinden TEST ile deneyebilirsiniz.");
        } else {
            BeginScissorModeScaled(cx + 2, cy + 2, cw - 4, feed_h - 4);
            int fy = cy + 6;
            for (int i = 0; i < ev_n && fy + 26 <= cy + feed_h; i++) {
                const AegisEvent *e = &events[i];
                Color sc = ag_status_color(e->status);
                char hms[12];
                ag_fmt_hms(e->created_ts, hms, sizeof(hms));
                DrawCircle(cx + 10, fy + 5, 2.5f, sc);
                DrawTextC(hms, cx + 18, fy + 1, 7, COLOR_TEXT_DIM);
                ui_clip_text(cx + 62, fy + 1, 7, COLOR_TEXT, cw - 68, e->rule_name);
                char sub[128];
                snprintf(sub, sizeof(sub), "%s · %s", e->target_ip, aegis_status_name(e->status));
                ui_clip_text(cx + 18, fy + 13, 7, sc, cw - 24, sub);
                fy += 28;
            }
            EndScissorMode();
        }
    }
}

/* ===== Kural Olusturucu / Duzenleyici Karti ===== */
static int ag_draw_rule_editor(int x, int y, int w) {
    const int eh = 212;
    Rectangle r = {(float)x, (float)y, (float)w, (float)eh};
    DrawRectangleRounded(r, 0.03f, 6, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx(r, 0.03f, 6, 1.0f, ui_alpha(COLOR_ACCENT2, 175));

    int cx = x + 12, cy = y + 10, cw = w - 24;
    ui_section_header(cx, cy, cw,
                      g_ed_rule.id > 0 ? "KURAL DÜZENLE" : "YENİ PLAYBOOK KURALI",
                      COLOR_ACCENT2, "EĞER -> YAP", COLOR_TEXT_DIM);
    cy += 18;

    /* Satir 1: Kural Adi */
    DrawTextC("Kural Adı:", cx, cy + 6, 8, COLOR_TEXT_SEC);
    Rectangle nb = {(float)(cx + 64), (float)cy, (float)(cw - 64), 20};
    if (GuiTextBox(nb, g_ed_rule.name, (int)sizeof(g_ed_rule.name), g_ed_edit_box == 1))
        g_ed_edit_box = (g_ed_edit_box == 1) ? 0 : 1;
    cy += 26;

    /* Satir 2: Tetikleyici Turu (6 cip) */
    DrawTextC("EĞER:", cx, cy + 5, 8, COLOR_ACCENT2);
    static const char *const t_lbls[AEGIS_TRG_COUNT] = {
        "WARDEN", "YENİ MAC", "DOMAİN", "SONAR CVE", "TRAFİK", "KAMERA"
    };
    int tx = cx + 48;
    int tw_each = (cw - 48 - 5 * 4) / 6;
    if (tw_each < 54) tw_each = 54;
    for (int i = 0; i < AEGIS_TRG_COUNT; i++) {
        if (ui_toggle_chip((Rectangle){(float)tx, (float)cy, (float)tw_each, 19},
                           t_lbls[i], g_ed_rule.trigger == (AegisTriggerKind)i,
                           COLOR_ACCENT2, 1, 7)) {
            g_ed_rule.trigger = (AegisTriggerKind)i;
            if (i == AEGIS_TRG_TRAFFIC_SPIKE && g_ed_rule.threshold_val < 256.0f)
                g_ed_rule.threshold_val = 2048.0f;
            if (i == AEGIS_TRG_SONAR_CVE && g_ed_rule.threshold_val > 10.0f)
                g_ed_rule.threshold_val = 8.0f;
        }
        tx += tw_each + 4;
    }
    cy += 25;

    /* Satir 3: Tetikleyiciye Ozel Kosul Ayarlari */
    int px = cx;
    if (g_ed_rule.trigger == AEGIS_TRG_IDS_ALERT) {
        static const char *const sl[4] = {"DÜŞÜK+", "ORTA+", "YÜKSEK+", "KRİTİK"};
        for (int s = 1; s <= 4; s++) {
            if (ui_toggle_chip((Rectangle){(float)px, (float)cy, 48, 19},
                               sl[s - 1], g_ed_rule.min_sev == s,
                               s == 4 ? COLOR_RED : (s == 3 ? COLOR_ORANGE : COLOR_ACCENT2), 1, 7))
                g_ed_rule.min_sev = s;
            px += 51;
        }
        px += 6;
        static const int cfs[4] = {0, 50, 70, 85};
        static const char *const cfl[4] = {"%0", "%50", "%70", "%85"};
        for (int k = 0; k < 4; k++) {
            if (ui_toggle_chip((Rectangle){(float)px, (float)cy, 34, 19},
                               cfl[k], g_ed_rule.min_conf == cfs[k], COLOR_SOFT_ORANGE, 1, 7))
                g_ed_rule.min_conf = cfs[k];
            px += 37;
        }
        px += 6;
        int rem = (cx + cw) - px;
        if (rem > 60) {
            Rectangle pb = {(float)px, (float)cy, (float)rem, 19};
            if (GuiTextBox(pb, g_ed_rule.pattern, (int)sizeof(g_ed_rule.pattern), g_ed_edit_box == 2))
                g_ed_edit_box = (g_ed_edit_box == 2) ? 0 : 2;
            if (!g_ed_rule.pattern[0] && g_ed_edit_box != 2)
                ui_clip_text(px + 6, cy + 5, 7, COLOR_TEXT_DIM, rem - 10, "İmza filtresi (ör. ARP,Brute)");
        }
    } else if (g_ed_rule.trigger == AEGIS_TRG_NEW_DEVICE) {
        DrawTextC("Üretici / Tip filtresi:", cx, cy + 5, 8, COLOR_TEXT_SEC);
        Rectangle pb = {(float)(cx + 118), (float)cy, (float)(cw - 118), 19};
        if (GuiTextBox(pb, g_ed_rule.pattern, (int)sizeof(g_ed_rule.pattern), g_ed_edit_box == 2))
            g_ed_edit_box = (g_ed_edit_box == 2) ? 0 : 2;
        if (!g_ed_rule.pattern[0] && g_ed_edit_box != 2)
            ui_clip_text(cx + 124, cy + 5, 7, COLOR_TEXT_DIM, cw - 130, "Boş bırak = tüm yeni MAC adresleri");
    } else if (g_ed_rule.trigger == AEGIS_TRG_DOMAIN) {
        DrawTextC("Domain deseni:", cx, cy + 5, 8, COLOR_TEXT_SEC);
        Rectangle pb = {(float)(cx + 88), (float)cy, (float)(cw - 88), 19};
        if (GuiTextBox(pb, g_ed_rule.pattern, (int)sizeof(g_ed_rule.pattern), g_ed_edit_box == 2))
            g_ed_edit_box = (g_ed_edit_box == 2) ? 0 : 2;
        if (!g_ed_rule.pattern[0] && g_ed_edit_box != 2)
            ui_clip_text(cx + 94, cy + 5, 7, COLOR_TEXT_DIM, cw - 100, "ör. *tiktok*,*torproject*,*mining*");
    } else if (g_ed_rule.trigger == AEGIS_TRG_SONAR_CVE) {
        DrawTextC("CVSS ≥", cx, cy + 5, 8, COLOR_TEXT_SEC);
        px = cx + 44;
        static const float cvs[3] = {7.0f, 8.0f, 9.0f};
        static const char *const cvl[3] = {"7.0", "8.0", "9.0"};
        for (int k = 0; k < 3; k++) {
            if (ui_toggle_chip((Rectangle){(float)px, (float)cy, 38, 19},
                               cvl[k], fabsf(g_ed_rule.threshold_val - cvs[k]) < 0.2f,
                               COLOR_RED, 1, 7))
                g_ed_rule.threshold_val = cvs[k];
            px += 42;
        }
        DrawTextC("Portlar:", px + 4, cy + 5, 8, COLOR_TEXT_SEC);
        px += 50;
        int rem = (cx + cw) - px;
        if (rem > 50) {
            Rectangle pb = {(float)px, (float)cy, (float)rem, 19};
            if (GuiTextBox(pb, g_ed_rule.pattern, (int)sizeof(g_ed_rule.pattern), g_ed_edit_box == 2))
                g_ed_edit_box = (g_ed_edit_box == 2) ? 0 : 2;
            if (!g_ed_rule.pattern[0] && g_ed_edit_box != 2)
                ui_clip_text(px + 6, cy + 5, 7, COLOR_TEXT_DIM, rem - 10, "ör. 23,445,3389,5900");
        }
    } else if (g_ed_rule.trigger == AEGIS_TRG_TRAFFIC_SPIKE) {
        DrawTextC("Anlık Hız Eşiği:", cx, cy + 5, 8, COLOR_TEXT_SEC);
        px = cx + 88;
        static const float ths[4] = {1024.0f, 2048.0f, 4096.0f, 10240.0f};
        static const char *const thl[4] = {"1 MB/s", "2 MB/s", "4 MB/s", "10 MB/s"};
        for (int k = 0; k < 4; k++) {
            if (ui_toggle_chip((Rectangle){(float)px, (float)cy, 58, 19},
                               thl[k], fabsf(g_ed_rule.threshold_val - ths[k]) < 50.0f,
                               COLOR_ACCENT2, 1, 7))
                g_ed_rule.threshold_val = ths[k];
            px += 62;
        }
    } else if (g_ed_rule.trigger == AEGIS_TRG_NEW_CAMERA) {
        DrawTextC("Kamera Min Güven:", cx, cy + 5, 8, COLOR_TEXT_SEC);
        px = cx + 104;
        static const int cfs[3] = {30, 50, 70};
        static const char *const cfl[3] = {"%30+", "%50+", "%70+"};
        for (int k = 0; k < 3; k++) {
            if (ui_toggle_chip((Rectangle){(float)px, (float)cy, 46, 19},
                               cfl[k], g_ed_rule.min_conf == cfs[k], COLOR_SOFT_ORANGE, 1, 7))
                g_ed_rule.min_conf = cfs[k];
            px += 50;
        }
    }
    cy += 26;

    /* Satir 4: Aksiyonlar (YAP — coklu secim) */
    DrawTextC("YAP:", cx, cy + 5, 8, COLOR_GREEN);
    struct { unsigned bit; const char *lbl; Color col; } acts[7] = {
        { AEGIS_ACT_ARP_BLOCK,   "ARP KES",    COLOR_RED },
        { AEGIS_ACT_RATE_LIMIT,  "HIZ LİMİTİ", COLOR_ACCENT2 },
        { AEGIS_ACT_ARBITER_BLK, "ARBITER",    COLOR_ACCENT },
        { AEGIS_ACT_WATCHLIST,   "İZLEME",     COLOR_GREEN },
        { AEGIS_ACT_SONAR_SCAN,  "SONAR",      COLOR_SOFT_ORANGE },
        { AEGIS_ACT_PCAP_REC,    "PCAP KAYIT", COLOR_YELLOW },
        { AEGIS_ACT_NOTIFY,      "UYAR",       COLOR_TEXT_SEC },
    };
    int ax = cx + 48;
    int aw = (cw - 48 - 6 * 4) / 7;
    if (aw < 50) aw = 50;
    for (int i = 0; i < 7; i++) {
        int on = (g_ed_rule.actions & acts[i].bit) != 0;
        if (ui_toggle_chip((Rectangle){(float)ax, (float)cy, (float)aw, 19},
                           acts[i].lbl, on, acts[i].col, 1, 7)) {
            g_ed_rule.actions ^= acts[i].bit;
        }
        ax += aw + 4;
    }
    cy += 26;

    /* Satir 5: Hiz Limiti + TTL + Soguma */
    int ox = cx;
    if (g_ed_rule.actions & AEGIS_ACT_RATE_LIMIT) {
        DrawTextC("Hız:", ox, cy + 5, 7, COLOR_TEXT_DIM);
        ox += 26;
        static const int dn[3] = {1000, 5000, 10000};
        static const int up[3] = {500, 2000, 5000};
        static const char *const rl[3] = {"1/0.5M", "5/2M", "10/5M"};
        for (int k = 0; k < 3; k++) {
            if (ui_toggle_chip((Rectangle){(float)ox, (float)cy, 46, 18},
                               rl[k], g_ed_rule.rl_down_kbps == dn[k], COLOR_ACCENT2, 1, 7)) {
                g_ed_rule.rl_down_kbps = dn[k];
                g_ed_rule.rl_up_kbps = up[k];
            }
            ox += 49;
        }
        ox += 8;
    }
    DrawTextC("TTL:", ox, cy + 5, 7, COLOR_TEXT_DIM);
    ox += 26;
    static const int ttls[4] = {0, 60, 300, 900};
    static const char *const tlbl[4] = {"Süresiz", "1 dk", "5 dk", "15 dk"};
    for (int k = 0; k < 4; k++) {
        int w_c = (k == 0) ? 46 : 36;
        if (ui_toggle_chip((Rectangle){(float)ox, (float)cy, (float)w_c, 18},
                           tlbl[k], g_ed_rule.ttl_sec == ttls[k], COLOR_SOFT_ORANGE, 1, 7))
            g_ed_rule.ttl_sec = ttls[k];
        ox += w_c + 3;
    }
    ox += 8;
    if (ox + 125 < cx + cw) {
        DrawTextC("Soğuma:", ox, cy + 5, 7, COLOR_TEXT_DIM);
        ox += 44;
        static const int cds[3] = {30, 60, 300};
        static const char *const cdl[3] = {"30s", "60s", "5m"};
        for (int k = 0; k < 3; k++) {
            if (ui_toggle_chip((Rectangle){(float)ox, (float)cy, 30, 18},
                               cdl[k], g_ed_rule.cooldown_sec == cds[k], COLOR_TEXT_SEC, 1, 7))
                g_ed_rule.cooldown_sec = cds[k];
            ox += 33;
        }
    }
    cy += 27;

    /* Satir 6: Kaydet / Iptal */
    if (ui_action_btn((Rectangle){(float)cx, (float)cy, 118, 22},
                      "KURALI KAYDET", COLOR_GREEN,
                      g_ed_rule.name[0] != '\0' && g_ed_rule.actions != 0, 8)) {
        aegis_upsert_rule(&g_ed_rule);
        g_ed_open = 0;
        g_ed_edit_box = 0;
        ag_ui_msg("Kural kaydedildi: %s", g_ed_rule.name);
    }
    if (ui_action_btn((Rectangle){(float)(cx + 124), (float)cy, 68, 22},
                      "İPTAL", COLOR_TEXT_DIM, 1, 8)) {
        g_ed_open = 0;
        g_ed_edit_box = 0;
    }
    if (g_ed_rule.actions == 0) {
        DrawTextC("En az bir aksiyon seçin.", cx + 202, cy + 7, 7, COLOR_RED);
    }
    return eh + 10;
}

/* ===== Alt Sekme 0: KURALLAR ===== */
static void ag_draw_subtab_rules(int rx, int ry, int rw, int rh) {
    DrawRoundedPanel((Rectangle){(float)rx, (float)ry, (float)rw, (float)rh},
                     COLOR_PANEL, COLOR_BORDER);
    int cx = rx + 12, cy = ry + 12, cw = rw - 24;

    static AegisRule rules[AEGIS_MAX_RULES];
    int rn = aegis_get_rules(rules, AEGIS_MAX_RULES);

    char hdr[48];
    snprintf(hdr, sizeof(hdr), "PLAYBOOK KURALLARI (%d)", rn);
    int new_w = g_ed_open ? 104 : 96;
    int save_w = 66;
    ui_section_header(cx, cy + 4, cw - new_w - save_w - 14, hdr, COLOR_ACCENT2, "", COLOR_TEXT_DIM);

    if (ui_action_btn((Rectangle){(float)(cx + cw - new_w - save_w - 6), (float)cy,
                                  (float)save_w, 20},
                      "KAYDET", COLOR_GREEN, 1, 7)) {
        if (aegis_save_config() == 0) ag_ui_msg("Kurallar diske kaydedildi.");
        else ag_ui_msg("Kaydetme hatası.");
    }
    if (ui_action_btn((Rectangle){(float)(cx + cw - new_w), (float)cy, (float)new_w, 20},
                      g_ed_open ? "× KAPAT" : "+ YENİ KURAL",
                      g_ed_open ? COLOR_TEXT_DIM : COLOR_ACCENT2, 1, 7)) {
        if (g_ed_open) { g_ed_open = 0; g_ed_edit_box = 0; }
        else           { ag_ed_start_new(); }
    }
    cy += 28;

    if (g_ed_open) {
        cy += ag_draw_rule_editor(cx, cy, cw);
    }

    int list_h = (ry + rh - 12) - cy;
    if (list_h < 60) return;

    Rectangle lr = {(float)cx, (float)cy, (float)cw, (float)list_h};
    DrawRectangleRounded(lr, 0.02f, 5, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(lr, 0.02f, 5, 1.0f, ui_alpha(COLOR_BORDER, 120));

    const int card_h = 74;
    const int gap = 6;
    float content_h = (float)(rn * (card_h + gap) + 12);
    float max_sc = content_h - (float)list_h;
    if (max_sc < 0.0f) max_sc = 0.0f;
    if (CheckCollisionPointRec(GetMousePosition(), lr)) {
        float wh = GetMouseWheelMove();
        if (wh != 0.0f) g_ag_scroll_rules -= wh * 34.0f;
    }
    if (g_ag_scroll_rules < 0.0f) g_ag_scroll_rules = 0.0f;
    if (g_ag_scroll_rules > max_sc) g_ag_scroll_rules = max_sc;

    int sc_w = max_sc > 0.0f ? (cw - 10) : (cw - 2);
    BeginScissorModeScaled(cx + 1, cy + 1, sc_w, list_h - 2);
    for (int i = 0; i < rn; i++) {
        const AegisRule *r = &rules[i];
        int y0 = cy + 6 + i * (card_h + gap) - (int)g_ag_scroll_rules;
        if (y0 + card_h < cy || y0 > cy + list_h) continue;

        Rectangle cr = {(float)(cx + 6), (float)y0, (float)(sc_w - 12), (float)card_h};
        Color bd = r->enabled ? ui_alpha(COLOR_BORDER, 180) : ui_alpha(COLOR_BORDER, 85);
        DrawRectangleRounded(cr, 0.06f, 5, r->enabled ? COLOR_SURFACE : (Color){16, 16, 18, 220});
        DrawRectangleRoundedLinesEx(cr, 0.06f, 5, 1.0f, bd);
        /* Sol durum cizgisi */
        DrawRectangle((int)cr.x + 1, (int)cr.y + 8, 3, card_h - 16,
                      r->enabled ? COLOR_ACCENT2 : COLOR_TEXT_DIM);

        /* Ust satir: Kural adi + butonlar */
        int bx = (int)(cr.x + cr.width) - 8;
        int del_w = 34, edt_w = 54, tst_w = 42, tog_w = 48;

        bx -= del_w;
        if (ui_action_btn((Rectangle){(float)bx, (float)(y0 + 7), (float)del_w, 18},
                          "SİL", COLOR_RED, 1, 7)) {
            aegis_delete_rule(r->id);
            ag_ui_msg("Kural silindi.");
        }
        bx -= (edt_w + 4);
        if (ui_action_btn((Rectangle){(float)bx, (float)(y0 + 7), (float)edt_w, 18},
                          "DÜZENLE", COLOR_TEXT_SEC, 1, 7)) {
            g_ed_rule = *r;
            g_ed_open = 1;
            g_ed_edit_box = 0;
        }
        bx -= (tst_w + 4);
        if (ui_action_btn((Rectangle){(float)bx, (float)(y0 + 7), (float)tst_w, 18},
                          "TEST", COLOR_SOFT_ORANGE, 1, 7)) {
            const char *sip = (g_scan.device_count > 0 && !g_scan.devices[0].is_gateway)
                                  ? g_scan.devices[0].ip : "192.168.0.99";
            aegis_test_rule_dryrun(r->id, sip);
            ag_ui_msg("Kuru test eklendi (%s) -> Onay & Geçmiş'te görünür.", r->name);
        }
        bx -= (tog_w + 4);
        if (ui_toggle_chip((Rectangle){(float)bx, (float)(y0 + 7), (float)tog_w, 18},
                           r->enabled ? "AÇIK" : "KAPALI", r->enabled, COLOR_GREEN, 1, 7)) {
            aegis_toggle_rule(r->id);
        }

        char cnt_s[24];
        snprintf(cnt_s, sizeof(cnt_s), "x%u", r->trigger_count);
        int cnt_w = ui_text_w(cnt_s, 7) + 10;
        bx -= (cnt_w + 6);
        ui_pill_badge(bx, y0 + 8, cnt_s, 7,
                      r->trigger_count > 0 ? COLOR_SOFT_ORANGE : COLOR_TEXT_DIM);

        ui_clip_text((int)cr.x + 12, y0 + 10, 9,
                     r->enabled ? COLOR_TEXT : COLOR_TEXT_DIM,
                     bx - ((int)cr.x + 18), r->name);

        /* Orta satir: EGER ozeti */
        char trg_s[192];
        ag_fmt_trigger_summary(r, trg_s, sizeof(trg_s));
        DrawTextC("EĞER:", (int)cr.x + 12, y0 + 31, 7, COLOR_ACCENT2);
        ui_clip_text((int)cr.x + 44, y0 + 31, 8,
                     r->enabled ? COLOR_TEXT_SEC : COLOR_TEXT_DIM,
                     (int)cr.width - 56, trg_s);

        /* Alt satir: YAP rozetleri + TTL / Soguma */
        char ttl_s[24], meta_s[64];
        ag_fmt_ttl(r->ttl_sec, ttl_s, sizeof(ttl_s));
        snprintf(meta_s, sizeof(meta_s), "TTL: %s · Soğuma: %ds", ttl_s, r->cooldown_sec);
        int mw = ui_text_w(meta_s, 7);
        DrawTextC(meta_s, (int)(cr.x + cr.width) - mw - 10, y0 + 53, 7, COLOR_TEXT_DIM);

        DrawTextC("YAP:", (int)cr.x + 12, y0 + 53, 7, COLOR_GREEN);
        ag_draw_action_pills((int)cr.x + 42, y0 + 50,
                             (int)(cr.x + cr.width) - mw - 18,
                             r->actions, r->rl_down_kbps, r->rl_up_kbps);
    }
    EndScissorMode();

    if (max_sc > 0.0f) {
        draw_custom_scrollbar((float)(cx + cw - 7), (float)(cy + 3), 5.0f,
                              (float)(list_h - 6), content_h, &g_ag_scroll_rules);
    }
}

/* ===== Alt Sekme 1: ONAY & GECMIS ===== */
static void ag_draw_subtab_history(int rx, int ry, int rw, int rh,
                                   const AegisEvent *events, int ev_n) {
    DrawRoundedPanel((Rectangle){(float)rx, (float)ry, (float)rw, (float)rh},
                     COLOR_PANEL, COLOR_BORDER);
    int cx = rx + 12, cy = ry + 12, cw = rw - 24;

    /* Bekleyen onaylari say */
    int pend_idx[AEGIS_MAX_EVENTS];
    int pn = 0;
    for (int i = 0; i < ev_n; i++) {
        if (events[i].status == AEGIS_EV_PENDING) pend_idx[pn++] = i;
    }

    /* 1. Onay Kuyrugu (bekleyen varsa ustte vurgulu kutu) */
    if (pn > 0) {
        char phdr[56];
        snprintf(phdr, sizeof(phdr), "ONAY BEKLEYEN MÜDAHALELER (%d)", pn);
        int ra_w = 88, aa_w = 94;
        ui_section_header(cx, cy + 3, cw - ra_w - aa_w - 14, phdr, COLOR_ACCENT2, "", COLOR_TEXT_DIM);
        if (ui_action_btn((Rectangle){(float)(cx + cw - aa_w - ra_w - 6), (float)cy, (float)aa_w, 19},
                          "TÜMÜNÜ ONAYLA", COLOR_GREEN, 1, 7)) {
            int c = aegis_approve_all_pending();
            blocklist_refresh();
            ag_ui_msg("%d bekleyen aksiyon onaylanıp uygulandı.", c);
        }
        if (ui_action_btn((Rectangle){(float)(cx + cw - ra_w), (float)cy, (float)ra_w, 19},
                          "TÜMÜNÜ REDDET", COLOR_RED, 1, 7)) {
            int c = aegis_reject_all_pending();
            ag_ui_msg("%d bekleyen aksiyon reddedildi.", c);
        }
        cy += 24;

        int box_h = pn * 54 + 10;
        if (box_h > 175) box_h = 175;
        Rectangle pr = {(float)cx, (float)cy, (float)cw, (float)box_h};
        DrawRectangleRounded(pr, 0.03f, 5, (Color){26, 22, 16, 235});
        DrawRectangleRoundedLinesEx(pr, 0.03f, 5, 1.0f, ui_alpha(COLOR_ACCENT2, 170));

        float pc_h = (float)(pn * 54 + 8);
        float pmax = pc_h - (float)box_h;
        if (pmax < 0.0f) pmax = 0.0f;
        if (CheckCollisionPointRec(GetMousePosition(), pr)) {
            float wh = GetMouseWheelMove();
            if (wh != 0.0f) g_ag_scroll_pend -= wh * 28.0f;
        }
        if (g_ag_scroll_pend < 0.0f) g_ag_scroll_pend = 0.0f;
        if (g_ag_scroll_pend > pmax) g_ag_scroll_pend = pmax;

        int psw = pmax > 0.0f ? (cw - 10) : (cw - 2);
        BeginScissorModeScaled(cx + 1, cy + 1, psw, box_h - 2);
        for (int k = 0; k < pn; k++) {
            const AegisEvent *e = &events[pend_idx[k]];
            int y0 = cy + 5 + k * 54 - (int)g_ag_scroll_pend;
            if (y0 + 50 < cy || y0 > cy + box_h) continue;

            Rectangle cr = {(float)(cx + 6), (float)y0, (float)(psw - 12), 48};
            DrawRectangleRounded(cr, 0.08f, 4, COLOR_SURFACE);
            DrawRectangleRoundedLinesEx(cr, 0.08f, 4, 1.0f, ui_alpha(COLOR_ACCENT2, 130));

            int ok_w = 62, no_w = 56;
            if (ui_action_btn((Rectangle){(float)(cr.x + cr.width - ok_w - no_w - 12), (float)(y0 + 13), (float)ok_w, 22},
                              "ONAYLA", COLOR_GREEN, 1, 7)) {
                aegis_approve_event(e->id);
                blocklist_refresh();
                ag_ui_msg("Müdahale uygulandı (%s).", e->target_ip);
            }
            if (ui_action_btn((Rectangle){(float)(cr.x + cr.width - no_w - 6), (float)(y0 + 13), (float)no_w, 22},
                              "REDDET", COLOR_RED, 1, 7)) {
                aegis_reject_event(e->id);
                ag_ui_msg("Müdahale reddedildi.");
            }

            char hms[12];
            ag_fmt_hms(e->created_ts, hms, sizeof(hms));
            DrawTextC(hms, (int)cr.x + 8, y0 + 7, 7, COLOR_TEXT_DIM);
            ui_clip_text((int)cr.x + 54, y0 + 6, 9, COLOR_TEXT,
                         (int)cr.width - ok_w - no_w - 165, e->rule_name);
            ui_pill_badge((int)(cr.x + cr.width) - ok_w - no_w - 104, y0 + 5,
                          e->target_ip, 7, COLOR_ACCENT2);
            ui_clip_text((int)cr.x + 8, y0 + 27, 7, COLOR_TEXT_SEC,
                         (int)cr.width - ok_w - no_w - 28, e->detail);
        }
        EndScissorMode();
        if (pmax > 0.0f)
            draw_custom_scrollbar((float)(cx + cw - 7), (float)(cy + 3), 5.0f,
                                  (float)(box_h - 6), pc_h, &g_ag_scroll_pend);
        cy += box_h + 12;
    }

    /* 2. Aksiyon Gecmisi Filtre Cubugu */
    ui_section_header(cx, cy + 3, 180, "AKSİYON GEÇMİŞİ", COLOR_SOFT_ORANGE, "", COLOR_TEXT_DIM);
    int clr_w = 88;
    if (ui_action_btn((Rectangle){(float)(cx + cw - clr_w), (float)cy, (float)clr_w, 19},
                      "GEÇMİŞİ TEMİZLE", COLOR_TEXT_DIM, ev_n > 0, 7)) {
        aegis_clear_history();
        ag_ui_msg("Pasif geçmiş temizlendi (aktif/bekleyenler korundu).");
    }
    cy += 24;

    static const char *const fl[5] = {"TÜMÜ", "AKTİF", "SİMÜLE", "GERİ / SÜRE", "KORUNDU"};
    int fx = cx;
    for (int i = 0; i < 5; i++) {
        int fw = ui_text_w(fl[i], 7) + 16;
        if (ui_toggle_chip((Rectangle){(float)fx, (float)cy, (float)fw, 18},
                           fl[i], g_ag_hist_filter == i, COLOR_ACCENT2, 1, 7)) {
            g_ag_hist_filter = i;
            g_ag_scroll_hist = 0.0f;
        }
        fx += fw + 5;
    }
    cy += 24;

    /* Filtrelenmis olay listesi */
    int vis[AEGIS_MAX_EVENTS];
    int vn = 0;
    for (int i = 0; i < ev_n; i++) {
        AegisEventStatus s = events[i].status;
        if (g_ag_hist_filter == 1 && s != AEGIS_EV_ACTIVE) continue;
        if (g_ag_hist_filter == 2 && s != AEGIS_EV_SIMULATED) continue;
        if (g_ag_hist_filter == 3 && s != AEGIS_EV_REVERTED && s != AEGIS_EV_EXPIRED && s != AEGIS_EV_REJECTED) continue;
        if (g_ag_hist_filter == 4 && s != AEGIS_EV_BLOCKED_SAFE) continue;
        vis[vn++] = i;
    }

    int list_h = (ry + rh - 12) - cy;
    if (list_h < 60) return;
    Rectangle hr = {(float)cx, (float)cy, (float)cw, (float)list_h};
    DrawRectangleRounded(hr, 0.02f, 5, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(hr, 0.02f, 5, 1.0f, ui_alpha(COLOR_BORDER, 120));

    if (vn == 0) {
        DrawTextC("Bu filtrede aksiyon kaydı yok.", cx + 12, cy + 14, 8, COLOR_TEXT_DIM);
        return;
    }

    const int eh = 62;
    const int gap = 5;
    float content_h = (float)(vn * (eh + gap) + 10);
    float max_sc = content_h - (float)list_h;
    if (max_sc < 0.0f) max_sc = 0.0f;
    if (CheckCollisionPointRec(GetMousePosition(), hr)) {
        float wh = GetMouseWheelMove();
        if (wh != 0.0f) g_ag_scroll_hist -= wh * 34.0f;
    }
    if (g_ag_scroll_hist < 0.0f) g_ag_scroll_hist = 0.0f;
    if (g_ag_scroll_hist > max_sc) g_ag_scroll_hist = max_sc;

    time_t wall = time(NULL);
    int sc_w = max_sc > 0.0f ? (cw - 10) : (cw - 2);
    BeginScissorModeScaled(cx + 1, cy + 1, sc_w, list_h - 2);
    for (int k = 0; k < vn; k++) {
        const AegisEvent *e = &events[vis[k]];
        int y0 = cy + 5 + k * (eh + gap) - (int)g_ag_scroll_hist;
        if (y0 + eh < cy || y0 > cy + list_h) continue;

        Color sc = ag_status_color(e->status);
        Rectangle cr = {(float)(cx + 6), (float)y0, (float)(sc_w - 12), (float)eh};
        DrawRectangleRounded(cr, 0.06f, 4, COLOR_SURFACE);
        DrawRectangleRoundedLinesEx(cr, 0.06f, 4, 1.0f,
                                    e->status == AEGIS_EV_ACTIVE ? ui_alpha(sc, 165)
                                                                 : ui_alpha(COLOR_BORDER, 120));
        DrawRectangle((int)cr.x + 1, (int)cr.y + 7, 3, eh - 14, sc);

        /* Sagdaki geri al / TTL geri sayim alani */
        int rx_end = (int)(cr.x + cr.width) - 8;
        if (e->status == AEGIS_EV_ACTIVE) {
            int rev_w = 56;
            rx_end -= rev_w;
            if (ui_action_btn((Rectangle){(float)rx_end, (float)(y0 + 7), (float)rev_w, 19},
                              "GERİ AL", COLOR_RED, 1, 7)) {
                aegis_revert_event(e->id);
                blocklist_refresh();
                ag_ui_msg("Aksiyon geri alındı (%s).", e->target_ip);
            }
            if (e->expires_ts > wall) {
                int rem = (int)(e->expires_ts - wall);
                char ttl_b[24];
                snprintf(ttl_b, sizeof(ttl_b), "%02d:%02d", rem / 60, rem % 60);
                int tw = ui_text_w(ttl_b, 7) + 10;
                rx_end -= (tw + 5);
                ui_pill_badge(rx_end, y0 + 8, ttl_b, 7, COLOR_YELLOW);
            }
        }

        /* Satir 1: Saat + Durum Rozeti + Hedef IP + Kural Adi */
        char hms[12];
        ag_fmt_hms(e->created_ts, hms, sizeof(hms));
        int lx = (int)cr.x + 12;
        DrawTextC(hms, lx, y0 + 10, 7, COLOR_TEXT_DIM);
        lx += 46;
        lx += ui_pill_badge(lx, y0 + 8, aegis_status_name(e->status), 7, sc) + 6;
        lx += ui_pill_badge(lx, y0 + 8, e->target_ip, 7, COLOR_TEXT_SEC) + 8;
        ui_clip_text(lx, y0 + 10, 8, COLOR_TEXT, rx_end - lx - 6, e->rule_name);

        /* Satir 2: Tetikleyici detayi */
        ui_clip_text((int)cr.x + 12, y0 + 28, 7, COLOR_TEXT_SEC,
                     (int)cr.width - 24, e->detail);

        /* Satir 3: Sonuc / Kanit + Aksiyon rozetleri */
        ui_clip_text((int)cr.x + 12, y0 + 44, 7, sc,
                     (int)cr.width / 2 - 16, e->outcome);
        ag_draw_action_pills((int)cr.x + (int)cr.width / 2, y0 + 42,
                             (int)(cr.x + cr.width) - 8,
                             e->actions, e->rl_down_kbps, e->rl_up_kbps);
    }
    EndScissorMode();

    if (max_sc > 0.0f) {
        draw_custom_scrollbar((float)(cx + cw - 7), (float)(cy + 3), 5.0f,
                              (float)(list_h - 6), content_h, &g_ag_scroll_hist);
    }
}

/* ===== Alt Sekme 2: BEYAZ LISTE & BASELINE ===== */
static void ag_draw_subtab_safelist(int rx, int ry, int rw, int rh) {
    DrawRoundedPanel((Rectangle){(float)rx, (float)ry, (float)rw, (float)rh},
                     COLOR_PANEL, COLOR_BORDER);
    int cx = rx + 12, cy = ry + 12, cw = rw - 24;

    /* 1. Sistem Kilitli Dokunulmazlar */
    ui_section_header(cx, cy, cw, "SİSTEM KORUMASI (DEĞİŞTİRİLEMEZ)", COLOR_GREEN,
                      "ARP KES & Hız Limiti engellenir", COLOR_TEXT_DIM);
    cy += 17;

    DrawRectangleRounded((Rectangle){(float)cx, (float)cy, (float)cw, 44},
                         0.08f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)cy, (float)cw, 44},
                                0.08f, 5, 1.0f, ui_alpha(COLOR_GREEN, 130));
    int half = cw / 2;
    draw_dot_label(cx + 10, cy + 9, COLOR_ACCENT2, "Ağ Geçidi (Gateway)", 8, COLOR_TEXT);
    ui_clip_text(cx + 22, cy + 24, 8, COLOR_ACCENT2, half - 32,
                 g_scan.gateway_ip[0] ? g_scan.gateway_ip : "algılanmadı");
    draw_dot_label(cx + half + 6, cy + 9, COLOR_GREEN, "Bu Cihaz (Ashwire)", 8, COLOR_TEXT);
    ui_clip_text(cx + half + 18, cy + 24, 8, COLOR_GREEN, half - 28,
                 g_scan.local_ip[0] ? g_scan.local_ip : "algılanmadı");
    cy += 54;

    /* 2. Kullanici Beyaz Listesi Ekleme Formu */
    ui_section_header(cx, cy, cw, "BEYAZ LİSTEYE CİHAZ EKLE", COLOR_ACCENT2,
                      "IP veya MAC", COLOR_TEXT_DIM);
    cy += 17;

    int add_w = 72;
    int f1_w = (cw - add_w - 12) / 2;
    int f2_w = cw - add_w - 12 - f1_w;
    Rectangle b1 = {(float)cx, (float)cy, (float)f1_w, 22};
    Rectangle b2 = {(float)(cx + f1_w + 6), (float)cy, (float)f2_w, 22};
    if (GuiTextBox(b1, g_sf_val, (int)sizeof(g_sf_val), g_sf_edit == 1))
        g_sf_edit = (g_sf_edit == 1) ? 0 : 1;
    if (!g_sf_val[0] && g_sf_edit != 1)
        ui_clip_text(cx + 6, cy + 6, 8, COLOR_TEXT_DIM, f1_w - 12, "IP veya MAC adresi...");

    if (GuiTextBox(b2, g_sf_note, (int)sizeof(g_sf_note), g_sf_edit == 2))
        g_sf_edit = (g_sf_edit == 2) ? 0 : 2;
    if (!g_sf_note[0] && g_sf_edit != 2)
        ui_clip_text(cx + f1_w + 12, cy + 6, 8, COLOR_TEXT_DIM, f2_w - 12, "Etiket (ör. Sunucum, Telefonum)");

    if (ui_action_btn((Rectangle){(float)(cx + cw - add_w), (float)cy, (float)add_w, 22},
                      "+ EKLE", COLOR_GREEN, g_sf_val[0] != '\0', 8)) {
        if (aegis_safelist_add(g_sf_val, g_sf_note) > 0) {
            ag_ui_msg("Beyaz listeye eklendi: %s", g_sf_val);
            g_sf_val[0] = '\0';
            g_sf_note[0] = '\0';
            g_sf_edit = 0;
        } else {
            ag_ui_msg("Zaten beyaz listede veya sınır dolu.");
        }
    }
    cy += 28;

    /* Hizli ekle cipleri (agdaki cihazlardan) */
    if (g_scan.device_count > 0) {
        DrawTextC("Hızlı ekle:", cx, cy + 5, 7, COLOR_TEXT_DIM);
        int qx = cx + 52;
        for (int i = 0; i < g_scan.device_count; i++) {
            const Device *d = &g_scan.devices[i];
            if (!d->ip[0] || d->is_gateway || d->is_local) continue;
            if (aegis_is_protected(d->ip, d->mac, g_scan.gateway_ip, g_scan.local_ip)) continue;
            int qw = ui_text_w(d->ip, 7) + 16;
            if (qx + qw > cx + cw) break;
            if (ui_action_btn((Rectangle){(float)qx, (float)cy, (float)qw, 17},
                              d->ip, COLOR_SOFT_ORANGE, 1, 7)) {
                aegis_safelist_add(d->ip, d->hostname[0] ? d->hostname : d->vendor);
                ag_ui_msg("Beyaz listeye eklendi: %s", d->ip);
            }
            qx += qw + 4;
        }
        cy += 24;
    }

    /* 3. Alt Bolunmus Alan: Sol Kullanici Beyaz Listesi | Sag Baseline MAC'ler */
    int rem_h = (ry + rh - 12) - cy;
    if (rem_h < 60) return;

    int col1_w = (cw - 10) * 58 / 100;
    int col2_w = cw - 10 - col1_w;
    int col2_x = cx + col1_w + 10;

    static AegisSafeEntry safe_list[AEGIS_MAX_SAFELIST];
    int sn = aegis_get_safelist(safe_list, AEGIS_MAX_SAFELIST);
    static char base_macs[AEGIS_MAX_BASELINE][MAX_MAC_LEN];
    int bn = aegis_get_baseline_macs(base_macs, AEGIS_MAX_BASELINE);

    char shdr[48], bhdr[48];
    snprintf(shdr, sizeof(shdr), "KULLANICI BEYAZ LİSTESİ (%d)", sn);
    snprintf(bhdr, sizeof(bhdr), "BASELİNE BİLİNEN MAC (%d)", bn);
    ui_section_header(cx, cy, col1_w, shdr, COLOR_ACCENT2, "", COLOR_TEXT_DIM);
    ui_section_header(col2_x, cy, col2_w, bhdr, COLOR_SOFT_ORANGE, "", COLOR_TEXT_DIM);
    cy += 16;
    rem_h -= 16;

    /* Sol liste: Kullanici beyaz listesi */
    Rectangle sr = {(float)cx, (float)cy, (float)col1_w, (float)rem_h};
    DrawRectangleRounded(sr, 0.03f, 5, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(sr, 0.03f, 5, 1.0f, ui_alpha(COLOR_BORDER, 120));
    if (sn == 0) {
        ui_clip_text(cx + 10, cy + 12, 8, COLOR_TEXT_DIM, col1_w - 20,
                     "Kullanıcı kaydı yok (GW ve Bu Cihaz her zaman korunur).");
    } else {
        const int rh_i = 28;
        float ch_s = (float)(sn * rh_i + 8);
        float ms = ch_s - (float)rem_h;
        if (ms < 0.0f) ms = 0.0f;
        if (CheckCollisionPointRec(GetMousePosition(), sr)) {
            float wh = GetMouseWheelMove();
            if (wh != 0.0f) g_ag_scroll_safe -= wh * 28.0f;
        }
        if (g_ag_scroll_safe < 0.0f) g_ag_scroll_safe = 0.0f;
        if (g_ag_scroll_safe > ms) g_ag_scroll_safe = ms;

        int sw1 = ms > 0.0f ? (col1_w - 8) : (col1_w - 2);
        BeginScissorModeScaled(cx + 1, cy + 1, sw1, rem_h - 2);
        for (int i = 0; i < sn; i++) {
            int y0 = cy + 4 + i * rh_i - (int)g_ag_scroll_safe;
            if (y0 + rh_i < cy || y0 > cy + rem_h) continue;
            Rectangle rr = {(float)(cx + 4), (float)y0, (float)(sw1 - 8), (float)(rh_i - 3)};
            DrawRectangleRounded(rr, 0.16f, 4, COLOR_SURFACE);
            int kw = 52;
            if (ui_action_btn((Rectangle){(float)(rr.x + rr.width - kw - 4), (float)(y0 + 3), (float)kw, 18},
                              "KALDIR", COLOR_RED, 1, 7)) {
                aegis_safelist_remove(i);
                ag_ui_msg("Beyaz listeden çıkarıldı.");
                break;
            }
            DrawCircle(cx + 13, y0 + 12, 2.8f, COLOR_GREEN);
            ui_clip_text(cx + 22, y0 + 8, 8, COLOR_TEXT, 130, safe_list[i].value);
            ui_clip_text(cx + 156, y0 + 8, 7, COLOR_TEXT_SEC,
                         (int)rr.width - 156 - kw - 12, safe_list[i].note);
        }
        EndScissorMode();
        if (ms > 0.0f)
            draw_custom_scrollbar((float)(cx + col1_w - 6), (float)(cy + 2), 5.0f,
                                  (float)(rem_h - 4), ch_s, &g_ag_scroll_safe);
    }

    /* Sag liste: Baseline bilinen MAC'ler */
    Rectangle br = {(float)col2_x, (float)cy, (float)col2_w, (float)rem_h};
    DrawRectangleRounded(br, 0.03f, 5, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(br, 0.03f, 5, 1.0f, ui_alpha(COLOR_BORDER, 120));
    if (bn == 0) {
        ui_clip_text(col2_x + 10, cy + 12, 8, COLOR_TEXT_DIM, col2_w - 20,
                     "İlk ARP taraması bekleniyor...");
    } else {
        const int rh_b = 20;
        float ch_b = (float)(bn * rh_b + 8);
        float mb = ch_b - (float)rem_h;
        if (mb < 0.0f) mb = 0.0f;
        if (CheckCollisionPointRec(GetMousePosition(), br)) {
            float wh = GetMouseWheelMove();
            if (wh != 0.0f) g_ag_scroll_base -= wh * 26.0f;
        }
        if (g_ag_scroll_base < 0.0f) g_ag_scroll_base = 0.0f;
        if (g_ag_scroll_base > mb) g_ag_scroll_base = mb;

        int sw2 = mb > 0.0f ? (col2_w - 8) : (col2_w - 2);
        BeginScissorModeScaled(col2_x + 1, cy + 1, sw2, rem_h - 2);
        for (int i = 0; i < bn; i++) {
            int y0 = cy + 4 + i * rh_b - (int)g_ag_scroll_base;
            if (y0 + rh_b < cy || y0 > cy + rem_h) continue;
            DrawCircle(col2_x + 11, y0 + 9, 2.2f, COLOR_SOFT_ORANGE);
            ui_clip_text(col2_x + 20, y0 + 5, 8, COLOR_TEXT_SEC, sw2 - 26, base_macs[i]);
        }
        EndScissorMode();
        if (mb > 0.0f)
            draw_custom_scrollbar((float)(col2_x + col2_w - 6), (float)(cy + 2), 5.0f,
                                  (float)(rem_h - 4), ch_b, &g_ag_scroll_base);
    }
}

/* ===== Ana AEGIS Sekmesi ===== */
void draw_panel_aegis(int W, int H) {
    AegisStats st;
    aegis_get_stats(&st);

    static AegisEvent events[AEGIS_MAX_EVENTS];
    int ev_n = aegis_get_events(events, AEGIS_MAX_EVENTS);

    /* Birlesik alt sekme seridi */
    char tab1_lbl[32];
    if (st.pending_count > 0)
        snprintf(tab1_lbl, sizeof(tab1_lbl), "ONAY & GEÇMİŞ (%d)", st.pending_count);
    else
        snprintf(tab1_lbl, sizeof(tab1_lbl), "ONAY & GEÇMİŞ");

    const char *sub_labels[3] = { "KURALLAR", tab1_lbl, "BEYAZ LİSTE" };
    const Color sub_cols[3]   = { COLOR_ACCENT, COLOR_ACCENT2, COLOR_GREEN };
    int clicked = subtab_bar(W, 12, GUI_HEADER_H, sub_labels, sub_cols, 3, g_ag_subtab);
    if (clicked >= 0) g_ag_subtab = clicked;

    const int pad = 10;
    int py = GUI_HEADER_H + GUI_SUBBAR_H + 8;
    int ph = H - py - pad;
    if (ph < 180) ph = 180;

    int lw = (W < 1020) ? 286 : 316;
    int rx = pad + lw + 10;
    int rw = W - rx - pad;
    if (rw < 320) rw = 320;

    /* Sol ortak omurga */
    ag_draw_left_backbone(pad, py, lw, ph, &st, events, ev_n);

    /* Sag alt sekme icerigi */
    if (g_ag_subtab == 0) {
        ag_draw_subtab_rules(rx, py, rw, ph);
    } else if (g_ag_subtab == 1) {
        ag_draw_subtab_history(rx, py, rw, ph, events, ev_n);
    } else {
        ag_draw_subtab_safelist(rx, py, rw, ph);
    }
}
