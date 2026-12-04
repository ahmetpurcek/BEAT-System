/*
 * gui_dossier.c — DOSSIER 360° Cihaz Risk Profili & Tek Tik Rapor Merkezi
 *
 * 3 Alt Sekmeli Denetim Merkezi (Ashwire Sonar/Audit/AEGIS tasarim diliyle uyumlu):
 *  - CİHAZ 360°       : Sol risk sirali cihaz listesi + sag kaydirilabilir tam profil
 *                       (Risk bileşen kirilimi, kalici analist notu, SONAR/CVE,
 *                        WARDEN/Killchain, ARBITER, AEGIS, cihaza ozel oneriler)
 *  - ZAMAN ÇİZELGESİ  : Tum motorlardan gelen birlesik kronolojik olay akisi
 *                       (kapsam, kaynak, onem ve metin filtreli)
 *  - RAPOR STÜDYOSU   : Rapor basligi/analist/bolum secimi, canli yonetici ozeti &
 *                       sikilastirma onerileri, tek tik HTML/Markdown/JSON + Tarayicida Ac
 */
#include "gui_internal.h"

/* ===== Modul Durumu ===== */
static DossierSnapshot  *g_dos_snap         = NULL;
static double            g_dos_last_refresh = -10.0;
static int               g_dos_force_refresh = 1;
static int               g_dos_subtab       = 0; /* 0=CIHAZ 360, 1=ZAMAN CIZELGESI, 2=RAPOR STUDYO */

/* Cihaz listesi & secim */
static char              g_dos_sel_ip[MAX_IP_LEN] = "";
static char              g_dos_search[64]   = "";
static bool              g_dos_search_edit  = false;
static int               g_dos_sort         = 0; /* 0=RISK, 1=IP, 2=ALARM, 3=PORT */
static float             g_dos_list_scroll  = 0.0f;

/* Profil gorunumu & kalici analist notu editoru */
static float             g_dos_prof_scroll    = 0.0f;
static float             g_dos_prof_content_h = 0.0f;
static char              g_dos_note_loaded_ip[MAX_IP_LEN] = "";
static char              g_dos_tag_buf[40]    = "";
static char              g_dos_note_buf[256]  = "";
static int               g_dos_note_edit      = 0; /* 0=yok, 1=tag, 2=note */

/* Zaman cizelgesi filtreleri */
static int               g_tl_scope_host    = 0; /* 0=Tum ag, 1=Secili cihaz */
static int               g_tl_src_filter    = -1; /* -1=Tumu, 0..4=DossierSourceKind */
static int               g_tl_min_sev       = 0;  /* 0=Hepsi, 2=Orta+, 3=Yuksek+, 4=Kritik */
static char              g_tl_search[64]    = "";
static bool              g_tl_search_edit   = false;
static float             g_tl_scroll        = 0.0f;

/* Rapor Studyosu durumu */
static int               g_exp_inited       = 0;
static DossierExportOpts g_exp_opts;
static int               g_exp_edit_box     = 0; /* 0=yok, 1=title, 2=analyst, 3=summary, 4=dir */
static float             g_exp_rec_scroll   = 0.0f;
static char              g_last_exp_path[400] = "";
static char              g_last_html_path[400] = "";

/* Bildirim seridi */
static char              g_dos_notice[192]  = "";
static double            g_dos_notice_ts    = -10.0;
static int               g_dos_notice_err   = 0;

/* ===== Yardimcilar ===== */
static void dos_ui_msg(int is_err, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_dos_notice, sizeof(g_dos_notice), fmt, ap);
    va_end(ap);
    g_dos_notice_err = is_err;
    g_dos_notice_ts  = GetTime();
}

static int dos_ci_contains(const char *hay, const char *needle) {
    if (!needle || !needle[0]) return 1;
    if (!hay || !hay[0]) return 0;
    size_t nl = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t k = 0;
        while (k < nl && p[k] &&
               tolower((unsigned char)p[k]) == tolower((unsigned char)needle[k])) {
            k++;
        }
        if (k == nl) return 1;
    }
    return 0;
}

static Color dos_grade_color(DossierRiskGrade g) {
    switch (g) {
    case DOSSIER_RISK_CRITICAL: return COLOR_RED;
    case DOSSIER_RISK_HIGH:     return COLOR_ORANGE;
    case DOSSIER_RISK_MEDIUM:   return COLOR_ACCENT2;
    case DOSSIER_RISK_LOW:      return COLOR_GREEN;
    default:                    return (Color){142, 148, 158, 255};
    }
}

static Color dos_sev_color(int sev) {
    if (sev >= 4) return COLOR_RED;
    if (sev == 3) return COLOR_ORANGE;
    if (sev == 2) return COLOR_ACCENT2;
    if (sev == 1) return COLOR_GREEN;
    return COLOR_TEXT_DIM;
}

static Color dos_src_color(DossierSourceKind s) {
    switch (s) {
    case DOSSIER_SRC_WARDEN:  return COLOR_RED;
    case DOSSIER_SRC_SONAR:   return COLOR_ACCENT2;
    case DOSSIER_SRC_ARBITER: return COLOR_SOFT_ORANGE;
    case DOSSIER_SRC_AEGIS:   return COLOR_ORANGE;
    default:                  return COLOR_GREEN;
    }
}

static Color dos_posture_color(const char *letter) {
    if (!letter || !letter[0]) return COLOR_TEXT_SEC;
    if (letter[0] == 'F') return COLOR_RED;
    if (letter[0] == 'D') return COLOR_ORANGE;
    if (letter[0] == 'C') return COLOR_ACCENT2;
    return COLOR_GREEN;
}

static void dos_fmt_hms_ui(time_t ts, char *out, size_t sz) {
    if (ts <= 0) { snprintf(out, sz, "-"); return; }
    struct tm tmv;
    if (localtime_r(&ts, &tmv))
        snprintf(out, sz, "%02d:%02d:%02d", tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
    else
        snprintf(out, sz, "-");
}

static void dos_fmt_rate_ui(float bps, char *out, size_t sz) {
    if (bps < 1.0f)                   snprintf(out, sz, "0 B/s");
    else if (bps < 1024.0f)           snprintf(out, sz, "%.0f B/s", bps);
    else if (bps < 1024.0f * 1024.0f) snprintf(out, sz, "%.1f KB/s", bps / 1024.0f);
    else                              snprintf(out, sz, "%.2f MB/s", bps / (1024.0f * 1024.0f));
}

static int dos_btn_in_clip(Rectangle r, Rectangle clip, const char *lbl,
                           Color col, int enabled, int fsz) {
    if (r.y + r.height < clip.y || r.y > clip.y + clip.height) return 0;
    int in_clip = CheckCollisionPointRec(GetMousePosition(), clip);
    int clk = ui_action_btn(r, lbl, col, enabled, fsz);
    return (clk && in_clip);
}

static void dos_sync_note_editor(const DossierHost *h) {
    if (!h) {
        g_dos_note_loaded_ip[0] = '\0';
        g_dos_tag_buf[0] = '\0';
        g_dos_note_buf[0] = '\0';
        g_dos_note_edit = 0;
        return;
    }
    if (strcmp(g_dos_note_loaded_ip, h->ip) != 0) {
        snprintf(g_dos_note_loaded_ip, sizeof(g_dos_note_loaded_ip), "%s", h->ip);
        snprintf(g_dos_tag_buf, sizeof(g_dos_tag_buf), "%s", h->analyst_tag);
        snprintf(g_dos_note_buf, sizeof(g_dos_note_buf), "%s", h->analyst_note);
        g_dos_note_edit = 0;
    }
}

static void dos_do_export(DossierExportFormat fmt, DossierExportScope scope, const char *target_ip) {
    if (!g_dos_snap) return;
    if (!g_exp_inited) {
        dossier_default_export_opts(&g_exp_opts);
        g_exp_inited = 1;
    }
    DossierExportOpts run = g_exp_opts;
    run.format = fmt;
    run.scope  = scope;
    if (scope == DOSSIER_SCOPE_HOST && target_ip && target_ip[0]) {
        snprintf(run.target_ip, sizeof(run.target_ip), "%.45s", target_ip);
        if (strcmp(run.title, "Ashwire Ağ Güvenlik Denetim Raporu") == 0) {
            snprintf(run.title, sizeof(run.title), "Cihaz 360° Güvenlik Dosyası — %.45s", target_ip);
        }
    }
    char out_p[400] = "", err[192] = "";
    if (dossier_export_report(g_dos_snap, &run, out_p, sizeof(out_p), err, sizeof(err)) == 0) {
        snprintf(g_last_exp_path, sizeof(g_last_exp_path), "%s", out_p);
        if (fmt == DOSSIER_FMT_HTML)
            snprintf(g_last_html_path, sizeof(g_last_html_path), "%s", out_p);
        const char *fn = strrchr(out_p, '/');
        dos_ui_msg(0, "Rapor kaydedildi: %.140s", fn ? fn + 1 : out_p);
    } else {
        dos_ui_msg(1, "Dışa aktarma hatası: %.140s", err[0] ? err : "bilinmeyen hata");
    }
}

/* ===== Disaridan Cihaz Odaklama (DASHBOARD / ATLAS'tan tek tik gecis) ===== */
void gui_dossier_focus_ip(const char *ip) {
    if (ip && ip[0]) {
        snprintf(g_dos_sel_ip, sizeof(g_dos_sel_ip), "%.45s", ip);
        g_dos_note_loaded_ip[0] = '\0';
        g_dos_prof_scroll = 0.0f;
        g_dos_prof_content_h = 0.0f;
    }
    g_dos_subtab = 0;
    g_dos_force_refresh = 1;
    g_active_tab = TAB_DOSSIER;
}

void gui_dossier_cleanup(void) {
    if (g_dos_snap) {
        dossier_free_snapshot(g_dos_snap);
        g_dos_snap = NULL;
    }
}

/* ===== Subtab 0: CIHAZ 360° ===== */
static const DossierSnapshot *g_sort_snap_ctx = NULL;
static int dos_host_idx_cmp(const void *pa, const void *pb) {
    int ia = *(const int *)pa;
    int ib = *(const int *)pb;
    const DossierHost *a = &g_sort_snap_ctx->hosts[ia];
    const DossierHost *b = &g_sort_snap_ctx->hosts[ib];
    if (g_dos_sort == 1) return strcmp(a->ip, b->ip);
    if (g_dos_sort == 2) {
        if (b->alert_total != a->alert_total) return b->alert_total - a->alert_total;
        return b->risk_total - a->risk_total;
    }
    if (g_dos_sort == 3) {
        if (b->open_ports_total != a->open_ports_total) return b->open_ports_total - a->open_ports_total;
        return b->vuln_total - a->vuln_total;
    }
    if (b->risk_total != a->risk_total) return b->risk_total - a->risk_total;
    return strcmp(a->ip, b->ip);
}

static void dos_draw_risk_bar(int x, int y, int w, const char *label,
                              int val, int max_v, Color col) {
    char vtxt[24];
    snprintf(vtxt, sizeof(vtxt), "%d / %d", val, max_v);
    int vw = ui_text_w(vtxt, 7);
    ui_clip_text(x, y, 7, COLOR_TEXT_SEC, w - vw - 6, label);
    DrawTextC(vtxt, x + w - vw, y, 7, val > 0 ? col : COLOR_TEXT_DIM);

    Rectangle bg = {(float)x, (float)(y + 11), (float)w, 6.0f};
    DrawRectangleRounded(bg, 0.5f, 4, (Color){14, 15, 18, 230});
    if (val > 0 && max_v > 0) {
        float fw = (float)w * ((float)val / (float)max_v);
        if (fw > (float)w) fw = (float)w;
        if (fw < 4.0f) fw = 4.0f;
        DrawRectangleRounded((Rectangle){bg.x, bg.y, fw, bg.height}, 0.5f, 4, col);
    }
}

static void dos_draw_subtab_profile(int px, int py, int pw, int ph, const DossierSnapshot *snap) {
    int left_w = (pw < 980) ? 238 : 268;
    int right_w = pw - left_w - 8;
    if (right_w < 320) right_w = 320;

    Rectangle lp = {(float)px, (float)py, (float)left_w, (float)ph};
    Rectangle rp = {(float)(px + left_w + 8), (float)py, (float)right_w, (float)ph};
    DrawRoundedPanel(lp, COLOR_PANEL, COLOR_BORDER);
    DrawRoundedPanel(rp, COLOR_PANEL, COLOR_BORDER);

    /* ---- SOL: Risk Sirali Cihaz Listesi ---- */
    int lx = px + 10, ly = py + 10, lw = left_w - 20;
    char lcnt[24];
    snprintf(lcnt, sizeof(lcnt), "%d cihaz", snap->host_count);
    ui_section_header(lx, ly, lw, "AĞ CİHAZLARI", COLOR_ACCENT, lcnt, COLOR_TEXT_DIM);
    ly += 16;

    /* Arama kutusu */
    int has_q = (g_dos_search[0] != '\0');
    int clrw = has_q ? 20 : 0;
    Rectangle sb = {(float)lx, (float)ly, (float)(lw - (has_q ? clrw + 4 : 0)), 20};
    if (GuiTextBox(sb, g_dos_search, (int)sizeof(g_dos_search), g_dos_search_edit))
        g_dos_search_edit = !g_dos_search_edit;
    if (!g_dos_search_edit && !g_dos_search[0])
        DrawTextC("IP, MAC, üretici, etiket...", lx + 6, ly + 6, 7, COLOR_TEXT_DIM);
    if (has_q && ui_action_btn((Rectangle){(float)(lx + lw - clrw), (float)ly, (float)clrw, 20},
                               "×", COLOR_TEXT_DIM, 1, 9)) {
        g_dos_search[0] = '\0';
        g_dos_list_scroll = 0.0f;
    }
    ly += 24;

    /* Siralama cipleri */
    static const char *slbls[4] = { "RİSK", "IP", "ALARM", "PORT" };
    int sg = 3, sw = (lw - sg * 3) / 4;
    for (int s = 0; s < 4; s++) {
        int sx = lx + s * (sw + sg);
        int sw0 = (s == 3) ? (lx + lw - sx) : sw;
        if (ui_toggle_chip((Rectangle){(float)sx, (float)ly, (float)sw0, 18},
                           slbls[s], g_dos_sort == s, COLOR_ACCENT2, 1, 7)) {
            g_dos_sort = s;
            g_dos_list_scroll = 0.0f;
        }
    }
    ly += 23;

    /* Filtre & siralama */
    int idxs[DOSSIER_MAX_HOSTS];
    int match_n = 0;
    for (int i = 0; i < snap->host_count; i++) {
        const DossierHost *h = &snap->hosts[i];
        if (g_dos_search[0]) {
            if (!dos_ci_contains(h->ip, g_dos_search) &&
                !dos_ci_contains(h->mac, g_dos_search) &&
                !dos_ci_contains(h->vendor, g_dos_search) &&
                !dos_ci_contains(h->hostname, g_dos_search) &&
                !dos_ci_contains(h->device_type, g_dos_search) &&
                !dos_ci_contains(h->analyst_tag, g_dos_search))
                continue;
        }
        idxs[match_n++] = i;
    }
    if (match_n > 1) {
        g_sort_snap_ctx = snap;
        qsort(idxs, (size_t)match_n, sizeof(int), dos_host_idx_cmp);
    }

    int lh = (py + ph - 10) - ly;
    if (lh < 40) lh = 40;
    Rectangle lr = {(float)lx, (float)ly, (float)lw, (float)lh};
    DrawRectangleRounded(lr, 0.03f, 5, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(lr, 0.03f, 5, 1.0f, ui_alpha(COLOR_BORDER, 125));

    const int row_h = 40;
    float content_h = (float)(match_n * row_h + 6);
    float max_sc = content_h - (float)lh;
    if (max_sc < 0.0f) max_sc = 0.0f;
    if (CheckCollisionPointRec(GetMousePosition(), lr)) {
        float w = GetMouseWheelMove();
        if (w != 0.0f) g_dos_list_scroll -= w * 34.0f;
    }
    if (g_dos_list_scroll < 0.0f) g_dos_list_scroll = 0.0f;
    if (g_dos_list_scroll > max_sc) g_dos_list_scroll = max_sc;

    int sc_w = max_sc > 0.0f ? (lw - 8) : (lw - 2);
    BeginScissorModeScaled(lx + 1, ly + 1, sc_w, lh - 2);
    if (match_n == 0) {
        DrawTextC("Eşleşen cihaz bulunamadı.", lx + 10, ly + 12, 8, COLOR_TEXT_DIM);
    }
    for (int k = 0; k < match_n; k++) {
        const DossierHost *h = &snap->hosts[idxs[k]];
        int ry0 = ly + 3 + k * row_h - (int)g_dos_list_scroll;
        if (ry0 + row_h < ly || ry0 > ly + lh) continue;

        int is_sel = (strcmp(h->ip, g_dos_sel_ip) == 0);
        Rectangle rr = {(float)(lx + 3), (float)ry0, (float)(sc_w - 4), (float)(row_h - 3)};
        int hov = CheckCollisionPointRec(GetMousePosition(), rr) &&
                  CheckCollisionPointRec(GetMousePosition(), lr);
        Color gc = dos_grade_color(h->risk_grade);

        if (is_sel) {
            DrawRectangleRounded(rr, 0.14f, 4, COLOR_SELECTED);
            DrawRectangleRoundedLinesEx(rr, 0.14f, 4, 1.0f, ui_alpha(COLOR_ACCENT, 190));
        } else if (hov) {
            DrawRectangleRounded(rr, 0.14f, 4, COLOR_PANEL_HOVER);
        } else {
            DrawRectangleRounded(rr, 0.14f, 4, ui_alpha(COLOR_SURFACE, 150));
        }
        DrawRectangle((int)rr.x + 1, (int)rr.y + 4, 3, (int)rr.height - 8, gc);

        /* Ust satir: IP + Risk puani */
        char rb[20];
        snprintf(rb, sizeof(rb), "%d", h->risk_total);
        int rbw = ui_text_w(rb, 8) + 12;
        char hdr[64];
        if (h->is_gateway) snprintf(hdr, sizeof(hdr), "GW · %.40s", h->ip);
        else if (h->is_local) snprintf(hdr, sizeof(hdr), "YEREL · %.36s", h->ip);
        else snprintf(hdr, sizeof(hdr), "%.45s", h->ip);

        ui_clip_text((int)rr.x + 10, (int)rr.y + 5, 8, is_sel ? COLOR_TEXT : COLOR_TEXT_SEC,
                     (int)rr.width - 18 - rbw, hdr);
        ui_pill_badge((int)(rr.x + rr.width) - rbw - 4, (int)rr.y + 4, rb, 7, gc);

        /* Alt satir: alt bilgi + kisa gostergeler */
        char ind[48] = "";
        if (h->is_arp_blocked) snprintf(ind, sizeof(ind), "KES");
        else if (h->vuln_crit > 0) snprintf(ind, sizeof(ind), "CVE:%d", h->vuln_total);
        else if (h->alert_total > 0) snprintf(ind, sizeof(ind), "!%d", h->alert_total);
        else if (h->open_ports_total > 0) snprintf(ind, sizeof(ind), "P:%d", h->open_ports_total);
        else if (h->analyst_tag[0]) snprintf(ind, sizeof(ind), "%.10s", h->analyst_tag);
        int iw = ind[0] ? (ui_text_w(ind, 7) + 8) : 0;

        const char *sub = h->hostname[0] ? h->hostname
                          : (h->vendor[0] ? h->vendor : h->device_type);
        ui_clip_text((int)rr.x + 10, (int)rr.y + 21, 7, COLOR_TEXT_DIM,
                     (int)rr.width - 18 - iw, sub);
        if (ind[0]) {
            Color ic = h->is_arp_blocked ? COLOR_RED
                       : (h->vuln_crit > 0 || h->alert_crit > 0 ? COLOR_RED : COLOR_SOFT_ORANGE);
            DrawTextC(ind, (int)(rr.x + rr.width) - iw, (int)rr.y + 21, 7, ic);
        }

        if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
            snprintf(g_dos_sel_ip, sizeof(g_dos_sel_ip), "%s", h->ip);
            g_dos_prof_scroll = 0.0f;
            g_dos_prof_content_h = 0.0f;
            g_dos_note_loaded_ip[0] = '\0';
        }
    }
    EndScissorMode();
    if (max_sc > 0.0f)
        draw_custom_scrollbar((float)(lx + lw - 6), (float)(ly + 2), 5.0f,
                              (float)(lh - 4), content_h, &g_dos_list_scroll);

    /* ---- SAG: Secili Cihazin 360° Kaydirilabilir Profili ---- */
    const DossierHost *sel = NULL;
    for (int i = 0; i < snap->host_count; i++) {
        if (strcmp(snap->hosts[i].ip, g_dos_sel_ip) == 0) { sel = &snap->hosts[i]; break; }
    }
    if (!sel && snap->host_count > 0) {
        sel = &snap->hosts[0];
        snprintf(g_dos_sel_ip, sizeof(g_dos_sel_ip), "%s", sel->ip);
    }
    dos_sync_note_editor(sel);

    int rx = (int)rp.x + 12, ry = (int)rp.y + 10, rw = (int)rp.width - 24, rh = (int)rp.height - 20;
    if (!sel) {
        DrawTextC("Henüz keşfedilen cihaz yok. Ağ taramasının tamamlanmasını bekleyin.",
                  rx, ry + 20, 9, COLOR_TEXT_DIM);
        return;
    }

    Rectangle clip = {(float)rx, (float)ry, (float)rw, (float)rh};
    float pmax = g_dos_prof_content_h - (float)rh;
    if (pmax < 0.0f) pmax = 0.0f;
    if (CheckCollisionPointRec(GetMousePosition(), clip)) {
        float w = GetMouseWheelMove();
        if (w != 0.0f) g_dos_prof_scroll -= w * 38.0f;
    }
    if (g_dos_prof_scroll < 0.0f) g_dos_prof_scroll = 0.0f;
    if (g_dos_prof_scroll > pmax) g_dos_prof_scroll = pmax;

    int cw = (pmax > 0.0f) ? (rw - 10) : rw;
    BeginScissorModeScaled(rx, ry, cw + 1, rh);
    int y = ry - (int)g_dos_prof_scroll;
    int y0 = y;
    Color gc = dos_grade_color(sel->risk_grade);

    /* 1. HERO KIMLIK & TEK TIK RAPOR KARTI */
    int hero_h = 104;
    DrawRectangleRounded((Rectangle){(float)rx, (float)y, (float)cw, (float)hero_h},
                         0.04f, 6, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)rx, (float)y, (float)cw, (float)hero_h},
                                0.04f, 6, 1.0f, ui_alpha(gc, 165));

    /* Sagda buyuk Risk Skoru kutusu */
    int rbox_w = 102;
    Rectangle rbox = {(float)(rx + cw - rbox_w - 10), (float)(y + 10), (float)rbox_w, 56};
    DrawRectangleRounded(rbox, 0.14f, 5, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(rbox, 0.14f, 5, 1.0f, ui_alpha(gc, 190));
    char rnum[16];
    snprintf(rnum, sizeof(rnum), "%d", sel->risk_total);
    int rnw = ui_text_w(rnum, 20);
    DrawTextBold(rnum, (int)(rbox.x + (rbox.width - rnw) / 2), (int)rbox.y + 6, 20, 1.0f, gc);
    const char *glbl = dossier_risk_label(sel->risk_grade);
    int glw = ui_text_w(glbl, 8);
    DrawTextC(glbl, (int)(rbox.x + (rbox.width - glw) / 2), (int)rbox.y + 34, 8, gc);
    DrawTextC("/100 RİSK", (int)rbox.x + 26, (int)rbox.y + 44, 6, COLOR_TEXT_DIM);

    /* Sol ust: IP + rozetler */
    int text_lim = cw - rbox_w - 28;
    DrawCircle(rx + 14, y + 18, 4.0f, gc);
    DrawTextBold(sel->ip, rx + 24, y + 11, 13, 0.8f, COLOR_TEXT);
    int bx = rx + 24 + ui_text_w_sp(sel->ip, 13, 0.8f) + 10;
    int blim = rx + text_lim;
    if (sel->is_gateway && bx + 64 < blim)
        bx += ui_pill_badge(bx, y + 11, "AĞ GEÇİDİ", 7, COLOR_ACCENT2) + 4;
    if (sel->is_local && bx + 58 < blim)
        bx += ui_pill_badge(bx, y + 11, "BU CİHAZ", 7, COLOR_GREEN) + 4;
    if (sel->is_arp_blocked && bx + 52 < blim)
        bx += ui_pill_badge(bx, y + 11, "ARP KES", 7, COLOR_RED) + 4;
    if (sel->aegis_protected && bx + 64 < blim)
        bx += ui_pill_badge(bx, y + 11, "KORUMALI", 7, COLOR_GREEN) + 4;
    else if (sel->aegis_active_count > 0 && bx + 66 < blim)
        bx += ui_pill_badge(bx, y + 11, "AEGIS AKTİF", 7, COLOR_ORANGE) + 4;
    if (sel->analyst_tag[0] && bx + ui_text_w(sel->analyst_tag, 7) + 14 < blim)
        ui_pill_badge(bx, y + 11, sel->analyst_tag, 7, COLOR_ACCENT2);

    /* Orta bilgi satirlari */
    char id1[220];
    snprintf(id1, sizeof(id1), "%.44s%s%.24s%s%.64s%s%.48s",
             sel->device_type,
             sel->mac[0] ? " · " : "", sel->mac,
             sel->vendor[0] ? " · " : "", sel->vendor,
             sel->hostname[0] ? " · " : "", sel->hostname);
    ui_clip_text(rx + 12, y + 32, 8, COLOR_TEXT_SEC, text_lim, id1);

    char t1[16], t2[16], rin[20], rout[20], id2[192];
    dos_fmt_hms_ui(sel->discovered_at, t1, sizeof(t1));
    dos_fmt_hms_ui(sel->last_seen, t2, sizeof(t2));
    dos_fmt_rate_ui(sel->bps_in, rin, sizeof(rin));
    dos_fmt_rate_ui(sel->bps_out, rout, sizeof(rout));
    snprintf(id2, sizeof(id2), "OS: %.36s · İlk: %s · Son: %s · RX %s · TX %s",
             sel->os_guess[0] ? sel->os_guess : "Bilinmiyor", t1, t2, rin, rout);
    ui_clip_text(rx + 12, y + 48, 7, COLOR_TEXT_DIM, text_lim, id2);

    /* Hero alt aksiyon & tek-tik cihaz raporu seridi */
    DrawRectangle(rx + 8, y + 69, cw - 16, 1, ui_alpha(COLOR_BORDER, 90));
    int ax = rx + 10, ay = y + 75;
    if (dos_btn_in_clip((Rectangle){(float)ax, (float)ay, 74, 21}, clip, "SONAR TARA", COLOR_ACCENT2, 1, 7))
        gui_sonar_focus_ip(sel->ip);
    ax += 79;
    if (dos_btn_in_clip((Rectangle){(float)ax, (float)ay, 78, 21}, clip, "SIPHON FİLTRE", COLOR_SOFT_ORANGE, 1, 7))
        gui_siphon_filter_ip(sel->ip);
    ax += 83;
    if (dos_btn_in_clip((Rectangle){(float)ax, (float)ay, 70, 21}, clip, "ARBITER", COLOR_ACCENT, !sel->is_gateway, 7))
        gui_arbiter_focus_ip(sel->ip);
    ax += 75;
    if (dos_btn_in_clip((Rectangle){(float)ax, (float)ay, 56, 21}, clip, "AEGIS", COLOR_ORANGE, 1, 7))
        g_active_tab = TAB_AEGIS;

    /* Sag alt: bu cihazin tek tik dosyasini disa aktar */
    int ex = rx + cw - 10;
    ex -= 46;
    if (dos_btn_in_clip((Rectangle){(float)ex, (float)ay, 46, 21}, clip, "JSON", COLOR_GREEN, 1, 7))
        dos_do_export(DOSSIER_FMT_JSON, DOSSIER_SCOPE_HOST, sel->ip);
    ex -= 44;
    if (dos_btn_in_clip((Rectangle){(float)ex, (float)ay, 40, 21}, clip, "MD", COLOR_ACCENT2, 1, 7))
        dos_do_export(DOSSIER_FMT_MARKDOWN, DOSSIER_SCOPE_HOST, sel->ip);
    ex -= 54;
    if (dos_btn_in_clip((Rectangle){(float)ex, (float)ay, 50, 21}, clip, "HTML", COLOR_ACCENT, 1, 7))
        dos_do_export(DOSSIER_FMT_HTML, DOSSIER_SCOPE_HOST, sel->ip);
    if (ex - (ax + 64) > 74)
        DrawTextC("Cihaz Raporu:", ex - 70, ay + 6, 7, COLOR_TEXT_DIM);

    y += hero_h + 10;

    /* 2. RISK BILESEN KIRILIMI KARTI (4 motor cubuk grafigi) */
    ui_section_header(rx, y, cw, "RİSK BİLEŞEN KIRILIMI (0-100)", gc, sel->risk_reasons, COLOR_TEXT_SEC);
    y += 15;
    int rb_h = 72;
    DrawRectangleRounded((Rectangle){(float)rx, (float)y, (float)cw, (float)rb_h}, 0.05f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)rx, (float)y, (float)cw, (float)rb_h},
                                0.05f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));
    int half = (cw - 32) / 2;
    dos_draw_risk_bar(rx + 10, y + 10, half, "WARDEN · IDS Alarmları & Bayraklar",
                      sel->risk_warden, 40, COLOR_RED);
    dos_draw_risk_bar(rx + 22 + half, y + 10, half, "SONAR · Açık Portlar & CVE",
                      sel->risk_sonar, 35, COLOR_ORANGE);
    dos_draw_risk_bar(rx + 10, y + 40, half, "ARBITER · Engel & Hız Politikası",
                      sel->risk_arbiter, 15, COLOR_ACCENT2);
    dos_draw_risk_bar(rx + 22 + half, y + 40, half, "AEGIS · Otonom Müdahale & Karantina",
                      sel->risk_aegis, 10, COLOR_GREEN);
    y += rb_h + 10;

    /* 3. KALICI ANALIST ETIKETI & NOTU KARTI */
    ui_section_header(rx, y, cw, "ANALİST ETİKETİ & NOTU", COLOR_ACCENT2,
                      "~/.config/ashwire/dossier_notes.conf", COLOR_TEXT_DIM);
    y += 15;
    int nt_h = 40;
    DrawRectangleRounded((Rectangle){(float)rx, (float)y, (float)cw, (float)nt_h}, 0.05f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)rx, (float)y, (float)cw, (float)nt_h},
                                0.05f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));
    int tag_w = 126;
    int save_w = 64, clr_w = 24;
    int note_w = cw - tag_w - save_w - clr_w - 36;
    if (note_w < 100) note_w = 100;

    Rectangle tb1 = {(float)(rx + 8), (float)(y + 9), (float)tag_w, 22};
    if (GuiTextBox(tb1, g_dos_tag_buf, (int)sizeof(g_dos_tag_buf), g_dos_note_edit == 1))
        g_dos_note_edit = (g_dos_note_edit == 1) ? 0 : 1;
    if (g_dos_note_edit != 1 && !g_dos_tag_buf[0])
        DrawTextC("Etiket (örn. Sunucu)", (int)tb1.x + 6, (int)tb1.y + 7, 7, COLOR_TEXT_DIM);

    Rectangle tb2 = {tb1.x + tb1.width + 6.0f, (float)(y + 9), (float)note_w, 22};
    if (GuiTextBox(tb2, g_dos_note_buf, (int)sizeof(g_dos_note_buf), g_dos_note_edit == 2))
        g_dos_note_edit = (g_dos_note_edit == 2) ? 0 : 2;
    if (g_dos_note_edit != 2 && !g_dos_note_buf[0])
        DrawTextC("Kalıcı analist notu yazın...", (int)tb2.x + 6, (int)tb2.y + 7, 7, COLOR_TEXT_DIM);

    const char *nkey = sel->mac[0] ? sel->mac : sel->ip;
    if (dos_btn_in_clip((Rectangle){tb2.x + tb2.width + 6.0f, (float)(y + 9), (float)save_w, 22},
                        clip, "KAYDET", COLOR_GREEN, 1, 7)) {
        if (dossier_set_note(nkey, g_dos_tag_buf, g_dos_note_buf) == 0) {
            g_dos_force_refresh = 1;
            dos_ui_msg(0, "Analist notu kaydedildi (%s).", sel->ip);
        } else {
            dos_ui_msg(1, "Analist notu diske yazılamadı.");
        }
    }
    if (dos_btn_in_clip((Rectangle){tb2.x + tb2.width + save_w + 10.0f, (float)(y + 9), (float)clr_w, 22},
                        clip, "×", COLOR_RED, 1, 9)) {
        g_dos_tag_buf[0] = '\0';
        g_dos_note_buf[0] = '\0';
        dossier_set_note(nkey, "", "");
        g_dos_force_refresh = 1;
        dos_ui_msg(0, "Analist notu temizlendi (%s).", sel->ip);
    }
    y += nt_h + 10;

    /* 4. SONAR · ACIK PORTLAR & CVE BULGULARI */
    char shdr[64];
    if (sel->sonar_scanning) snprintf(shdr, sizeof(shdr), "TARANIYOR...");
    else if (sel->sonar_scanned) snprintf(shdr, sizeof(shdr), "%d açık · %d CVE (CVSS %.1f)",
                                          sel->open_ports_total, sel->vuln_total, sel->max_cvss);
    else snprintf(shdr, sizeof(shdr), "Henüz taranmadı");
    ui_section_header(rx, y, cw, "SONAR · SERVİSLER & CVE", COLOR_ACCENT2, shdr,
                      sel->vuln_crit > 0 ? COLOR_RED : COLOR_TEXT_DIM);
    y += 15;
    int s_h = 26;
    if (sel->port_count > 0) s_h = 22 + sel->port_count * 18;
    if (sel->cve_count > 0)  s_h += 18 + sel->cve_count * 32;
    DrawRectangleRounded((Rectangle){(float)rx, (float)y, (float)cw, (float)s_h}, 0.04f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)rx, (float)y, (float)cw, (float)s_h},
                                0.04f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));
    int sy = y + 7;
    if (sel->port_count == 0 && sel->cve_count == 0) {
        DrawTextC("Açık port veya CVE kaydı yok. Üstteki 'SONAR TARA' ile bu cihazı tarayabilirsiniz.",
                  rx + 10, sy + 2, 7, COLOR_TEXT_DIM);
    } else {
        if (sel->port_count > 0) {
            DrawTextC("PORT", rx + 10, sy, 7, COLOR_TEXT_DIM);
            DrawTextC("SERVİS", rx + 70, sy, 7, COLOR_TEXT_DIM);
            DrawTextC("ÜRÜN / SÜRÜM", rx + 150, sy, 7, COLOR_TEXT_DIM);
            DrawTextC("BİLGİ / TLS", rx + 310, sy, 7, COLOR_TEXT_DIM);
            sy += 13;
            for (int p = 0; p < sel->port_count; p++) {
                const DossierPort *dp = &sel->ports[p];
                char pt[20];
                snprintf(pt, sizeof(pt), "%d%s", dp->port, dp->is_ssl ? " TLS" : "");
                DrawTextC(pt, rx + 10, sy, 8, COLOR_ACCENT2);
                ui_clip_text(rx + 70, sy, 8, COLOR_TEXT, 74, dp->service);
                char pv[88];
                snprintf(pv, sizeof(pv), "%.44s%s%.30s",
                         dp->product[0] ? dp->product : "-",
                         dp->version[0] ? " " : "", dp->version);
                ui_clip_text(rx + 150, sy, 7, COLOR_TEXT_SEC, 152, pv);
                if (cw > 340)
                    ui_clip_text(rx + 310, sy, 7, COLOR_TEXT_DIM, cw - 320,
                                 dp->info[0] ? dp->info : "-");
                sy += 18;
            }
        }
        if (sel->cve_count > 0) {
            sy += 4;
            DrawTextC("EŞLEŞEN CVE ZAFİYETLERİ:", rx + 10, sy, 7, COLOR_ORANGE);
            sy += 13;
            for (int c = 0; c < sel->cve_count; c++) {
                const DossierCve *dc = &sel->cves[c];
                Color cc = cve_severity_color(dc->severity);
                char cv[16];
                snprintf(cv, sizeof(cv), "%.1f", dc->cvss);
                int cw0 = ui_pill_badge(rx + 10, sy, cv, 7, cc);
                char ct[96];
                snprintf(ct, sizeof(ct), "%s (Port %d) · %.60s", dc->cve_id, dc->port, dc->description);
                ui_clip_text(rx + 14 + cw0, sy + 2, 7, COLOR_TEXT, cw - cw0 - 26, ct);
                if (dc->recommendation[0]) {
                    char rec[210];
                    snprintf(rec, sizeof(rec), "Öneri: %.190s", dc->recommendation);
                    ui_clip_text(rx + 18, sy + 16, 7, COLOR_GREEN, cw - 28, rec);
                }
                sy += 32;
            }
        }
    }
    y += s_h + 10;

    /* 5. WARDEN · IDS ALARMLARI & KORELASYON */
    char whdr[64];
    snprintf(whdr, sizeof(whdr), "Saldırı:%u · Kurban:%u · %d alarm · %d olay",
             sel->attack_score, sel->victim_score, sel->alert_total, sel->incident_count);
    ui_section_header(rx, y, cw, "WARDEN · IDS & KORELASYON", COLOR_RED, whdr,
                      sel->alert_total > 0 ? COLOR_RED : COLOR_TEXT_DIM);
    y += 15;
    int w_h = 26;
    if (sel->incident_count > 0 || sel->alert_count > 0) {
        w_h = 14 + sel->incident_count * 20 + sel->alert_count * 19;
        if (sel->alert_count > 0) w_h += 14;
    }
    DrawRectangleRounded((Rectangle){(float)rx, (float)y, (float)cw, (float)w_h}, 0.04f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)rx, (float)y, (float)cw, (float)w_h},
                                0.04f, 5, 1.0f, ui_alpha(sel->alert_total > 0 ? COLOR_RED : COLOR_BORDER, 130));
    int wy = y + 7;
    if (sel->incident_count == 0 && sel->alert_count == 0) {
        DrawTextC("Bu cihaz için kayıtlı WARDEN IDS alarmı veya korelasyon olayı yok.",
                  rx + 10, wy + 2, 7, COLOR_TEXT_DIM);
    } else {
        for (int i = 0; i < sel->incident_count; i++) {
            const DossierIncident *inc = &sel->incidents[i];
            int bw0 = ui_pill_badge(rx + 10, wy, dossier_killchain_label(inc->killchain), 7, COLOR_RED);
            char iln[160];
            snprintf(iln, sizeof(iln), "%s → %s · %u uyarı · %.60s",
                     inc->attacker_ip, inc->victim_ip, inc->alert_count, inc->last_sig);
            ui_clip_text(rx + 16 + bw0, wy + 2, 7, COLOR_TEXT, cw - bw0 - 26, iln);
            wy += 20;
        }
        if (sel->alert_count > 0) {
            DrawTextC("ZAMAN", rx + 10, wy, 7, COLOR_TEXT_DIM);
            DrawTextC("ÖNEM", rx + 74, wy, 7, COLOR_TEXT_DIM);
            DrawTextC("İMZA", rx + 132, wy, 7, COLOR_TEXT_DIM);
            DrawTextC("KARŞI IP / GÜVEN", rx + cw - 150, wy, 7, COLOR_TEXT_DIM);
            wy += 13;
            for (int a = 0; a < sel->alert_count; a++) {
                const DossierAlert *da = &sel->alerts[a];
                Color sc = dos_sev_color(da->sev_rank);
                ui_clip_text(rx + 10, wy, 7, COLOR_TEXT_DIM, 60, da->timestamp);
                DrawTextC(da->severity, rx + 74, wy, 7, sc);
                ui_clip_text(rx + 132, wy, 7, COLOR_TEXT, cw - 290, da->sig_name);
                char ci[64];
                snprintf(ci, sizeof(ci), "%s %.26s · %%%u",
                         da->is_attacker ? "→" : "←", da->other_ip, (unsigned)da->confidence);
                ui_clip_text(rx + cw - 150, wy, 7, COLOR_TEXT_SEC, 140, ci);
                wy += 19;
            }
        }
    }
    y += w_h + 10;

    /* 6. ARBITER · POLITIKA & ALAN ADLARI */
    char ahdr[64];
    if (sel->is_rate_limited)
        snprintf(ahdr, sizeof(ahdr), "%d kural · %lu blok · Hız %d/%d kbps",
                 sel->arb_rule_count, sel->arb_hits, sel->rl_down_kbps, sel->rl_up_kbps);
    else
        snprintf(ahdr, sizeof(ahdr), "%d kural · %lu blok · %d domain",
                 sel->arb_rule_count, sel->arb_hits, sel->domain_total);
    ui_section_header(rx, y, cw, "ARBITER · POLİTİKA & DOMAİNLER", COLOR_SOFT_ORANGE, ahdr, COLOR_TEXT_DIM);
    y += 15;
    int a_h = (sel->domain_count > 0) ? (14 + sel->domain_count * 18) : 26;
    DrawRectangleRounded((Rectangle){(float)rx, (float)y, (float)cw, (float)a_h}, 0.04f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)rx, (float)y, (float)cw, (float)a_h},
                                0.04f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));
    int ay0 = y + 7;
    if (sel->domain_count == 0) {
        DrawTextC("Bu cihaz için gözlemlenen domain kaydı yok.", rx + 10, ay0 + 2, 7, COLOR_TEXT_DIM);
    } else {
        for (int d = 0; d < sel->domain_count; d++) {
            const DossierDomain *dd = &sel->domains[d];
            ui_clip_text(rx + 10, ay0, 7, dd->blocked ? COLOR_RED : COLOR_GREEN, cw - 130, dd->domain);
            char cnts[24];
            snprintf(cnts, sizeof(cnts), "x%lu", dd->count);
            DrawTextC(cnts, rx + cw - 110, ay0, 7, COLOR_TEXT_DIM);
            DrawTextC(dd->blocked ? "ENGELLİ" : "İZİN", rx + cw - 58, ay0, 7,
                      dd->blocked ? COLOR_RED : COLOR_TEXT_DIM);
            ay0 += 18;
        }
    }
    y += a_h + 10;

    /* 7. AEGIS · OTONOM MUDAHALE GECMISI */
    char eghdr[64];
    snprintf(eghdr, sizeof(eghdr), "%d aktif · %d bekleyen · %d kayıt",
             sel->aegis_active_count, sel->aegis_pending_count, sel->aegis_event_count);
    ui_section_header(rx, y, cw, "AEGIS · OTONOM MÜDAHALELER", COLOR_ORANGE, eghdr, COLOR_TEXT_DIM);
    y += 15;
    int eg_h = (sel->aegis_event_count > 0) ? (14 + sel->aegis_event_count * 20) : 26;
    DrawRectangleRounded((Rectangle){(float)rx, (float)y, (float)cw, (float)eg_h}, 0.04f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)rx, (float)y, (float)cw, (float)eg_h},
                                0.04f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));
    int ey = y + 7;
    if (sel->aegis_event_count == 0) {
        DrawTextC(sel->aegis_protected
                      ? "Cihaz Beyaz Liste / Sistem Koruması altında (otomatik blok muaf)."
                      : "Bu cihazda tetiklenen AEGIS otonom müdahalesi yok.",
                  rx + 10, ey + 2, 7, sel->aegis_protected ? COLOR_GREEN : COLOR_TEXT_DIM);
    } else {
        for (int e = 0; e < sel->aegis_event_count; e++) {
            const DossierAegisEv *ae = &sel->aegis_events[e];
            char ts[16];
            dos_fmt_hms_ui(ae->created_ts, ts, sizeof(ts));
            DrawTextC(ts, rx + 10, ey + 2, 7, COLOR_TEXT_DIM);
            int bw0 = ui_pill_badge(rx + 62, ey, aegis_status_name(ae->status), 7,
                                    ae->status == AEGIS_EV_ACTIVE ? COLOR_GREEN : COLOR_ACCENT2);
            char eln[160];
            snprintf(eln, sizeof(eln), "%.48s · %.80s", ae->rule_name,
                     ae->detail[0] ? ae->detail : ae->outcome);
            ui_clip_text(rx + 68 + bw0, ey + 2, 7, COLOR_TEXT_SEC, cw - bw0 - 78, eln);
            ey += 20;
        }
    }
    y += eg_h + 10;

    /* 8. BU CIHAZA OZEL SIKILASTIRMA ONERILERI */
    int host_recs[32], hr_n = 0;
    for (int i = 0; i < snap->rec_count && hr_n < 32; i++) {
        if (strcmp(snap->recs[i].host_ip, sel->ip) == 0) host_recs[hr_n++] = i;
    }
    char rhdr[32];
    snprintf(rhdr, sizeof(rhdr), "%d öneri", hr_n);
    ui_section_header(rx, y, cw, "CİHAZA ÖZEL SIKILAŞTIRMA ÖNERİLERİ", COLOR_GREEN, rhdr, COLOR_TEXT_DIM);
    y += 15;
    int rec_h = (hr_n > 0) ? (12 + hr_n * 32) : 26;
    DrawRectangleRounded((Rectangle){(float)rx, (float)y, (float)cw, (float)rec_h}, 0.04f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)rx, (float)y, (float)cw, (float)rec_h},
                                0.04f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));
    int rcy = y + 7;
    if (hr_n == 0) {
        DrawTextC("Bu cihaz için acil sıkılaştırma gerektiren bulgu yok.", rx + 10, rcy + 2, 7, COLOR_GREEN);
    } else {
        for (int k = 0; k < hr_n; k++) {
            const DossierRec *r = &snap->recs[host_recs[k]];
            Color pc = dos_sev_color(r->priority);
            int bw0 = ui_pill_badge(rx + 10, rcy, dossier_sev_label(r->priority), 7, pc);
            ui_clip_text(rx + 16 + bw0, rcy + 2, 8, COLOR_TEXT, cw - bw0 - 26, r->title);
            ui_clip_text(rx + 16, rcy + 16, 7, COLOR_TEXT_SEC, cw - 26, r->action);
            rcy += 32;
        }
    }
    y += rec_h + 12;

    EndScissorMode();
    g_dos_prof_content_h = (float)(y - y0 + 6);
    if (g_dos_prof_content_h > (float)rh) {
        draw_custom_scrollbar((float)(rx + rw - 5), (float)ry, 5.0f,
                              (float)rh, g_dos_prof_content_h, &g_dos_prof_scroll);
    }
}

/* ===== Subtab 1: BIRLESIK ZAMAN CIZELGESI ===== */
static void dos_draw_subtab_timeline(int px, int py, int pw, int ph, const DossierSnapshot *snap) {
    DrawRoundedPanel((Rectangle){(float)px, (float)py, (float)pw, (float)ph}, COLOR_PANEL, COLOR_BORDER);
    int cx = px + 12, cy = py + 10, cw = pw - 24;

    /* Filtre cubugu */
    int bx = cx;
    if (ui_toggle_chip((Rectangle){(float)bx, (float)cy, 66, 20},
                       "TÜM AĞ", !g_tl_scope_host, COLOR_ACCENT, 1, 7)) {
        g_tl_scope_host = 0; g_tl_scroll = 0.0f;
    }
    bx += 70;
    char shlbl[40];
    snprintf(shlbl, sizeof(shlbl), "SEÇİLİ: %.20s", g_dos_sel_ip[0] ? g_dos_sel_ip : "-");
    int shw = ui_text_w(shlbl, 7) + 16;
    if (ui_toggle_chip((Rectangle){(float)bx, (float)cy, (float)shw, 20},
                       shlbl, g_tl_scope_host, COLOR_ACCENT2, g_dos_sel_ip[0] != '\0', 7)) {
        g_tl_scope_host = 1; g_tl_scroll = 0.0f;
    }
    bx += shw + 10;

    static const char *srcs[6] = { "TÜMÜ", "WARDEN", "SONAR", "ARBITER", "AEGIS", "ENVANTER" };
    static const int   sval[6] = { -1, DOSSIER_SRC_WARDEN, DOSSIER_SRC_SONAR,
                                   DOSSIER_SRC_ARBITER, DOSSIER_SRC_AEGIS, DOSSIER_SRC_INVENTORY };
    Color scols[6] = { COLOR_TEXT_SEC, COLOR_RED, COLOR_ACCENT2, COLOR_SOFT_ORANGE, COLOR_ORANGE, COLOR_GREEN };
    for (int s = 0; s < 6; s++) {
        int sw0 = ui_text_w(srcs[s], 7) + 14;
        if (ui_toggle_chip((Rectangle){(float)bx, (float)cy, (float)sw0, 20},
                           srcs[s], g_tl_src_filter == sval[s], scols[s], 1, 7)) {
            g_tl_src_filter = sval[s]; g_tl_scroll = 0.0f;
        }
        bx += sw0 + 4;
    }
    bx += 6;

    static const char *sevs[4] = { "HEPSİ", "ORTA+", "YÜKSEK+", "KRİTİK" };
    static const int   svv[4]  = { 0, 2, 3, 4 };
    for (int v = 0; v < 4; v++) {
        int vw = ui_text_w(sevs[v], 7) + 12;
        if (bx + vw < cx + cw - 150) {
            if (ui_toggle_chip((Rectangle){(float)bx, (float)cy, (float)vw, 20},
                               sevs[v], g_tl_min_sev == svv[v], dos_sev_color(svv[v]), 1, 7)) {
                g_tl_min_sev = svv[v]; g_tl_scroll = 0.0f;
            }
            bx += vw + 4;
        }
    }

    int q_w = (cx + cw) - bx - 6;
    if (q_w > 180) q_w = 180;
    if (q_w >= 85) {
        Rectangle qb = {(float)(cx + cw - q_w), (float)cy, (float)q_w, 20};
        if (GuiTextBox(qb, g_tl_search, (int)sizeof(g_tl_search), g_tl_search_edit))
            g_tl_search_edit = !g_tl_search_edit;
        if (!g_tl_search_edit && !g_tl_search[0])
            DrawTextC("Olay ara...", (int)qb.x + 6, (int)qb.y + 6, 7, COLOR_TEXT_DIM);
    }
    cy += 28;

    /* Filtrelenmis olaylar */
    int idxs[DOSSIER_MAX_TIMELINE];
    int match_n = 0;
    for (int i = 0; i < snap->timeline_count; i++) {
        const DossierTimelineEvent *ev = &snap->timeline[i];
        if (g_tl_scope_host && g_dos_sel_ip[0] && strcmp(ev->host_ip, g_dos_sel_ip) != 0) continue;
        if (g_tl_src_filter >= 0 && (int)ev->source != g_tl_src_filter) continue;
        if (ev->severity < g_tl_min_sev) continue;
        if (g_tl_search[0]) {
            if (!dos_ci_contains(ev->host_ip, g_tl_search) &&
                !dos_ci_contains(ev->title, g_tl_search) &&
                !dos_ci_contains(ev->detail, g_tl_search)) continue;
        }
        idxs[match_n++] = i;
    }

    char thdr[80];
    snprintf(thdr, sizeof(thdr), "%d / %d olay · satıra tıkla → Cihaz 360°", match_n, snap->timeline_count);
    ui_section_header(cx, cy, cw, "BİRLEŞİK KRONOLOJİK OLAY AKIŞI", COLOR_ACCENT2, thdr, COLOR_TEXT_DIM);
    cy += 16;

    /* Tablo basligi */
    int th = (py + ph - 10) - cy;
    if (th < 50) return;
    Rectangle tr = {(float)cx, (float)cy, (float)cw, (float)th};
    DrawRectangleRounded(tr, 0.02f, 5, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(tr, 0.02f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));

    DrawRectangle(cx + 1, cy + 1, cw - 2, 20, COLOR_SURFACE);
    DrawTextC("ZAMAN",  cx + 10,  cy + 6, 7, COLOR_TEXT_DIM);
    DrawTextC("KAYNAK", cx + 74,  cy + 6, 7, COLOR_TEXT_DIM);
    DrawTextC("ÖNEM",   cx + 148, cy + 6, 7, COLOR_TEXT_DIM);
    DrawTextC("CİHAZ",  cx + 206, cy + 6, 7, COLOR_TEXT_DIM);
    DrawTextC("OLAY",   cx + 312, cy + 6, 7, COLOR_TEXT_DIM);
    if (cw > 560) DrawTextC("DETAY", cx + 520, cy + 6, 7, COLOR_TEXT_DIM);

    int body_y = cy + 22;
    int body_h = th - 23;
    const int row_h = 24;
    float content_h = (float)(match_n * row_h + 6);
    float max_sc = content_h - (float)body_h;
    if (max_sc < 0.0f) max_sc = 0.0f;
    if (CheckCollisionPointRec(GetMousePosition(), tr)) {
        float w = GetMouseWheelMove();
        if (w != 0.0f) g_tl_scroll -= w * 36.0f;
    }
    if (g_tl_scroll < 0.0f) g_tl_scroll = 0.0f;
    if (g_tl_scroll > max_sc) g_tl_scroll = max_sc;

    int sc_w = max_sc > 0.0f ? (cw - 8) : (cw - 2);
    BeginScissorModeScaled(cx + 1, body_y, sc_w, body_h);
    if (match_n == 0) {
        DrawTextC("Filtreye uyan zaman çizelgesi olayı bulunamadı.", cx + 12, body_y + 12, 8, COLOR_TEXT_DIM);
    }
    for (int k = 0; k < match_n; k++) {
        const DossierTimelineEvent *ev = &snap->timeline[idxs[k]];
        int ry0 = body_y + 2 + k * row_h - (int)g_tl_scroll;
        if (ry0 + row_h < body_y || ry0 > body_y + body_h) continue;

        Rectangle rr = {(float)(cx + 3), (float)ry0, (float)(sc_w - 4), (float)(row_h - 2)};
        int hov = CheckCollisionPointRec(GetMousePosition(), rr) &&
                  CheckCollisionPointRec(GetMousePosition(), tr);
        if (hov) DrawRectangleRounded(rr, 0.14f, 4, COLOR_PANEL_HOVER);
        else if (k % 2 == 1) DrawRectangleRec(rr, ui_alpha(COLOR_SURFACE, 65));

        DrawTextC(ev->time_str, cx + 10, ry0 + 7, 7, COLOR_TEXT_DIM);
        DrawTextC(dossier_source_label(ev->source), cx + 74, ry0 + 7, 7, dos_src_color(ev->source));
        DrawTextC(dossier_sev_label(ev->severity), cx + 148, ry0 + 7, 7, dos_sev_color(ev->severity));
        ui_clip_text(cx + 206, ry0 + 7, 7, COLOR_ACCENT2, 100, ev->host_ip);
        int title_w = (cw > 560) ? 200 : (sc_w - 322);
        ui_clip_text(cx + 312, ry0 + 7, 7, COLOR_TEXT, title_w, ev->title);
        if (cw > 560) {
            ui_clip_text(cx + 520, ry0 + 7, 7, COLOR_TEXT_SEC, sc_w - 528, ev->detail);
        }

        if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT) &&
            ev->host_ip[0] && strcmp(ev->host_ip, "*") != 0) {
            gui_dossier_focus_ip(ev->host_ip);
        }
    }
    EndScissorMode();
    if (max_sc > 0.0f)
        draw_custom_scrollbar((float)(cx + cw - 6), (float)body_y, 5.0f,
                              (float)(body_h - 2), content_h, &g_tl_scroll);
}

/* ===== Subtab 2: RAPOR STUDYO ===== */
static void dos_draw_subtab_studio(int px, int py, int pw, int ph, const DossierSnapshot *snap) {
    if (!g_exp_inited) {
        dossier_default_export_opts(&g_exp_opts);
        g_exp_inited = 1;
    }

    int left_w = (pw - 8) * 48 / 100;
    int right_w = pw - left_w - 8;
    Rectangle lp = {(float)px, (float)py, (float)left_w, (float)ph};
    Rectangle rp = {(float)(px + left_w + 8), (float)py, (float)right_w, (float)ph};
    DrawRoundedPanel(lp, COLOR_PANEL, COLOR_BORDER);
    DrawRoundedPanel(rp, COLOR_PANEL, COLOR_BORDER);

    /* ---- SOL: Rapor Yapilandirma & Disa Aktarma ---- */
    int lx = px + 12, ly = py + 10, lw = left_w - 24;
    ui_section_header(lx, ly, lw, "RAPOR YAPILANDIRMA", COLOR_GREEN, "HTML · MD · JSON", COLOR_TEXT_DIM);
    ly += 18;

    /* Kapsam secimi */
    int hw = (lw - 6) / 2;
    if (ui_toggle_chip((Rectangle){(float)lx, (float)ly, (float)hw, 22},
                       "TÜM AĞ DENETİM RAPORU",
                       g_exp_opts.scope == DOSSIER_SCOPE_NETWORK, COLOR_ACCENT, 1, 7)) {
        g_exp_opts.scope = DOSSIER_SCOPE_NETWORK;
    }
    char hbtn[48];
    snprintf(hbtn, sizeof(hbtn), "TEKLİ CİHAZ: %.22s", g_dos_sel_ip[0] ? g_dos_sel_ip : "-");
    if (ui_toggle_chip((Rectangle){(float)(lx + hw + 6), (float)ly, (float)hw, 22},
                       hbtn, g_exp_opts.scope == DOSSIER_SCOPE_HOST,
                       COLOR_ACCENT2, g_dos_sel_ip[0] != '\0', 7)) {
        g_exp_opts.scope = DOSSIER_SCOPE_HOST;
    }
    ly += 30;

    /* Metin alanlari: Baslik, Analist, Yonetici Ozeti, Cikti Klasoru */
    DrawTextC("RAPOR BAŞLIĞI", lx, ly, 7, COLOR_TEXT_DIM);
    ly += 11;
    Rectangle r_title = {(float)lx, (float)ly, (float)lw, 22};
    if (GuiTextBox(r_title, g_exp_opts.title, (int)sizeof(g_exp_opts.title), g_exp_edit_box == 1))
        g_exp_edit_box = (g_exp_edit_box == 1) ? 0 : 1;
    ly += 28;

    DrawTextC("ANALİST / DENETÇİ ADI", lx, ly, 7, COLOR_TEXT_DIM);
    DrawTextC("KAYIT KLASÖRÜ", lx + hw + 6, ly, 7, COLOR_TEXT_DIM);
    ly += 11;
    Rectangle r_anl = {(float)lx, (float)ly, (float)hw, 22};
    if (GuiTextBox(r_anl, g_exp_opts.analyst, (int)sizeof(g_exp_opts.analyst), g_exp_edit_box == 2))
        g_exp_edit_box = (g_exp_edit_box == 2) ? 0 : 2;
    Rectangle r_dir = {(float)(lx + hw + 6), (float)ly, (float)hw, 22};
    if (GuiTextBox(r_dir, g_exp_opts.output_dir, (int)sizeof(g_exp_opts.output_dir), g_exp_edit_box == 4))
        g_exp_edit_box = (g_exp_edit_box == 4) ? 0 : 4;
    ly += 28;

    DrawTextC("YÖNETİCİ ÖZETİ NOTU (boş bırakılırsa otomatik analitik özet üretilir)", lx, ly, 7, COLOR_TEXT_DIM);
    ly += 11;
    Rectangle sbox = {(float)lx, (float)ly, (float)lw, 24};
    if (GuiTextBox(sbox, g_exp_opts.exec_summary, (int)sizeof(g_exp_opts.exec_summary), g_exp_edit_box == 3))
        g_exp_edit_box = (g_exp_edit_box == 3) ? 0 : 3;
    if (g_exp_edit_box != 3 && !g_exp_opts.exec_summary[0])
        DrawTextC("Örn: 2026 Q4 iç ağ güvenlik denetimi kapsamında üretilmiştir...", lx + 6, ly + 8, 7, COLOR_TEXT_DIM);
    ly += 32;

    /* Bolum secim cipleri (2x4) */
    ui_section_header(lx, ly, lw, "RAPORA DAHİL EDİLECEK BÖLÜMLER", COLOR_ACCENT2, "", COLOR_TEXT_DIM);
    ly += 16;
    struct { const char *lbl; int *ptr; Color col; } secs[8] = {
        { "ENVANTER",      &g_exp_opts.inc_inventory,       COLOR_TEXT_SEC },
        { "WARDEN IDS",    &g_exp_opts.inc_warden,          COLOR_RED },
        { "SONAR / CVE",   &g_exp_opts.inc_sonar,           COLOR_ACCENT2 },
        { "ARBITER",       &g_exp_opts.inc_arbiter,         COLOR_SOFT_ORANGE },
        { "AEGIS SOAR",    &g_exp_opts.inc_aegis,           COLOR_ORANGE },
        { "ZAMAN ÇİZ.",    &g_exp_opts.inc_timeline,        COLOR_ACCENT2 },
        { "ÖNERİLER",      &g_exp_opts.inc_recommendations, COLOR_GREEN },
        { "ANALİST NOTU",  &g_exp_opts.inc_notes,           COLOR_GREEN },
    };
    int cw4 = (lw - 12) / 4;
    for (int i = 0; i < 8; i++) {
        int r = i / 4, c = i % 4;
        int sx = lx + c * (cw4 + 4);
        int sw0 = (c == 3) ? (lx + lw - sx) : cw4;
        int sy0 = ly + r * 24;
        if (ui_toggle_chip((Rectangle){(float)sx, (float)sy0, (float)sw0, 20},
                           secs[i].lbl, *secs[i].ptr, secs[i].col, 1, 7)) {
            *secs[i].ptr = !(*secs[i].ptr);
        }
    }
    ly += 56;

    /* Disa Aktarma Butonlari */
    ui_section_header(lx, ly, lw, "TEK TIK DIŞA AKTARMA", COLOR_ACCENT, "", COLOR_TEXT_DIM);
    ly += 16;
    int bw3 = (lw - 10) / 3;
    int can_exp = (g_exp_opts.scope == DOSSIER_SCOPE_NETWORK) || (g_dos_sel_ip[0] != '\0');
    if (ui_action_btn((Rectangle){(float)lx, (float)ly, (float)bw3, 28},
                      "HTML RAPOR (.html)", COLOR_ACCENT, can_exp, 8)) {
        dos_do_export(DOSSIER_FMT_HTML, g_exp_opts.scope, g_dos_sel_ip);
    }
    if (ui_action_btn((Rectangle){(float)(lx + bw3 + 5), (float)ly, (float)bw3, 28},
                      "MARKDOWN (.md)", COLOR_ACCENT2, can_exp, 8)) {
        dos_do_export(DOSSIER_FMT_MARKDOWN, g_exp_opts.scope, g_dos_sel_ip);
    }
    if (ui_action_btn((Rectangle){(float)(lx + (bw3 + 5) * 2), (float)ly, (float)(lx + lw - (lx + (bw3 + 5) * 2)), 28},
                      "JSON (.json)", COLOR_GREEN, can_exp, 8)) {
        dos_do_export(DOSSIER_FMT_JSON, g_exp_opts.scope, g_dos_sel_ip);
    }
    ly += 34;

    if (ui_action_btn((Rectangle){(float)lx, (float)ly, (float)lw, 26},
                      "TÜM FORMATLARI BİRDEN ÜRET (HTML + MARKDOWN + JSON)", COLOR_SOFT_ORANGE, can_exp, 8)) {
        dos_do_export(DOSSIER_FMT_MARKDOWN, g_exp_opts.scope, g_dos_sel_ip);
        dos_do_export(DOSSIER_FMT_JSON, g_exp_opts.scope, g_dos_sel_ip);
        dos_do_export(DOSSIER_FMT_HTML, g_exp_opts.scope, g_dos_sel_ip);
        dos_ui_msg(0, "3 format birden üretildi (HTML + MD + JSON).");
    }
    ly += 36;

    /* Son Olusturulan Rapor Karti */
    if (g_last_exp_path[0] && ly + 64 <= py + ph - 8) {
        DrawRectangleRounded((Rectangle){(float)lx, (float)ly, (float)lw, 64}, 0.06f, 5, COLOR_SURFACE);
        DrawRectangleRoundedLinesEx((Rectangle){(float)lx, (float)ly, (float)lw, 64},
                                    0.06f, 5, 1.0f, ui_alpha(COLOR_GREEN, 160));
        DrawTextC("SON OLUŞTURULAN RAPOR", lx + 10, ly + 7, 7, COLOR_GREEN);
        ui_clip_text(lx + 10, ly + 20, 7, COLOR_TEXT, lw - 20, g_last_exp_path);

        int b2w = (lw - 26) / 2;
        const char *open_target = g_last_html_path[0] ? g_last_html_path : g_last_exp_path;
        if (ui_action_btn((Rectangle){(float)(lx + 10), (float)(ly + 36), (float)b2w, 21},
                          "TARAYICIDA AÇ", COLOR_ACCENT2, open_target[0] != '\0', 7)) {
            if (dossier_open_in_browser(open_target) == 0)
                dos_ui_msg(0, "Rapor tarayıcıda açılıyor...");
            else
                dos_ui_msg(1, "Tarayıcı başlatılamadı (xdg-open).");
        }
        if (ui_action_btn((Rectangle){(float)(lx + 16 + b2w), (float)(ly + 36), (float)b2w, 21},
                          "DOSYA YOLUNU KOPYALA", COLOR_TEXT_SEC, 1, 7)) {
            SetClipboardText(g_last_exp_path);
            dos_ui_msg(0, "Rapor dosya yolu panoya kopyalandı.");
        }
    }

    /* ---- SAG: Canli Yonetici Ozeti & Sikilastirma Onerileri Onizlemesi ---- */
    int rx = (int)rp.x + 12, ry = (int)rp.y + 10, rw = (int)rp.width - 24;
    ui_section_header(rx, ry, rw, "CANLI YÖNETİCİ ÖZETİ", COLOR_ACCENT2,
                      snap->network_range[0] ? snap->network_range : "-", COLOR_TEXT_DIM);
    ry += 18;

    /* 4 kompakt KPI karti (min 52px yukseklik!) */
    int kw = (rw - 8) / 2;
    const int kh = 52;
    char k1[16], k1s[32], k2[24], k2s[32], k3[24], k3s[32], k4[24], k4s[32];
    snprintf(k1, sizeof(k1), "%s", snap->posture_letter);
    snprintf(k1s, sizeof(k1s), "Ort: %d · Maks: %d/100", snap->risk_avg, snap->risk_max);
    snprintf(k2, sizeof(k2), "%d / %d", snap->cnt_critical + snap->cnt_high, snap->host_count);
    snprintf(k2s, sizeof(k2s), "%d kritik · %d yüksek", snap->cnt_critical, snap->cnt_high);
    snprintf(k3, sizeof(k3), "%d", snap->total_alerts + snap->total_vulns);
    snprintf(k3s, sizeof(k3s), "%d alarm · %d CVE", snap->total_alerts, snap->total_vulns);
    snprintf(k4, sizeof(k4), "%d / %lu", snap->total_aegis_active, snap->total_arb_hits);
    snprintf(k4s, sizeof(k4s), "AEGIS aktif · Arbiter blok");

    draw_stat_card((Rectangle){(float)rx, (float)ry, (float)kw, (float)kh},
                   "AĞ DURUŞ NOTU", k1, dos_posture_color(snap->posture_letter), k1s);
    draw_stat_card((Rectangle){(float)(rx + kw + 8), (float)ry, (float)kw, (float)kh},
                   "RİSKLİ CİHAZ", k2, (snap->cnt_critical > 0) ? COLOR_RED : COLOR_GREEN, k2s);
    ry += kh + 8;
    draw_stat_card((Rectangle){(float)rx, (float)ry, (float)kw, (float)kh},
                   "TOPLAM BULGU", k3, (snap->total_crit_vulns > 0 || snap->total_alerts > 0) ? COLOR_ORANGE : COLOR_TEXT, k3s);
    draw_stat_card((Rectangle){(float)(rx + kw + 8), (float)ry, (float)kw, (float)kh},
                   "OTONOM & ENGEL", k4, COLOR_ACCENT2, k4s);
    ry += kh + 14;

    /* Yatay Risk Dagilimi Cubugu */
    DrawRectangleRounded((Rectangle){(float)rx, (float)ry, (float)rw, 36}, 0.08f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)rx, (float)ry, (float)rw, 36},
                                0.08f, 5, 1.0f, ui_alpha(COLOR_BORDER, 120));
    int bar_x = rx + 8, bar_y = ry + 7, bar_w = rw - 16;
    DrawRectangleRounded((Rectangle){(float)bar_x, (float)bar_y, (float)bar_w, 8}, 0.4f, 4, COLOR_TERMINAL_BG);
    int tot = snap->host_count > 0 ? snap->host_count : 1;
    const int dcnt[5] = { snap->cnt_critical, snap->cnt_high, snap->cnt_medium, snap->cnt_low, snap->cnt_clean };
    Color dcol[5] = { COLOR_RED, COLOR_ORANGE, COLOR_ACCENT2, COLOR_GREEN, (Color){112, 118, 128, 255} };
    float cur_x = (float)bar_x;
    for (int i = 0; i < 5; i++) {
        if (dcnt[i] <= 0) continue;
        float w = (float)bar_w * ((float)dcnt[i] / (float)tot);
        if (w < 3.0f) w = 3.0f;
        if (cur_x + w > (float)(bar_x + bar_w)) w = (float)(bar_x + bar_w) - cur_x;
        DrawRectangleRec((Rectangle){cur_x, (float)bar_y, w, 8.0f}, dcol[i]);
        cur_x += w;
    }
    char dleg[96];
    snprintf(dleg, sizeof(dleg), "Kritik:%d  Yüksek:%d  Orta:%d  Düşük:%d  Temiz:%d",
             snap->cnt_critical, snap->cnt_high, snap->cnt_medium, snap->cnt_low, snap->cnt_clean);
    ui_clip_text(rx + 8, ry + 20, 7, COLOR_TEXT_SEC, rw - 16, dleg);
    ry += 46;

    /* Oncelikli Sikilastirma Onerileri Listesi */
    char rhdr[48];
    snprintf(rhdr, sizeof(rhdr), "%d öncelikli aksiyon", snap->rec_count);
    ui_section_header(rx, ry, rw, "OTOMATİK SIKILAŞTIRMA ÖNERİLERİ", COLOR_GREEN, rhdr, COLOR_TEXT_DIM);
    ry += 16;

    int rec_h = (py + ph - 10) - ry;
    if (rec_h < 50) return;
    Rectangle rr = {(float)rx, (float)ry, (float)rw, (float)rec_h};
    DrawRectangleRounded(rr, 0.03f, 5, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(rr, 0.03f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));

    const int rrow_h = 44;
    float rcontent_h = (float)(snap->rec_count * rrow_h + 6);
    float rmax_sc = rcontent_h - (float)rec_h;
    if (rmax_sc < 0.0f) rmax_sc = 0.0f;
    if (CheckCollisionPointRec(GetMousePosition(), rr)) {
        float w = GetMouseWheelMove();
        if (w != 0.0f) g_exp_rec_scroll -= w * 34.0f;
    }
    if (g_exp_rec_scroll < 0.0f) g_exp_rec_scroll = 0.0f;
    if (g_exp_rec_scroll > rmax_sc) g_exp_rec_scroll = rmax_sc;

    int rsc_w = rmax_sc > 0.0f ? (rw - 8) : (rw - 2);
    BeginScissorModeScaled(rx + 1, ry + 1, rsc_w, rec_h - 2);
    if (snap->rec_count == 0) {
        DrawTextC("Kritik veya acil sıkılaştırma gerektiren bulgu saptanmadı.",
                  rx + 10, ry + 14, 8, COLOR_GREEN);
    }
    for (int i = 0; i < snap->rec_count; i++) {
        const DossierRec *r = &snap->recs[i];
        int yrow = ry + 3 + i * rrow_h - (int)g_exp_rec_scroll;
        if (yrow + rrow_h < ry || yrow > ry + rec_h) continue;
        Rectangle item = {(float)(rx + 4), (float)yrow, (float)(rsc_w - 6), (float)(rrow_h - 4)};
        int hov = CheckCollisionPointRec(GetMousePosition(), item) &&
                  CheckCollisionPointRec(GetMousePosition(), rr);
        DrawRectangleRounded(item, 0.12f, 4, hov ? COLOR_PANEL_HOVER : COLOR_SURFACE);
        Color pc = dos_sev_color(r->priority);
        DrawRectangle((int)item.x + 1, (int)item.y + 4, 3, (int)item.height - 8, pc);

        int bx0 = (int)item.x + 9;
        bx0 += ui_pill_badge(bx0, (int)item.y + 5, dossier_sev_label(r->priority), 7, pc) + 4;
        bx0 += ui_pill_badge(bx0, (int)item.y + 5, r->category, 7, COLOR_TEXT_DIM) + 5;
        char tline[140];
        snprintf(tline, sizeof(tline), "%s · %.90s", r->host_ip, r->title);
        ui_clip_text(bx0, (int)item.y + 7, 7, COLOR_TEXT, (int)(item.x + item.width) - bx0 - 8, tline);
        ui_clip_text((int)item.x + 10, (int)item.y + 23, 7, COLOR_TEXT_SEC, (int)item.width - 18, r->action);

        if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT) &&
            r->host_ip[0] && strcmp(r->host_ip, "*") != 0) {
            gui_dossier_focus_ip(r->host_ip);
        }
    }
    EndScissorMode();
    if (rmax_sc > 0.0f)
        draw_custom_scrollbar((float)(rx + rw - 6), (float)(ry + 2), 5.0f,
                              (float)(rec_h - 4), rcontent_h, &g_exp_rec_scroll);
}

/* ===== Ana DOSSIER Sekme Cizimi ===== */
void draw_panel_dossier(int W, int H) {
    if (!g_dos_snap) {
        g_dos_snap = dossier_alloc_snapshot();
        g_dos_force_refresh = 1;
    }
    if (!g_dos_snap) return;

    double now = GetTime();
    if (g_dos_force_refresh || (now - g_dos_last_refresh) >= 2.0) {
        dossier_build_snapshot(&g_scan, g_mon_ips, g_mon_count,
                               g_capture_all, g_capture_active_ip, g_dos_snap);
        g_dos_last_refresh  = now;
        g_dos_force_refresh = 0;
    }

    const int pad = 10;
    int sub_y = GUI_HEADER_H;

    /* 1. Ust 3 alt-sekme cubugu (ana ust cubuga sifir oturan koyu serit) */
    static const char *st_labels[3] = { "CİHAZ 360°", "ZAMAN ÇİZELGESİ", "RAPOR STÜDYOSU" };
    Color st_cols[3] = { COLOR_ACCENT, COLOR_ACCENT2, COLOR_GREEN };
    int hit = subtab_bar(W, 12, sub_y, st_labels, st_cols, 3, g_dos_subtab);
    if (hit >= 0) {
        if (hit != g_dos_subtab) {
            g_dos_subtab = hit;
            g_dos_search_edit = false;
            g_tl_search_edit  = false;
            g_dos_note_edit   = 0;
            g_exp_edit_box    = 0;
        }
    }

    /* Alt-sekme seridinin saginda: Ag Durusu + Yenile butonu */
    int ref_w = 62;
    Rectangle ref_btn = {(float)(W - pad - ref_w), (float)(sub_y + 5), (float)ref_w, 20};
    if (ui_action_btn(ref_btn, "YENİLE", COLOR_TEXT_SEC, 1, 7)) {
        g_dos_force_refresh = 1;
        dos_ui_msg(0, "DOSSIER 360° verileri tüm motorlardan yenilendi.");
    }

    char post_txt[48];
    snprintf(post_txt, sizeof(post_txt), "AĞ DURUŞU: %s · ORT %d/100",
             g_dos_snap->posture_letter, g_dos_snap->risk_avg);
    int pw_txt = ui_text_w(post_txt, 7) + 14;
    if ((int)ref_btn.x - pw_txt - 12 > (W / 2) + 190) {
        ui_pill_badge((int)ref_btn.x - pw_txt - 8, sub_y + 7, post_txt, 7,
                      dos_posture_color(g_dos_snap->posture_letter));
    }

    /* Bildirim seridi (aktifse) */
    int body_y = sub_y + GUI_SUBBAR_H + 8;
    if (g_dos_notice[0] && (now - g_dos_notice_ts) < 4.5) {
        Color nc = g_dos_notice_err ? COLOR_RED : COLOR_GREEN;
        Rectangle nr = {(float)pad, (float)body_y, (float)(W - pad * 2), 22};
        DrawRectangleRounded(nr, 0.2f, 5, ui_alpha(nc, 28));
        DrawRectangleRoundedLinesEx(nr, 0.2f, 5, 1.0f, ui_alpha(nc, 165));
        DrawCircle(pad + 10, body_y + 11, 3.0f, nc);
        ui_clip_text(pad + 18, body_y + 7, 8, COLOR_TEXT, W - pad * 2 - 28, g_dos_notice);
        body_y += 28;
    }

    int body_h = H - body_y - pad;
    if (body_h < 140) body_h = 140;

    if (g_dos_subtab == 0) {
        dos_draw_subtab_profile(pad, body_y, W - pad * 2, body_h, g_dos_snap);
    } else if (g_dos_subtab == 1) {
        dos_draw_subtab_timeline(pad, body_y, W - pad * 2, body_h, g_dos_snap);
    } else {
        dos_draw_subtab_studio(pad, body_y, W - pad * 2, body_h, g_dos_snap);
    }
}
