/*
 * gui_warden.c — WARDEN (IDS alarm, tehdit haritasi ve SOC triyaj) paneli
 *
 * Ashwire arayuz modulu — Sonar/Audit 2-bolgeli tasarim dili:
 *   Sol  : WARDEN motor ozeti, arama/onem/FP filtresi, etkilesimli
 *          TEHDIT HARITASI (Host Risk + Korelasyonlu Olaylar).
 *   Sag  : 4'lu kompakt onem karti, TEHDIT ALARMLARI tablosu ve
 *          secili alarm icin kanit/guven/triyaj detay karti.
 */
#include "gui_internal.h"

/* ===== Modul durumu ===== */
static float g_scroll_alerts = 0.0f;
static float g_scroll_map    = 0.0f;

static char  g_w_search[64]  = {0};
static int   g_w_search_edit = 0;
static int   g_w_hide_fp     = 0;
static int   g_w_map_mode    = 0; /* 0 = Host Tehdit Haritasi, 1 = Korelasyonlu Olaylar */

/* Secili alarm (stabil kimlik: snapshot indeksi + son secim) */
static int   g_w_sel_raw       = -1;
static int   g_w_detail_closed = 0;

/* Periyodik tehdit haritasi / korelasyonlu olay onbellegi (1 Hz) */
static IdsHostThreatSnapshot g_w_hosts;
static IdsIncident           g_w_incidents[32];
static int                   g_w_inc_n     = 0;
static double                g_w_last_sync = -10.0;

/* ===== Yardimcilar ===== */
static int w_ci_contains(const char *hay, const char *needle) {
  if (!needle || !needle[0]) return 1;
  if (!hay || !hay[0]) return 0;
  size_t nl = strlen(needle);
  for (const char *p = hay; *p; p++)
    if (strncasecmp(p, needle, nl) == 0) return 1;
  return 0;
}

static int w_alert_matches_search(const IdsGuiAlert *al) {
  if (!g_w_search[0]) return 1;
  if (w_ci_contains(al->sig_name, g_w_search)) return 1;
  if (w_ci_contains(al->src_ip, g_w_search)) return 1;
  if (w_ci_contains(al->dst_ip, g_w_search)) return 1;
  if (w_ci_contains(al->description, g_w_search)) return 1;
  if (w_ci_contains(al->fp_reason, g_w_search)) return 1;
  char pbuf[32];
  snprintf(pbuf, sizeof(pbuf), "%u:%u", al->src_port, al->dst_port);
  return w_ci_contains(pbuf, g_w_search);
}

static const char *w_status_short(int st) {
  switch (st) {
    case IDS_ALERT_STATUS_REVIEWING: return "İNCELE";
    case IDS_ALERT_STATUS_ACK:       return "ONAY";
    case IDS_ALERT_STATUS_FALSEPOS:  return "FP";
    default:                         return "YENİ";
  }
}

static Color w_status_color(int st) {
  switch (st) {
    case IDS_ALERT_STATUS_REVIEWING: return COLOR_SOFT_ORANGE;
    case IDS_ALERT_STATUS_ACK:       return COLOR_GREEN;
    case IDS_ALERT_STATUS_FALSEPOS:  return COLOR_TEXT_DIM;
    default:                         return COLOR_ACCENT2;
  }
}

static Color w_host_risk_color(uint32_t atk, uint32_t vic) {
  if (atk >= 60) return COLOR_RED;
  if (atk >= 30) return COLOR_ORANGE;
  if (atk >= 10 || vic >= 30) return COLOR_ACCENT2;
  return COLOR_GREEN;
}

static const char *w_host_status_tr(const IdsHostThreat *h) {
  if (h->attack_score >= 60) return "KRİTİK";
  if (h->attack_score >= 30) return "SALDIRGAN";
  if (h->attack_score >= 10 || h->victim_score >= 30) return "ŞÜPHELİ";
  return "TEMİZ";
}

static const char *w_killchain_tr(int kc) {
  switch (kc) {
    case 1:  return "KEŞİF";
    case 3:  return "C2 / ETKİ";
    default: return "SIZMA";
  }
}

static Color w_killchain_color(int kc) {
  switch (kc) {
    case 1:  return COLOR_ACCENT2;
    case 3:  return COLOR_RED;
    default: return COLOR_ORANGE;
  }
}

/* Kompakt ac/kapa anahtari (sola yasli etiket + sagda anahtar) */
static int w_switch(int label_x, Rectangle r, int on, const char *label) {
  int hov = CheckCollisionPointRec(GetMousePosition(), r);
  int lmax = (int)r.x - label_x - 8;
  if (lmax > 10)
    ui_clip_text(label_x, (int)(r.y + (r.height - 8) * 0.5f), 8,
                 COLOR_TEXT_SEC, lmax, label);
  DrawRectangleRounded(r, 0.5f, 8,
                       on ? ui_alpha(COLOR_GREEN, 58)
                          : (Color){255, 255, 255, 12});
  DrawRectangleRoundedLinesEx(r, 0.5f, 8, 1.0f,
                              on ? ui_alpha(COLOR_GREEN, 200)
                                 : ui_alpha(COLOR_BORDER, 150));
  float kx = on ? r.x + r.width - r.height + 2.0f : r.x + 2.0f;
  DrawCircle((int)(kx + (r.height - 4.0f) * 0.5f),
             (int)(r.y + r.height * 0.5f), r.height * 0.5f - 3.0f,
             on ? COLOR_GREEN : COLOR_TEXT_DIM);
  if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) return !on;
  return on;
}

/* Host tehdit bayraklarini kompakt rozetler olarak cizer */
static void w_draw_host_flags(int x, int y, int maxw, uint32_t flags) {
  static const struct { uint32_t bit; const char *lbl; Color col; } tbl[] = {
    { IDS_F_MALWARE,    "MAL",   COLOR_RED },
    { IDS_F_ARPSPOOF,   "ARP",   COLOR_RED },
    { IDS_F_TUNNEL,     "C2",    COLOR_RED },
    { IDS_F_FLOOD,      "FLOOD", COLOR_ORANGE },
    { IDS_F_BRUTEFORCE, "BRUTE", COLOR_ORANGE },
    { IDS_F_SCAN,       "SCAN",  COLOR_ACCENT2 },
    { IDS_F_SWEEP,      "SWEEP", COLOR_ACCENT2 },
    { IDS_F_DNS,        "DNS",   COLOR_SOFT_ORANGE },
  };
  int bx = x;
  int lim = x + maxw;
  for (unsigned i = 0; i < sizeof(tbl) / sizeof(tbl[0]); i++) {
    if (!(flags & tbl[i].bit)) continue;
    int need = ui_text_w(tbl[i].lbl, 7) + 10;
    if (bx + need > lim) break;
    bx += ui_pill_badge(bx, y, tbl[i].lbl, 7, tbl[i].col) + 4;
  }
}

static void w_refresh_snapshots(void) {
  double now = GetTime();
  if (now - g_w_last_sync < 1.0) return;
  g_w_last_sync = now;
  ids_get_host_threat_snapshot(&g_w_hosts);
  g_w_inc_n = ids_get_incidents_snapshot(g_w_incidents, 32);
}

/* ===== Sol Panel: Motor Ozeti + Filtre + Tehdit Haritasi ===== */
static void w_draw_left(int x, int y, int w, int h) {
  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  int cx = x + 12;
  int cw = w - 24;
  int cy = y + 10;

  /* Ust baslik + motor canli durumu */
  DrawTextC("WARDEN IDS", cx, cy, 12, COLOR_TEXT);
  {
    int monitoring = (g_capture_all || g_capture_active_ip[0]);
    int active = (g_ids.running && monitoring && g_mon_count > 0);
    const char *st = active ? "AKTİF" : (g_ids.running ? "BEKLEMEDE" : "PASİF");
    Color sc = active ? COLOR_GREEN
                      : (g_ids.running ? COLOR_ACCENT2 : COLOR_TEXT_DIM);
    int stw = ui_text_w(st, 7);
    int stx = x + w - 12 - stw;
    draw_led((float)(stx - 8), (float)(cy + 7), 2.8f, sc, active);
    DrawTextC(st, stx, cy + 3, 7, sc);
  }
  cy += 22;

  /* --- 1. Motor Ozeti --- */
  char scope_hint[48];
  snprintf(scope_hint, sizeof(scope_hint), "%d IP kapsamda", g_mon_count);
  ui_section_header(cx, cy, cw, "MOTOR ÖZETİ", COLOR_ACCENT, scope_hint,
                    g_mon_count > 0 ? COLOR_GREEN : COLOR_TEXT_DIM);
  cy += 14;

  {
    Rectangle mb = {(float)cx, (float)cy, (float)cw, 58.0f};
    DrawRectangleRounded(mb, 0.04f, 4, (Color){18, 18, 20, 255});
    DrawRectangleRoundedLinesEx(mb, 0.04f, 4, 1.0f, ui_alpha(COLOR_BORDER, 110));

    int colw = (cw - 20) / 2;
    int c1x = cx + 8;
    int c2x = cx + 12 + colw;
    char v1[32], v2[32], v3[32], v4[32], v5[32], v6[32];
    snprintf(v1, sizeof(v1), "%d", g_ids.rule_count);
    snprintf(v2, sizeof(v2), "%lu", (unsigned long)g_ids.total_pkts_processed);
    snprintf(v3, sizeof(v3), "%d", g_ids.active_trackers);
    snprintf(v4, sizeof(v4), "%lu", (unsigned long)g_ids.total_alerts);
    snprintf(v5, sizeof(v5), "%lu", (unsigned long)g_ids.suppressed_fps);
    snprintf(v6, sizeof(v6), "%u", (unsigned)g_ids.incident_count);

    struct {
      const char *l1; const char *val1; Color col1;
      const char *l2; const char *val2; Color col2;
    } rows[3] = {
      { "Kural",         v1, COLOR_TEXT,        "Paket",      v2, COLOR_TEXT },
      { "Aktif Akış",    v3, COLOR_ACCENT2,     "Toplam",     v4, COLOR_ACCENT },
      { "Bastırılan FP", v5, COLOR_GREEN,       "Korelasyon", v6, COLOR_SOFT_ORANGE },
    };

    for (int i = 0; i < 3; i++) {
      int ry = cy + 6 + i * 16;
      DrawTextC(rows[i].l1, c1x, ry + 1, 7, COLOR_TEXT_DIM);
      int vw1 = ui_text_w(rows[i].val1, 8);
      DrawTextC(rows[i].val1, c1x + colw - vw1 - 4, ry, 8, rows[i].col1);

      DrawTextC(rows[i].l2, c2x, ry + 1, 7, COLOR_TEXT_DIM);
      int vw2 = ui_text_w(rows[i].val2, 8);
      DrawTextC(rows[i].val2, c2x + colw - vw2 - 2, ry, 8, rows[i].col2);
    }
  }
  cy += 68;

  /* --- 2. Filtre & Arama --- */
  {
    const char *fhint = (g_ids_sev_filter >= 0 || g_w_search[0] || g_w_hide_fp)
                            ? "filtre aktif"
                            : "tümü";
    ui_section_header(cx, cy, cw, "FİLTRE", COLOR_ACCENT2, fhint,
                      (g_ids_sev_filter >= 0 || g_w_search[0] || g_w_hide_fp)
                          ? COLOR_ACCENT2
                          : COLOR_TEXT_DIM);
  }
  cy += 14;

  /* Arama kutusu */
  {
    int has_s = (g_w_search[0] != '\0');
    Rectangle clr_r = {(float)(cx + cw - 20), (float)cy, 20.0f, 22.0f};
    Rectangle sbox = {(float)cx, (float)cy, (float)(has_s ? cw - 24 : cw), 22.0f};
    if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      if (CheckCollisionPointRec(GetMousePosition(), sbox))
        g_w_search_edit = 1;
      else
        g_w_search_edit = 0;
    }
    GuiTextBox(sbox, g_w_search, (int)sizeof(g_w_search), g_w_search_edit != 0);
    if (IsKeyPressed(KEY_ENTER) || IsKeyPressed(KEY_ESCAPE))
      g_w_search_edit = 0;
    if (!has_s && !g_w_search_edit) {
      DrawTextC("Ara: IP, imza, port, açıklama...", cx + 7, cy + 7, 7,
                ui_alpha(COLOR_TEXT_DIM, 160));
    }
    if (has_s && ui_action_btn(clr_r, "X", COLOR_RED, 1, 8)) {
      g_w_search[0] = '\0';
      g_w_search_edit = 0;
      g_scroll_alerts = 0;
    }
  }
  cy += 27;

  /* Onem derecesi cipleri (SONAR zamanlama/port cipleriyle birebir) */
  {
    const char *flabels[] = { "TÜMÜ", "KRİTİK", "YÜKSEK", "ORTA", "DÜŞÜK" };
    int fvals[]           = { -1, 0, 1, 2, 3 };
    Color fcols[]         = { COLOR_ACCENT2, COLOR_RED, COLOR_ORANGE,
                              COLOR_YELLOW, COLOR_GREEN };
    int cgap = 3;
    int bw = (cw - cgap * 4) / 5;
    for (int i = 0; i < 5; i++) {
      Rectangle r = {(float)(cx + i * (bw + cgap)), (float)cy, (float)bw, 18.0f};
      int sel = (g_ids_sev_filter == fvals[i]);
      if (ui_toggle_chip(r, flabels[i], sel, fcols[i], 1, 7)) {
        g_ids_sev_filter = (g_ids_sev_filter == fvals[i]) ? -1 : fvals[i];
        g_scroll_alerts = 0;
        ids_rebuild_alert_view();
      }
    }
  }
  cy += 24;

  /* Yanlis pozitifleri gizle anahtari */
  g_w_hide_fp = w_switch(
      cx, (Rectangle){(float)(cx + cw - 30), (float)cy, 30.0f, 14.0f},
      g_w_hide_fp, "Yanlış pozitifleri (FP) gizle");
  cy += 24;

  /* --- 3. Etkilesimli Tehdit Haritasi (Host Risk / Korelasyonlu Olaylar) --- */
  {
    int risky_n = 0;
    for (int i = 0; i < g_w_hosts.count; i++)
      if (g_w_hosts.hosts[i].attack_score >= 10 ||
          g_w_hosts.hosts[i].victim_score >= 30)
        risky_n++;
    char mhint[48];
    if (g_w_map_mode == 0)
      snprintf(mhint, sizeof(mhint), "%d host · %d riskli", g_w_hosts.count,
               risky_n);
    else
      snprintf(mhint, sizeof(mhint), "%d olay", g_w_inc_n);
    ui_section_header(cx, cy, cw, "TEHDİT HARİTASI", COLOR_RED, mhint,
                      risky_n > 0 ? COLOR_ORANGE : COLOR_TEXT_DIM);
  }
  cy += 15;

  /* Harita modu secici (HOSTLAR / OLAYLAR) + sagda SIFIRLA */
  {
    char hlbl[32], olbl[32];
    snprintf(hlbl, sizeof(hlbl), "HOSTLAR (%d)", g_w_hosts.count);
    snprintf(olbl, sizeof(olbl), "OLAYLAR (%d)", g_w_inc_n);
    int rw_btn = ui_text_w("SIFIRLA", 7) + 14;
    int avail = cw - rw_btn - 8;
    int hw = ui_text_w(hlbl, 7) + 16;
    int ow = ui_text_w(olbl, 7) + 16;
    if (hw + ow + 4 > avail) {
      hw = (avail - 4) / 2;
      ow = avail - 4 - hw;
    }
    if (ui_toggle_chip((Rectangle){(float)cx, (float)cy, (float)hw, 18.0f},
                       hlbl, g_w_map_mode == 0, COLOR_ACCENT2, 1, 7)) {
      g_w_map_mode = 0;
      g_scroll_map = 0;
    }
    if (ui_toggle_chip((Rectangle){(float)(cx + hw + 4), (float)cy, (float)ow, 18.0f},
                       olbl, g_w_map_mode == 1, COLOR_ACCENT2, 1, 7)) {
      g_w_map_mode = 1;
      g_scroll_map = 0;
    }
    Rectangle rst = {(float)(cx + cw - rw_btn), (float)cy, (float)rw_btn, 18.0f};
    if (ui_action_btn(rst, "SIFIRLA", COLOR_RED, g_w_hosts.count > 0, 7)) {
      ids_clear_host_data();
      g_w_last_sync = -10.0;
      w_refresh_snapshots();
    }
  }
  cy += 24;

  /* Harita ic liste kutusu */
  int footer_h = 18;
  int map_h = (y + h - footer_h) - cy;
  if (map_h < 60) map_h = 60;
  Rectangle mb = {(float)cx, (float)cy, (float)cw, (float)map_h};
  DrawRectangleRounded(mb, 0.025f, 4, (Color){18, 18, 20, 255});
  DrawRectangleRoundedLinesEx(mb, 0.025f, 4, 1.0f, ui_alpha(COLOR_BORDER, 120));

  int item_h = 48;
  int count  = (g_w_map_mode == 0) ? g_w_hosts.count : g_w_inc_n;
  float content_h = (float)(count * item_h + 4);
  float max_sc = content_h - (float)map_h;
  if (max_sc < 0) max_sc = 0;
  if (g_scroll_map > max_sc) g_scroll_map = max_sc;
  if (g_scroll_map < 0) g_scroll_map = 0;

  if (CheckCollisionPointRec(GetMousePosition(), mb) && max_sc > 0) {
    g_scroll_map -= GetMouseWheelMove() * 28.0f;
    if (g_scroll_map < 0) g_scroll_map = 0;
    if (g_scroll_map > max_sc) g_scroll_map = max_sc;
  }

  BeginScissorModeScaled(cx + 1, cy + 1, max_sc > 0 ? (cw - 8) : (cw - 2),
                         map_h - 2);
  if (count == 0) {
    if (g_w_map_mode == 0) {
      DrawTextC("Henüz host trafiği gözlenmedi.", cx + 10, cy + 10, 8,
                COLOR_TEXT_DIM);
      DrawTextC("İzleme açıldığında risk haritası burada oluşur.", cx + 10,
                cy + 24, 7, ui_alpha(COLOR_TEXT_DIM, 160));
    } else {
      DrawTextC("Korelasyonlu olay yok.", cx + 10, cy + 10, 8, COLOR_TEXT_DIM);
      DrawTextC("Saldırgan → hedef çiftleri burada gruplanır.", cx + 10,
                cy + 24, 7, ui_alpha(COLOR_TEXT_DIM, 160));
    }
  } else if (g_w_map_mode == 0) {
    /* Host Risk Haritasi */
    for (int i = 0; i < g_w_hosts.count; i++) {
      int ry = cy + 3 + i * item_h - (int)g_scroll_map;
      if (ry + item_h < cy || ry > cy + map_h) continue;

      IdsHostThreat *ht = &g_w_hosts.hosts[i];
      int row_w = cw - (max_sc > 0 ? 12 : 6);
      Rectangle row = {(float)(cx + 3), (float)ry, (float)row_w,
                       (float)(item_h - 3)};
      int hov = CheckCollisionPointRec(GetMousePosition(), row);
      int filtered = (g_w_search[0] && strcmp(g_w_search, ht->ip) == 0);
      Color rc = w_host_risk_color(ht->attack_score, ht->victim_score);

      if (filtered) {
        DrawRectangleRounded(row, 0.14f, 4, ui_alpha(COLOR_ACCENT2, 26));
        DrawRectangleRoundedLinesEx(row, 0.14f, 4, 1.0f,
                                    ui_alpha(COLOR_ACCENT2, 130));
      } else if (hov) {
        DrawRectangleRounded(row, 0.14f, 4, (Color){255, 255, 255, 10});
      } else if (i & 1) {
        DrawRectangleRounded(row, 0.14f, 4, (Color){255, 255, 255, 3});
      }

      /* Satir 1: risk LED + IP + durum rozeti */
      DrawCircle((int)row.x + 9, ry + 10, 2.5f, rc);
      const char *st_lbl = w_host_status_tr(ht);
      int st_w = ui_text_w(st_lbl, 7) + 12;
      int ip_max = row_w - 22 - st_w - 6;
      ui_clip_text((int)row.x + 17, ry + 5, 9, COLOR_TEXT, ip_max, ht->ip);
      ui_pill_badge((int)(row.x + row.width) - st_w - 4, ry + 3, st_lbl, 7, rc);

      /* Satir 2: gorsel saldiri/kurban risk cubugu + skor */
      char scbuf[32];
      snprintf(scbuf, sizeof(scbuf), "S:%u  K:%u", ht->attack_score,
               ht->victim_score);
      int scw = ui_text_w(scbuf, 7);
      int bar_x = (int)row.x + 17;
      int bar_w = row_w - 24 - scw - 8;
      if (bar_w > 24) {
        float frac = (float)(ht->attack_score > ht->victim_score
                                 ? ht->attack_score
                                 : ht->victim_score) / 100.0f;
        if (frac > 1.0f) frac = 1.0f;
        Rectangle track = {(float)bar_x, (float)(ry + 21), (float)bar_w, 3.0f};
        DrawRectangleRounded(track, 0.5f, 4, (Color){255, 255, 255, 16});
        if (frac > 0.01f)
          DrawRectangleRounded((Rectangle){track.x, track.y, bar_w * frac, 3.0f},
                               0.5f, 4, rc);
      }
      DrawTextC(scbuf, (int)(row.x + row.width) - scw - 5, ry + 18, 7,
                COLOR_TEXT_SEC);

      /* Satir 3: tehdit bayraklari veya hedef/port ozeti */
      if (ht->flags) {
        w_draw_host_flags((int)row.x + 17, ry + 28, row_w - 22, ht->flags);
      } else {
        char info[96];
        snprintf(info, sizeof(info), "%u hedef IP · %u port · %lu pkt",
                 ht->unique_target_ips, ht->unique_target_ports,
                 (unsigned long)(ht->total_sent + ht->total_recv));
        ui_clip_text((int)row.x + 17, ry + 30, 7, COLOR_TEXT_DIM, row_w - 24,
                     info);
      }

      /* Tikla: bu IP'ye gore alarm tablosunu filtrele / temizle */
      if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        if (filtered) {
          g_w_search[0] = '\0';
        } else {
          snprintf(g_w_search, sizeof(g_w_search), "%s", ht->ip);
        }
        g_scroll_alerts = 0;
      }
    }
  } else {
    /* Korelasyonlu Olaylar (Kill-Chain) */
    for (int i = 0; i < g_w_inc_n; i++) {
      int ry = cy + 3 + i * item_h - (int)g_scroll_map;
      if (ry + item_h < cy || ry > cy + map_h) continue;

      IdsIncident *inc = &g_w_incidents[i];
      int row_w = cw - (max_sc > 0 ? 12 : 6);
      Rectangle row = {(float)(cx + 3), (float)ry, (float)row_w,
                       (float)(item_h - 3)};
      int hov = CheckCollisionPointRec(GetMousePosition(), row);
      int filtered = (g_w_search[0] && strcmp(g_w_search, inc->attacker_ip) == 0);
      Color sc = severity_color(inc->worst_severity);

      if (filtered) {
        DrawRectangleRounded(row, 0.14f, 4, ui_alpha(COLOR_ACCENT2, 26));
        DrawRectangleRoundedLinesEx(row, 0.14f, 4, 1.0f,
                                    ui_alpha(COLOR_ACCENT2, 130));
      } else if (hov) {
        DrawRectangleRounded(row, 0.14f, 4, (Color){255, 255, 255, 10});
      } else if (i & 1) {
        DrawRectangleRounded(row, 0.14f, 4, (Color){255, 255, 255, 3});
      }

      DrawRectangle((int)row.x + 1, ry + 5, 2, item_h - 13, sc);

      /* Satir 1: Saldirgan -> Kurban + Kill-chain rozeti */
      const char *kcl = w_killchain_tr(inc->killchain);
      int kcw = ui_text_w(kcl, 7) + 12;
      char pair[120];
      snprintf(pair, sizeof(pair), "%.45s → %.45s", inc->attacker_ip, inc->victim_ip);
      ui_clip_text((int)row.x + 10, ry + 5, 8, COLOR_TEXT, row_w - 18 - kcw,
                   pair);
      ui_pill_badge((int)(row.x + row.width) - kcw - 4, ry + 3, kcl, 7,
                    w_killchain_color(inc->killchain));

      /* Satir 2: son imza + uyari sayisi */
      char cnt[24];
      snprintf(cnt, sizeof(cnt), "%u uyarı", inc->alert_count);
      int cntw = ui_text_w(cnt, 7);
      ui_clip_text((int)row.x + 10, ry + 19, 7, COLOR_TEXT_SEC,
                   row_w - 22 - cntw, inc->last_sig);
      DrawTextC(cnt, (int)(row.x + row.width) - cntw - 5, ry + 19, 7, sc);

      if (inc->flags)
        w_draw_host_flags((int)row.x + 10, ry + 29, row_w - 16, inc->flags);

      if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        if (filtered) g_w_search[0] = '\0';
        else          snprintf(g_w_search, sizeof(g_w_search), "%.45s", inc->attacker_ip);
        g_scroll_alerts = 0;
      }
    }
  }
  EndScissorMode();

  if (max_sc > 0)
    draw_custom_scrollbar((float)(cx + cw - 5), (float)cy, 5.0f, (float)map_h,
                          content_h, &g_scroll_map);

  ui_clip_text(cx, y + h - 14, 7, COLOR_TEXT_DIM, cw,
               "Satıra tıkla: alarmları ilgili IP'ye filtrele");
}

/* ===== Alt Sag Kart: Secili Alarm Detayi, Kanitlar & Triyaj ===== */
static void w_draw_detail(int x, int y, int w, int h, int raw_idx,
                          int *removed_raw_out) {
  IdsGuiAlert *al = &g_ids_alerts_snapshot[raw_idx];
  Color sc = severity_color(al->severity);

  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                   COLOR_SURFACE, ui_alpha(sc, 120));

  int cx = x + 10;
  int cw = w - 20;

  /* --- Satir 1: Baslik + imza + onem/risk/guven rozetleri + zaman + X --- */
  DrawRectangle(cx, y + 10, 3, 9, sc);
  DrawTextC("ALARM DETAYI", cx + 9, y + 9, 9, COLOR_TEXT);

  Rectangle xbtn = {(float)(x + w - 28), (float)(y + 6), 18.0f, 18.0f};
  if (ui_action_btn(xbtn, "X", COLOR_RED, 1, 8)) {
    g_w_detail_closed = 1;
    g_w_sel_raw = -1;
    return;
  }

  int tsw = ui_text_w(al->timestamp, 8);
  int tsx = (int)xbtn.x - 10 - tsw;
  DrawTextC(al->timestamp, tsx, y + 9, 8, COLOR_TEXT_DIM);

  int bx = cx + 9 + ui_text_w("ALARM DETAYI", 9) + 10;
  int lim = tsx - 10;

  char riskb[32], confb[32];
  snprintf(riskb, sizeof(riskb), "Risk %%%.0f", al->score * 100.0);
  snprintf(confb, sizeof(confb), "Güven %%%u", (unsigned)al->confidence);
  Color confc = al->confidence >= 80 ? COLOR_GREEN
                                     : (al->confidence >= 50 ? COLOR_ACCENT2
                                                             : COLOR_TEXT_SEC);

  int b_need = ui_text_w(sev_tr(al->severity), 7) + 14 +
               ui_text_w(riskb, 7) + 14 + ui_text_w(confb, 7) + 14;
  int sig_max = lim - bx - b_need - 8;
  if (sig_max > 60) {
    ui_clip_text(bx, y + 8, 10, COLOR_TEXT, sig_max, al->sig_name);
    int sw = ui_text_w(al->sig_name, 10);
    if (sw > sig_max) sw = sig_max;
    bx += sw + 10;
  }
  if (bx + ui_text_w(sev_tr(al->severity), 7) + 12 <= lim)
    bx += ui_pill_badge(bx, y + 7, sev_tr(al->severity), 7, sc) + 5;
  if (bx + ui_text_w(riskb, 7) + 12 <= lim)
    bx += ui_pill_badge(bx, y + 7, riskb, 7, sc) + 5;
  if (bx + ui_text_w(confb, 7) + 12 <= lim)
    ui_pill_badge(bx, y + 7, confb, 7, confc);

  DrawRectangle(x + 6, y + 28, w - 12, 1, ui_alpha(COLOR_BORDER, 90));

  /* --- Satir 2: Saldirgan -> Hedef + tam aciklama --- */
  const char *a_ip = al->port_owner_attacker ? al->dst_ip : al->src_ip;
  uint16_t a_port  = al->port_owner_attacker ? al->dst_port : al->src_port;
  const char *v_ip = al->port_owner_attacker ? al->src_ip : al->dst_ip;
  uint16_t v_port  = al->port_owner_attacker ? al->src_port : al->dst_port;

  char flow[160];
  snprintf(flow, sizeof(flow), "%s:%u  →  %s:%u", a_ip, a_port, v_ip, v_port);
  DrawTextC("AKIŞ", cx, y + 36, 7, COLOR_TEXT_DIM);
  {
    int flow_max = cw - 44;
    if (al->fp_reason[0] && flow_max > 220) flow_max = (cw - 44) * 58 / 100;
    ui_clip_text(cx + 44, y + 35, 9, COLOR_ACCENT2, flow_max, flow);
    if (al->fp_reason[0]) {
      int fw = ui_text_w(flow, 9);
      if (fw > flow_max) fw = flow_max;
      int fx = cx + 44 + fw + 14;
      int fmax = (x + w - 10) - fx;
      if (fmax > 60) {
        char fpb[96];
        snprintf(fpb, sizeof(fpb), "FP Notu: %s", al->fp_reason);
        ui_clip_text(fx, y + 36, 8, COLOR_SOFT_ORANGE, fmax, fpb);
      }
    }
  }

  DrawTextC("DETAY", cx, y + 54, 7, COLOR_TEXT_DIM);
  ui_clip_text(cx + 44, y + 53, 8, COLOR_TEXT_SEC, cw - 44,
               al->description[0] ? al->description : "-");

  /* --- Satir 3: Kanit bitleri (IDS_EV_*) --- */
  DrawTextC("KANIT", cx, y + 74, 7, COLOR_TEXT_DIM);
  {
    static const struct { uint8_t bit; const char *lbl; Color col; } evs[] = {
      { IDS_EV_PAYLOAD_MATCH,  "PAYLOAD İMZASI", COLOR_RED },
      { IDS_EV_KNOWN_BAD_PORT, "KÖTÜ PORT",      COLOR_RED },
      { IDS_EV_EXTERNAL_SRC,   "DIŞ KAYNAK",     COLOR_RED },
      { IDS_EV_MULTI_PORT,     "ÇOK PORT",       COLOR_ORANGE },
      { IDS_EV_REPEATED,       "TEKRARLI",       COLOR_ORANGE },
      { IDS_EV_HANDSHAKE_SEEN, "HANDSHAKE",      COLOR_SOFT_ORANGE },
      { IDS_EV_THRESHOLD_MET,  "EŞİK AŞILDI",    COLOR_ACCENT2 },
    };
    int ex = cx + 44;
    int elim = x + w - 10;
    int drawn = 0;
    for (unsigned i = 0; i < sizeof(evs) / sizeof(evs[0]); i++) {
      if (!(al->evidence_bits & evs[i].bit)) continue;
      int need = ui_text_w(evs[i].lbl, 7) + 12;
      if (ex + need > elim) break;
      ex += ui_pill_badge(ex, y + 71, evs[i].lbl, 7, evs[i].col) + 5;
      drawn++;
    }
    if (!drawn) {
      DrawTextC("Temel kural eşleşmesi", cx + 44, y + 74, 8, COLOR_TEXT_DIM);
    }
  }

  /* --- Satir 4: 1-Tik SOC Triyaj cubugu + Alarmi Sil --- */
  int div_y = y + h - 34;
  DrawRectangle(x + 6, div_y, w - 12, 1, ui_alpha(COLOR_BORDER, 80));

  int ty = div_y + 7;
  DrawTextC("TRİYAJ", cx, ty + 6, 7, COLOR_TEXT_DIM);

  int del_w = ui_text_w("ALARMI SİL", 7) + 18;
  Rectangle delb = {(float)(x + w - 10 - del_w), (float)ty, (float)del_w, 20.0f};
  if (ui_action_btn(delb, "ALARMI SİL", COLOR_RED, 1, 7)) {
    *removed_raw_out = raw_idx;
  }

  int compact_tr = (w < 540);
  struct { int st; const char *lbl; Color col; } trs[4] = {
    { IDS_ALERT_STATUS_NEW,       "YENİ",           COLOR_ACCENT2 },
    { IDS_ALERT_STATUS_REVIEWING, "İNCELEMEDE",     COLOR_SOFT_ORANGE },
    { IDS_ALERT_STATUS_ACK,       "ONAYLANDI",      COLOR_GREEN },
    { IDS_ALERT_STATUS_FALSEPOS,  compact_tr ? "FP" : "YANLIŞ POZİTİF", COLOR_TEXT_DIM },
  };
  int tx = cx + 44;
  int tlim = (int)delb.x - 8;
  for (int i = 0; i < 4; i++) {
    int bw = ui_text_w(trs[i].lbl, 7) + 16;
    if (tx + bw > tlim) break;
    Rectangle r = {(float)tx, (float)ty, (float)bw, 20.0f};
    if (ui_toggle_chip(r, trs[i].lbl, al->status == trs[i].st, trs[i].col, 1, 7)) {
      if (ids_set_alert_status(raw_idx, trs[i].st)) {
        al->status = trs[i].st;
      }
    }
    tx += bw + 5;
  }
}

/* ========== Ana WARDEN Paneli ========== */
void draw_panel_warden(int W, int H) {
  w_refresh_snapshots();

  int y0      = GUI_CONTENT_Y;
  int pad     = 12;
  int gap     = 10;
  int total_h = H - y0 - pad;
  if (total_h < 220) total_h = 220;

  /* 1) Sol Bolge: Motor Ozeti + Filtre + Tehdit Haritasi */
  int left_w = (W < 1020) ? 292 : 336;
  w_draw_left(pad, y0, left_w, total_h);

  /* 2) Sag Bolge: 4'lu Onem Karti + Alarm Tablosu + Detay Karti */
  int rx = pad + left_w + gap;
  int rw = W - rx - pad;
  if (rw < 300) rw = 300;

  /* Kapsam icindeki ham sayaclar (severity filtresinden BAGIMSIZ — kartlar sifirlanmaz) */
  int cnt_kritik = 0, cnt_yuksek = 0, cnt_orta = 0, cnt_dusuk = 0;
  for (int i = 0; i < g_ids_alert_count; i++) {
    IdsGuiAlert *va = &g_ids_alerts_snapshot[i];
    if (!mon_list_has(va->src_ip) && !mon_list_has(va->dst_ip)) continue;
    if (g_w_hide_fp && va->status == IDS_ALERT_STATUS_FALSEPOS) continue;
    if (strcmp(va->severity, "KRITIK") == 0) cnt_kritik++;
    else if (strcmp(va->severity, "YUKSEK") == 0) cnt_yuksek++;
    else if (strcmp(va->severity, "ORTA") == 0) cnt_orta++;
    else cnt_dusuk++;
  }

  /* 2a) Ust 4'lu kompakt onem karti (tiklaninca filtre ac/kapa) */
  int top_h = 54;
  int cgap = 8;
  int cw = (rw - cgap * 3) / 4;
  struct { const char *label; const char *sub; int val; Color col; } cats[4] = {
    { "KRİTİK", "Anında müdahale",   cnt_kritik, COLOR_RED },
    { "YÜKSEK", "Öncelikli inceleme", cnt_yuksek, COLOR_ORANGE },
    { "ORTA",   "İzleme önerilir",    cnt_orta,   COLOR_YELLOW },
    { "DÜŞÜK",  "Bilgilendirme",      cnt_dusuk,  COLOR_GREEN },
  };
  for (int i = 0; i < 4; i++) {
    int cx = rx + i * (cw + cgap);
    int wcard = (i == 3) ? (rx + rw - cx) : cw;
    Rectangle cr = {(float)cx, (float)y0, (float)wcard, (float)top_h};
    char nbuf[16];
    snprintf(nbuf, sizeof(nbuf), "%d", cats[i].val);
    draw_stat_card(cr, cats[i].label, nbuf, cats[i].col, cats[i].sub);

    int active = (g_ids_sev_filter == i);
    int hov = CheckCollisionPointRec(GetMousePosition(), cr);
    if (active) {
      DrawRectangleRoundedLinesEx(cr, 0.035f, 8, 1.4f,
                                  ui_alpha(cats[i].col, 210));
    } else if (hov) {
      DrawRectangleRoundedLinesEx(cr, 0.035f, 8, 1.0f,
                                  ui_alpha(cats[i].col, 130));
    }
    if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      g_ids_sev_filter = active ? -1 : i;
      g_scroll_alerts = 0;
      ids_rebuild_alert_view();
    }
  }

  /* Gorunum listesi: kapsam + severity (g_ids_alert_map) + arama + FP gizle */
  int view_raw[IDS_MAX_GUI_ALERTS];
  int view_n = 0;
  for (int i = 0; i < g_ids_alert_view_count; i++) {
    int raw = g_ids_alert_map[i];
    IdsGuiAlert *al = &g_ids_alerts_snapshot[raw];
    if (g_w_hide_fp && al->status == IDS_ALERT_STATUS_FALSEPOS) continue;
    if (!w_alert_matches_search(al)) continue;
    view_raw[view_n++] = raw;
  }

  /* Secili alarm gorunumde mi kontrol et; yoksa ve kapatilmadiysa en yeniyi sec */
  int sel_valid = 0;
  if (g_w_sel_raw >= 0) {
    for (int i = 0; i < view_n; i++) {
      if (view_raw[i] == g_w_sel_raw) { sel_valid = 1; break; }
    }
  }
  if (!sel_valid) {
    if (view_n > 0 && !g_w_detail_closed) {
      g_w_sel_raw = view_raw[view_n - 1]; /* en yeni alarm */
      sel_valid = 1;
    } else {
      g_w_sel_raw = -1;
    }
  }

  int py = y0 + top_h + gap;
  int rem_h = (y0 + total_h) - py;
  int det_h = (sel_valid && rem_h >= 240) ? 136 : 0;
  int tbl_h = det_h > 0 ? (rem_h - det_h - gap) : rem_h;

  /* 2b) Tehdit Alarmlari Tablosu */
  DrawRoundedPanel((Rectangle){(float)rx, (float)py, (float)rw, (float)tbl_h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  /* Baslik + aktif filtre cipi + TEMIZLE */
  {
    int hx = rx + 10;
    DrawRectangle(hx, py + 10, 3, 9, COLOR_RED);
    DrawTextC("TEHDİT ALARMLARI", hx + 9, py + 9, 9, COLOR_TEXT);
    int bx = hx + 9 + ui_text_w("TEHDİT ALARMLARI", 9) + 6;
    char cnt[24];
    snprintf(cnt, sizeof(cnt), "%d", view_n);
    bx += ui_pill_badge(bx, py + 7, cnt, 7,
                        view_n > 0 ? COLOR_RED : COLOR_TEXT_DIM) + 8;

    int clrw = ui_text_w("TEMİZLE", 7) + 18;
    Rectangle clr_btn = {(float)(rx + rw - 10 - clrw), (float)(py + 6),
                         (float)clrw, 18.0f};
    if (ui_action_btn(clr_btn, "TEMİZLE", COLOR_RED, g_ids_alert_count > 0, 7)) {
      ids_clear_alerts();
      g_ids_alert_count =
          ids_get_alerts_snapshot(g_ids_alerts_snapshot, IDS_MAX_GUI_ALERTS);
      ids_rebuild_alert_view();
      g_w_sel_raw = -1;
      g_scroll_alerts = 0;
      view_n = 0;
      sel_valid = 0;
    }

    /* Aktif arama filtresi rozeti (tikla = temizle) */
    if (g_w_search[0]) {
      char fb[80];
      snprintf(fb, sizeof(fb), "FİLTRE: %s  ×", g_w_search);
      int fw = ui_text_w(fb, 7) + 14;
      if (bx + fw < (int)clr_btn.x - 8) {
        Rectangle fr = {(float)bx, (float)(py + 6), (float)fw, 18.0f};
        if (ui_action_btn(fr, fb, COLOR_ACCENT2, 1, 7)) {
          g_w_search[0] = '\0';
          g_scroll_alerts = 0;
        }
      }
    }
  }

  DrawRectangle(rx + 6, py + 29, rw - 12, 1, ui_alpha(COLOR_BORDER, 90));

  /* Sutun basliklari (SONAR tablo duzeni — scroll icin sagda guvenli bosluk) */
  int show_conf = (rw >= 640);
  int c_sev  = rx + 10;
  int c_time = rx + 68;
  int c_sig  = rx + 124;
  int c_del  = rx + rw - 30;
  int c_st   = c_del - 54;
  int c_conf = show_conf ? (c_st - 46) : c_st;
  int c_risk = c_conf - 44;
  int mid_avail = c_risk - c_sig - 12;
  if (mid_avail < 40) mid_avail = 40;
  int sig_w  = (mid_avail * 44) / 100;
  if (sig_w < 60) sig_w = mid_avail / 2;
  int c_flow = c_sig + sig_w + 8;
  int flow_w = c_risk - c_flow - 8;
  if (flow_w < 0) flow_w = 0;

  int hy = py + 34;
  DrawTextC("ÖNEM", c_sev, hy, 7, COLOR_TEXT_DIM);
  DrawTextC("ZAMAN", c_time, hy, 7, COLOR_TEXT_DIM);
  DrawTextC("İMZA / TEHDİT", c_sig, hy, 7, COLOR_ACCENT2);
  if (flow_w > 30) DrawTextC("SALDIRGAN → HEDEF", c_flow, hy, 7, COLOR_TEXT_DIM);
  DrawTextC("RİSK", c_risk, hy, 7, COLOR_TEXT_DIM);
  if (show_conf) DrawTextC("GÜVEN", c_conf, hy, 7, COLOR_TEXT_DIM);
  DrawTextC("DURUM", c_st, hy, 7, COLOR_TEXT_DIM);
  DrawRectangle(rx + 6, hy + 12, rw - 12, 1, ui_alpha(COLOR_BORDER, 60));

  int top = hy + 15;
  int rows_h = tbl_h - (top - py) - 6;
  if (rows_h < 24) rows_h = 24;

  int removed_raw = -1;

  if (view_n == 0) {
    int midx = rx + rw / 2;
    int midy = top + rows_h / 2 - 12;
    int max_ew = rw - 24;
    draw_shield_icon((float)midx, (float)(midy - 8), 26.0f,
                     ui_alpha(COLOR_GREEN, 24), COLOR_GREEN);
    const char *m1 = (g_ids_alert_count > 0 && (g_w_search[0] || g_ids_sev_filter >= 0 || g_w_hide_fp))
                         ? "Filtreye uyan tehdit alarmı yok."
                         : "Aktif tehdit alarmı yok.";
    int m1w = ui_text_w(m1, 10);
    int m1x = (m1w < max_ew) ? (midx - m1w / 2) : (rx + 12);
    ui_clip_text(m1x, midy + 18, 10, COLOR_GREEN, max_ew, m1);
    const char *m2;
    if (g_mon_count == 0)
      m2 = "İzleme listesi boş — Dashboard'dan cihaz ekleyip AĞI İZLE'yi başlatın.";
    else if (!(g_capture_all || g_capture_active_ip[0]))
      m2 = "IDS beklemede — üst paneldeki AĞI İZLE ile trafik analizini başlatın.";
    else
      m2 = "İzlenen cihazlarda şüpheli aktivite tespit edilmedi.";
    int m2w = ui_text_w(m2, 8);
    int m2x = (m2w < max_ew) ? (midx - m2w / 2) : (rx + 12);
    ui_clip_text(m2x, midy + 34, 8, COLOR_TEXT_DIM, max_ew, m2);
  } else {
    int row_h = 24;
    float content_h = (float)(view_n * row_h);
    float max_sc = content_h - (float)rows_h;
    if (max_sc < 0) max_sc = 0;
    if (g_scroll_alerts > max_sc) g_scroll_alerts = max_sc;
    if (g_scroll_alerts < 0) g_scroll_alerts = 0;

    Rectangle area = {(float)rx, (float)top, (float)rw, (float)rows_h};
    if (CheckCollisionPointRec(GetMousePosition(), area) && max_sc > 0) {
      g_scroll_alerts -= GetMouseWheelMove() * 32.0f;
      if (g_scroll_alerts < 0) g_scroll_alerts = 0;
      if (g_scroll_alerts > max_sc) g_scroll_alerts = max_sc;
    }

    BeginScissorModeScaled(rx + 2, top, max_sc > 0 ? (rw - 10) : (rw - 4),
                           rows_h);
    for (int vi = view_n - 1; vi >= 0; vi--) {
      int draw_i = view_n - 1 - vi;
      int iy = top + draw_i * row_h - (int)g_scroll_alerts;
      if (iy + row_h < top || iy > top + rows_h) continue;

      int raw = view_raw[vi];
      IdsGuiAlert *al = &g_ids_alerts_snapshot[raw];
      Color sc = severity_color(al->severity);
      int is_sel = (raw == g_w_sel_raw);

      int row_w = rw - (max_sc > 0 ? 16 : 8);
      Rectangle rr = {(float)(rx + 4), (float)iy, (float)row_w, (float)row_h};
      int hov = CheckCollisionPointRec(GetMousePosition(), rr);

      if (is_sel) {
        DrawRectangle((int)rr.x, iy, row_w, row_h, ui_alpha(COLOR_ACCENT, 26));
        DrawRectangle((int)rr.x, iy + 2, 2, row_h - 4, sc);
      } else if (hov) {
        DrawRectangle((int)rr.x, iy, row_w, row_h, (Color){255, 255, 255, 8});
      } else if (draw_i & 1) {
        DrawRectangle((int)rr.x, iy, row_w, row_h, (Color){255, 255, 255, 3});
      }

      /* Onem rozeti */
      ui_pill_badge(c_sev, iy + 5, sev_tr(al->severity), 7, sc);

      /* Zaman */
      ui_clip_text(c_time, iy + 8, 7, COLOR_TEXT_DIM, 52, al->timestamp);

      /* Imza */
      Color sigc = (al->status == IDS_ALERT_STATUS_FALSEPOS)
                       ? COLOR_TEXT_DIM
                       : COLOR_TEXT;
      ui_clip_text(c_sig, iy + 7, 8, sigc, sig_w, al->sig_name);

      /* Saldirgan -> Hedef */
      const char *a_ip = al->port_owner_attacker ? al->dst_ip : al->src_ip;
      uint16_t a_port  = al->port_owner_attacker ? al->dst_port : al->src_port;
      const char *v_ip = al->port_owner_attacker ? al->src_ip : al->dst_ip;
      uint16_t v_port  = al->port_owner_attacker ? al->src_port : al->dst_port;
      char fbuf[140];
      snprintf(fbuf, sizeof(fbuf), "%s:%u → %s:%u", a_ip, a_port, v_ip, v_port);
      ui_clip_text(c_flow, iy + 8, 7, COLOR_TEXT_SEC, flow_w, fbuf);

      /* Risk skoru */
      char rbuf[16];
      snprintf(rbuf, sizeof(rbuf), "%%%.0f", al->score * 100.0);
      DrawTextC(rbuf, c_risk, iy + 8, 8, sc);

      /* Guven */
      if (show_conf) {
        char cbuf[16];
        snprintf(cbuf, sizeof(cbuf), "%%%u", (unsigned)al->confidence);
        Color cc = al->confidence >= 80 ? COLOR_GREEN
                                        : (al->confidence >= 50 ? COLOR_ACCENT2
                                                                : COLOR_TEXT_DIM);
        DrawTextC(cbuf, c_conf, iy + 8, 8, cc);
      }

      /* Triyaj durumu */
      ui_pill_badge(c_st, iy + 5, w_status_short(al->status), 7,
                    w_status_color(al->status));

      /* Satir silme (X) */
      Rectangle db = {(float)c_del, (float)(iy + 4), 16.0f, 16.0f};
      int over_d = CheckCollisionPointRec(GetMousePosition(), db);
      if (ui_action_btn(db, "X", COLOR_RED, 1, 7)) {
        removed_raw = raw;
        break;
      }

      if (hov && !over_d && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        g_w_sel_raw = raw;
        g_w_detail_closed = 0;
      }
    }
    EndScissorMode();

    if (max_sc > 0)
      draw_custom_scrollbar((float)(rx + rw - 6), (float)top, 5.0f,
                            (float)rows_h, content_h, &g_scroll_alerts);
  }

  /* 2c) Secili Alarm Detayi + Kanitlar + Triyaj */
  if (det_h > 0 && sel_valid && removed_raw < 0) {
    w_draw_detail(rx, py + tbl_h + gap, rw, det_h, g_w_sel_raw, &removed_raw);
  }

  /* Tek alarm silme sonrasi snapshot'i yenile */
  if (removed_raw >= 0) {
    ids_remove_alert(removed_raw);
    g_ids_alert_count =
        ids_get_alerts_snapshot(g_ids_alerts_snapshot, IDS_MAX_GUI_ALERTS);
    ids_rebuild_alert_view();
    if (g_w_sel_raw == removed_raw) g_w_sel_raw = -1;
    else if (g_w_sel_raw > removed_raw) g_w_sel_raw--;
  }
}
