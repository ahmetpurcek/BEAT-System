/*
 * gui_dashboard.c — Dashboard, header, sekmeler, cihaz/panel cizimleri, capture
 *
 * Ashwire arayuz modulu.
 * Fonksiyon govipleri ve davranis DEGISTIRILMEDI; yalnizca dosya siniri,
 * include'lar ve paylasim icin extern/prototip bildirimleri duzenlendi.
 */
#include "gui_internal.h"

/* ===== Modul durumu ===== */
ScanResults g_scan;
ScanLog g_scanlog;
static float g_scroll_devices = 0;
char g_selected_device_ip[MAX_IP_LEN] = {0};
double g_last_refresh = 0;
float g_scroll_device_detail = 0;
char g_capture_active_ip[MAX_IP_LEN] = {0}; /* aktif trafik izleme yapilan cihaz */
int g_capture_all = 0; /* tum ag izleme (ARP spoof + full_monitor) aktif */
char g_capture_iface[MAX_IFACE_LEN] = {0}; /* izlemenin actigi arayuz (failover icin) */
static ArpBlockSnapshot g_arp_block;     /* Agdan Kesme (ARP) engel listesi */
static float g_scroll_blk = 0;           /* engellenen cihazlar listesi scroll */
static float g_scroll_mon_list = 0;
static float g_scroll_scanlog = 0;       /* tarama kayitlari scroll */
static char  g_dash_filter[64] = {0};    /* sol cihaz listesi arama filtresi */
static int   g_dash_filter_edit = 0;

/* ===== Dosya ici prototipler ===== */
static const char *mon_list_mac_of(const char *ip);
static int  dash_ci_contains(const char *hay, const char *needle);
static int  dash_dev_matches(const Device *d);
static void draw_dash_devices_panel(int x, int y, int w, int h, int blk_eng);
static void draw_mon_list_panel(int rx, int ry, int rw, int rh);
static void draw_blocked_list_panel(int x, int y, int w, int h, int blk_eng);
static void draw_right_panel_logs(int rx, int ry, int rw, int rh);
static void draw_right_panel_device(int rx, int ry, int rw, int rh);

/* ========== Birlesik HUD Header (ASHWIRE + Sekmeler + Durum) ========== */
void draw_header(int W) {
  const int H = GUI_HEADER_H;
  DrawRectangle(0, 0, W, H, COLOR_HEADER_BG);
  DrawRectangle(0, H - 1, W, 1, ui_alpha(COLOR_BORDER, 150));

  /* Ustte 2px kor-amber neon gradient */
  DrawRectangleGradientH(0, 0, W, 2, COLOR_ACCENT, COLOR_ACCENT2);

  /* Tarama isigi: her ~8 sn'de saga dogru akan vurgu (HUD efekti) */
  {
    float now = (float)fmod(GetTime(), 8.0f);
    float bx = (now / 8.0f) * (W + 260) - 130;
    DrawRectangleGradientH((int)bx, 2, 130, 1,
                  ui_alpha(COLOR_ACCENT, 0), ui_alpha(COLOR_ACCENT, 110));
    DrawRectangleGradientH((int)bx + 130, 2, 130,
                  1, ui_alpha(COLOR_ACCENT, 110), ui_alpha(COLOR_ACCENT, 0));
  }

  /* Sol: Kor Dugum AW vektor logosu + kalin ASHWIRE basligi (kompakt) */
  draw_ashwire_logo(14.0f, 10.0f, 28.0f, 21.0f);
  DrawTextBold("ASHWIRE", 48, 14, 14, 1.6f, COLOR_TEXT);
  int left_end = 48 + ui_text_w_sp("ASHWIRE", 14, 1.6f) + 22;

  /* Sag durum kumesi: saat ve durum etiketi icin sabit rezerve alan kullan */
  char clock[16];
  time_now_hms(clock, sizeof(clock));
  int cw = ui_text_w(clock, 11);
  int cw_fixed = ui_text_w("88:88:88", 11);
  if (cw > cw_fixed) cw_fixed = cw;

  int monitoring = (g_capture_all || g_capture_active_ip[0]);
  Color stc = (g_ids.running && monitoring) ? COLOR_GREEN : COLOR_TEXT_DIM;
  const char *stt = (g_ids.running && monitoring) ? "AKTİF İZLEME" : "PASIF";
  Rectangle mon_btn = {(float)(W - cw_fixed - 32 - 84), 10.0f, 84.0f, 22.0f};
  int stw = ui_text_w(stt, 8);
  int stw_max = ui_text_w("AKTİF İZLEME", 8);
  int stx = (int)mon_btn.x - 10 - stw;
  int fixed_right_bound = (int)mon_btn.x - 10 - stw_max - 22;

  /* Orta: Pencerenin sabit merkezine kilitli ust sekmeler (durum degisse de oynamaz) */
  const char *labels[] = {"DASHBOARD", "ATLAS", "WARDEN", "SIPHON",
                            "SONAR", "ARBITER", "AEGIS", "DOSSIER"};
  AegisStats aegis_hdr;
  aegis_get_stats(&aegis_hdr);
  int font_sz = (W < 980) ? 10 : 11;
  float tab_sp = 0.9f;
  int tws[TAB_COUNT];
  int sum_tw = 0;
  for (int i = 0; i < (int)TAB_COUNT; i++) {
    tws[i] = ui_text_w_sp(labels[i], font_sz, tab_sp);
    sum_tw += tws[i];
  }
  int avail_w = fixed_right_bound - left_end - 16;
  int tab_gap = 24;
  if ((int)TAB_COUNT > 1) {
    int max_gap = (avail_w - sum_tw) / ((int)TAB_COUNT - 1);
    if (max_gap < tab_gap) tab_gap = max_gap;
  }
  if (tab_gap < 14) tab_gap = 14;
  int total_tabs_w = sum_tw + tab_gap * ((int)TAB_COUNT - 1);

  int tx = (W - total_tabs_w) / 2;
  if (tx + total_tabs_w > fixed_right_bound)
    tx = fixed_right_bound - total_tabs_w;
  if (tx < left_end)
    tx = left_end;

  int hpad = tab_gap / 2 - 1;
  if (hpad > 7) hpad = 7;
  if (hpad < 3) hpad = 3;
  int ty = (H - font_sz) / 2;
  for (int i = 0; i < (int)TAB_COUNT; i++) {
    int tw = tws[i];
    Rectangle hit = {(float)(tx - hpad), 5.0f, (float)(tw + hpad * 2), (float)(H - 10)};
    int hover = CheckCollisionPointRec(GetMousePosition(), hit);

    if (i == (int)g_active_tab) {
      if (g_custom_font.texture.id > 0) {
        DrawTextEx(g_custom_font, labels[i], (Vector2){(float)tx, (float)ty},
                   (float)font_sz, tab_sp, COLOR_TEXT);
      } else {
        DrawText(labels[i], tx, ty, font_sz, COLOR_TEXT);
      }
      /* Aktif sekme: yazinin hemen altinda net kirmizi cizgi (kutu yok) */
      DrawRectangle(tx, ty + font_sz + 3, tw, 2, COLOR_ACCENT);
    } else {
      Color tc = hover ? COLOR_TEXT : COLOR_TEXT_DIM;
      if (g_custom_font.texture.id > 0) {
        DrawTextEx(g_custom_font, labels[i], (Vector2){(float)tx, (float)ty},
                   (float)font_sz, tab_sp, tc);
      } else {
        DrawText(labels[i], tx, ty, font_sz, tc);
      }
    }

      if (i == (int)TAB_AEGIS) {
        if (aegis_hdr.pending_count > 0) {
          draw_led((float)(tx + tw + 5), (float)(ty + 2), 2.5f, COLOR_ACCENT2, 1);
        } else if (aegis_hdr.active_count > 0) {
          draw_led((float)(tx + tw + 5), (float)(ty + 2), 2.3f, COLOR_GREEN, 0);
        }
      }

      if (hover && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      g_active_tab = i;
      if (i == TAB_DASHBOARD) {
        g_selected_device_ip[0] = '\0';
        g_scroll_devices = 0;
        g_selected_packet_num = -1;
      }
    }
    tx += tw + tab_gap;
  }
  int tabs_end = tx - tab_gap;

  /* Sag durum gostergeleri */
  if (stx - 16 > tabs_end) {
    draw_led((float)(stx - 10), (float)(H / 2), 2.8f, stc, monitoring);
    DrawTextC(stt, stx, (H - 8) / 2, 8, stc);
  }

  /* AGI IZLE / DURDUR butonu: yumusak koyu zemin + parlak renkli metin ve cerceve */
  {
    int mhov = CheckCollisionPointRec(GetMousePosition(), mon_btn);
    Color bcol = monitoring ? COLOR_RED : COLOR_GREEN;
    DrawRectangleRounded(mon_btn, 0.28f, 6, ui_alpha(bcol, mhov ? 68 : 38));
    DrawRectangleRoundedLinesEx(mon_btn, 0.28f, 6, 1.0f,
                                ui_alpha(bcol, mhov ? 220 : 125));
    const char *mlbl = monitoring ? "DURDUR" : "AĞI İZLE";
    int mlw = ui_text_w_sp(mlbl, 9, 0.7f);
    DrawTextBold(mlbl, (int)(mon_btn.x + (mon_btn.width - mlw) / 2),
                 (int)(mon_btn.y + 6), 9, 0.7f, bcol);
    if (mhov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      if (monitoring)
        capture_stop_all();
      else
        capture_start_all();
    }
  }

  DrawTextC(clock, W - cw_fixed - 14 + (cw_fixed - cw) / 2, (H - 11) / 2, 11,
            COLOR_TEXT_SEC);
  draw_led((float)(W - cw_fixed - 23), (float)(H / 2), 2.6f, COLOR_GREEN, 0);

  /* Bos liste uyarisi: header altinda okunur koyu rozet olarak saga yasli */
  if (g_mon_notice[0] && (GetTime() - g_mon_notice_ts) < 4.0) {
    int nw = ui_text_w(g_mon_notice, 9);
    int bw = nw + 16;
    int nx = W - 14 - bw;
    if (nx < 12) nx = 12;
    Rectangle nb = {(float)nx, (float)(H + 2), (float)bw, 18.0f};
    DrawRectangleRounded(nb, 0.35f, 4, ui_alpha(COLOR_HEADER_BG, 235));
    DrawRectangleRoundedLinesEx(nb, 0.35f, 4, 1.0f, ui_alpha(COLOR_AMBER, 190));
    DrawTextC(g_mon_notice, nx + 8, H + 6, 9, COLOR_AMBER);
  }
}

/* ========== Stat Card (Sonar/Audit kompakt telemetri karti) ========== */
void draw_stat_card(Rectangle r, const char *label, const char *value,
                    Color valColor, const char *sub) {
  DrawRoundedPanel(r, COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  /* Sol ince vurgu cizgisi */
  DrawRectangle((int)r.x + 1, (int)r.y + 7, 2, (int)r.height - 14,
                ui_alpha(valColor, 145));

  int compact = (r.height <= 56.0f);
  int val_sz  = compact ? 14 : 18;
  int lbl_y   = (int)r.y + 7;
  int val_y   = (int)r.y + (compact ? 19 : 23);
  int sub_y   = (int)r.y + (compact ? 38 : 45);

  /* Ustte mini etiket + renk noktasi */
  DrawCircle((int)r.x + 13, lbl_y + 4, 2.5f, valColor);
  ui_clip_text((int)r.x + 21, lbl_y, 8, COLOR_TEXT_DIM, (int)r.width - 28,
               label ? label : "");

  ui_clip_text((int)r.x + 12, val_y, val_sz, valColor, (int)r.width - 20,
               value ? value : "-");
  if (sub && sub[0]) {
    ui_clip_text((int)r.x + 12, sub_y, 8, COLOR_TEXT_SEC, (int)r.width - 20,
                 sub);
  }
}

/* Engellenen cihaz listesini motor snapshot'u ile tazele */
void blocklist_refresh(void) { arp_block_get_snapshot(&g_arp_block); }

static const char *mon_list_mac_of(const char *ip) {
  for (int i = 0; i < g_scan.device_count; i++)
    if (strcmp(g_scan.devices[i].ip, ip) == 0) return g_scan.devices[i].mac;
  return NULL;
}

static int dash_ci_contains(const char *hay, const char *needle) {
  if (!needle || !needle[0]) return 1;
  if (!hay || !hay[0]) return 0;
  size_t nl = strlen(needle);
  for (const char *p = hay; *p; p++)
    if (strncasecmp(p, needle, nl) == 0) return 1;
  return 0;
}

static int dash_dev_matches(const Device *d) {
  if (!g_dash_filter[0]) return 1;
  return dash_ci_contains(d->ip, g_dash_filter) ||
         dash_ci_contains(d->mac, g_dash_filter) ||
         dash_ci_contains(d->hostname, g_dash_filter) ||
         dash_ci_contains(d->vendor, g_dash_filter);
}

/* ========== Sol Bolge: Agdaki Cihazlar + Arama/Filtre ========== */
static void draw_dash_devices_panel(int x, int y, int w, int h, int blk_eng) {
  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  int cx = x + 12;
  int cw = w - 24;
  int cy = y + 10;

  /* Ust baslik + otonom tarama durumu (SONAR ile ayni dil) */
  DrawTextC("AĞDAKİ CİHAZLAR", cx, cy, 12, COLOR_TEXT);
  {
    const char *st = g_scan.is_scanning ? "TARANIYOR" : "HAZIR";
    Color sc = g_scan.is_scanning ? COLOR_ACCENT2 : COLOR_GREEN;
    int stw = ui_text_w(st, 7);
    int stx = x + w - 12 - stw;
    draw_led((float)(stx - 8), (float)(cy + 7), 2.8f, sc, g_scan.is_scanning);
    DrawTextC(st, stx, cy + 3, 7, sc);
  }
  cy += 22;

  /* Eslesen cihazlari say */
  int match_idx[MAX_DEVICES];
  int match_n = 0;
  for (int i = 0; i < g_scan.device_count && match_n < MAX_DEVICES; i++) {
    if (dash_dev_matches(&g_scan.devices[i])) match_idx[match_n++] = i;
  }

  /* Bolum basligi + sayac */
  char hint[64];
  if (g_dash_filter[0])
    snprintf(hint, sizeof(hint), "%d / %d cihaz", match_n, g_scan.device_count);
  else
    snprintf(hint, sizeof(hint), "%d cihaz · %d izlenen", g_scan.device_count,
             g_mon_count);
  ui_section_header(cx, cy, cw, "KEŞFEDİLENLER", COLOR_ACCENT, hint,
                    COLOR_TEXT_DIM);
  cy += 15;

  /* Arama / filtre kutusu */
  {
    int has_f = (g_dash_filter[0] != '\0');
    Rectangle clr_r = {(float)(cx + cw - 20), (float)cy, 20.0f, 22.0f};
    Rectangle fbox = {(float)cx, (float)cy, (float)(has_f ? cw - 24 : cw), 22.0f};
    if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      if (CheckCollisionPointRec(GetMousePosition(), fbox))
        g_dash_filter_edit = 1;
      else
        g_dash_filter_edit = 0;
    }
    GuiTextBox(fbox, g_dash_filter, (int)sizeof(g_dash_filter),
               g_dash_filter_edit != 0);
    if (IsKeyPressed(KEY_ENTER) || IsKeyPressed(KEY_ESCAPE))
      g_dash_filter_edit = 0;
    if (!has_f && !g_dash_filter_edit) {
      DrawTextC("Filtrele: IP, MAC, hostname, üretici...", cx + 7, cy + 7, 7,
                ui_alpha(COLOR_TEXT_DIM, 160));
    }
    if (has_f && ui_action_btn(clr_r, "X", COLOR_RED, 1, 8)) {
      g_dash_filter[0] = '\0';
      g_dash_filter_edit = 0;
      g_scroll_devices = 0;
    }
  }
  cy += 28;

  /* Sutun basliklari */
  DrawTextC("CİHAZ / MAC", cx + 4, cy, 7, COLOR_TEXT_DIM);
  {
    const char *rh = "KAPSAM / ENGEL";
    DrawTextC(rh, cx + cw - ui_text_w(rh, 7) - 4, cy, 7, COLOR_TEXT_DIM);
  }
  cy += 12;

  /* Ic liste kutusu (SONAR hedef listesiyle birebir ayni derinlik) */
  int footer_h = 22;
  int list_h = (y + h - footer_h) - cy;
  if (list_h < 40) list_h = 40;
  Rectangle lb = {(float)cx, (float)cy, (float)cw, (float)list_h};
  DrawRectangleRounded(lb, 0.025f, 4, (Color){18, 18, 20, 255});
  DrawRectangleRoundedLinesEx(lb, 0.025f, 4, 1.0f, ui_alpha(COLOR_BORDER, 120));

  int item_h = 40;
  float content_h = (float)match_n * item_h + 4.0f;
  float max_scroll = content_h - (float)list_h;
  if (max_scroll < 0) max_scroll = 0;
  if (g_scroll_devices > max_scroll) g_scroll_devices = max_scroll;
  if (g_scroll_devices < 0) g_scroll_devices = 0;

  if (CheckCollisionPointRec(GetMousePosition(), lb) && max_scroll > 0) {
    g_scroll_devices -= GetMouseWheelMove() * 30.0f;
    if (g_scroll_devices < 0) g_scroll_devices = 0;
    if (g_scroll_devices > max_scroll) g_scroll_devices = max_scroll;
  }

  BeginScissorModeScaled(cx + 1, cy + 1,
                         max_scroll > 0 ? (cw - 8) : (cw - 2), list_h - 2);
  if (match_n == 0) {
    const char *empty_msg =
        g_scan.device_count == 0
            ? "Otonom tarama cihazları keşfediyor..."
            : "Filtreye uyan cihaz bulunamadı.";
    DrawTextC(empty_msg, cx + 10, cy + 12, 8, COLOR_TEXT_DIM);
  }

  for (int vi = 0; vi < match_n; vi++) {
    int iy = cy + 3 + vi * item_h - (int)g_scroll_devices;
    if (iy + item_h < cy || iy > cy + list_h) continue;

    Device *d = &g_scan.devices[match_idx[vi]];
    int row_w = cw - (max_scroll > 0 ? 12 : 6);
    Rectangle item_r = {(float)(cx + 3), (float)iy, (float)row_w,
                        (float)(item_h - 3)};
    int is_sel   = (strcmp(d->ip, g_selected_device_ip) == 0);
    int is_gw    = (strcmp(d->ip, g_scan.gateway_ip) == 0);
    int is_local = (strcmp(d->ip, g_scan.local_ip) == 0);
    int is_blk   = arp_block_is_blocked(d->ip);
    int mon_act  = mon_list_has(d->ip);
    int hover    = CheckCollisionPointRec(GetMousePosition(), item_r);

    /* Satir zemini (SONAR satir hiyerarsisi) */
    if (is_sel) {
      DrawRectangleRounded(item_r, 0.14f, 5, ui_alpha(COLOR_ACCENT, 28));
      DrawRectangleRoundedLinesEx(item_r, 0.14f, 5, 1.0f,
                                  ui_alpha(COLOR_ACCENT, 120));
      DrawRectangle((int)item_r.x + 1, (int)item_r.y + 5, 2,
                    (int)item_r.height - 10, COLOR_ACCENT);
    } else if (is_blk) {
      DrawRectangleRounded(item_r, 0.14f, 5,
                           ui_alpha(COLOR_RED, hover ? 28 : 16));
      DrawRectangle((int)item_r.x + 1, (int)item_r.y + 5, 2,
                    (int)item_r.height - 10, COLOR_RED);
    } else if (hover) {
      DrawRectangleRounded(item_r, 0.14f, 5, (Color){255, 255, 255, 10});
    } else if (vi & 1) {
      DrawRectangleRounded(item_r, 0.14f, 5, (Color){255, 255, 255, 3});
    }

    /* Sag aksiyon butonlari: IZLE (yesil cip) + KES/AC (kirmizi/amber) */
    Rectangle tbtn = {item_r.x + item_r.width - 42, (float)(iy + 8), 38, 20};
    Rectangle mbtn = {tbtn.x - 44, (float)(iy + 8), 40, 20};
    int over_mbtn = CheckCollisionPointRec(GetMousePosition(), mbtn);
    int over_tbtn = CheckCollisionPointRec(GetMousePosition(), tbtn);

    if (ui_toggle_chip(mbtn, "İZLE", mon_act, COLOR_GREEN, 1, 8)) {
      mon_list_toggle(d->ip);
      continue;
    }

    int can_toggle = blk_eng && !is_gw && !is_local;
    Color bcol = is_blk ? COLOR_ACCENT2 : COLOR_RED;
    if (ui_action_btn(tbtn, is_blk ? "AÇ" : "KES", bcol, can_toggle, 8)) {
      arp_block_set(d->ip, d->mac, is_blk ? 0 : 1);
      arp_block_get_snapshot(&g_arp_block);
      continue;
    }

    /* Sol bilgi satiri: durum noktasi + IP + rol rozeti */
    Color dotc = is_blk ? COLOR_RED
                        : (mon_act ? COLOR_GREEN
                                   : (is_gw ? COLOR_ACCENT2 : COLOR_TEXT_DIM));
    DrawCircle((int)item_r.x + 10, iy + 11, 2.5f, dotc);

    int text_x = (int)item_r.x + 19;
    int text_lim = (int)mbtn.x - 6;

    const char *pill_txt = is_blk ? "KESİK"
                                  : (is_gw ? "AĞ GEÇİDİ"
                                           : (is_local ? "YEREL" : NULL));
    Color pill_col = is_blk ? COLOR_RED
                            : (is_gw ? COLOR_ACCENT2 : COLOR_GREEN);
    int pill_need = pill_txt ? (ui_text_w(pill_txt, 7) + 16) : 0;

    int ip_max_w = text_lim - text_x - pill_need;
    if (ip_max_w < 68) {
      pill_txt = NULL; /* dar alanda IP oncelikli */
      ip_max_w = text_lim - text_x;
    }
    ui_clip_text(text_x, iy + 6, 9, is_blk ? COLOR_RED : COLOR_TEXT, ip_max_w,
                 d->ip);

    if (pill_txt) {
      int ipw = ui_text_w(d->ip, 9);
      if (ipw > ip_max_w) ipw = ip_max_w;
      int px = text_x + ipw + 6;
      if (px + ui_text_w(pill_txt, 7) + 10 <= text_lim)
        ui_pill_badge(px, iy + 4, pill_txt, 7, pill_col);
    }

    /* Ikinci satir: MAC + varsa hostname/uretici */
    char sub[160];
    const char *extra = d->hostname[0] ? d->hostname : d->vendor;
    if (extra && extra[0])
      snprintf(sub, sizeof(sub), "%s  ·  %s", d->mac, extra);
    else
      snprintf(sub, sizeof(sub), "%s", d->mac[0] ? d->mac : "--:--:--:--:--:--");
    ui_clip_text(text_x, iy + 22, 7, COLOR_TEXT_DIM, text_lim - text_x, sub);

    /* Satir secimi (butonlara tiklanmadiysa) */
    if (hover && !over_mbtn && !over_tbtn &&
        IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      if (is_sel) {
        g_selected_device_ip[0] = '\0';
        g_selected_packet_num = -1;
      } else {
        strncpy(g_selected_device_ip, d->ip, MAX_IP_LEN - 1);
        g_selected_device_ip[MAX_IP_LEN - 1] = '\0';
        g_scroll_device_detail = 0;
        g_selected_packet_num = -1;
      }
    }
  }
  EndScissorMode();

  if (max_scroll > 0)
    draw_custom_scrollbar((float)(cx + cw - 5), (float)cy, 5.0f, (float)list_h,
                          content_h, &g_scroll_devices);

  /* Alt durum seridi */
  int fy = y + h - 16;
  DrawTextC("Yenileme: otonom (15s)", cx, fy, 7, COLOR_TEXT_DIM);
  char sbuf[32];
  snprintf(sbuf, sizeof(sbuf), "Oturum #%d", g_scan.scan_count);
  DrawTextC(sbuf, cx + cw - ui_text_w(sbuf, 7), fy, 7, COLOR_TEXT_DIM);
}

/* ========== Orta-Sol Kart: Izleme Listesi ========== */
static void draw_mon_list_panel(int rx, int ry, int rw, int rh) {
  DrawRoundedPanel((Rectangle){(float)rx, (float)ry, (float)rw, (float)rh},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  int cx = rx + 10;
  int cw = rw - 20;

  /* Baslik + sayac + sagda kompakt aksiyon butonlari */
  DrawRectangle(cx, ry + 10, 3, 9, COLOR_GREEN);
  DrawTextC("İZLEME LİSTESİ", cx + 9, ry + 9, 9, COLOR_TEXT);

  const char *add_lbl = (rw < 260) ? "TÜMÜ" : "TÜMÜNÜ EKLE";
  int clear_w = ui_text_w("BOŞALT", 7) + 16;
  int add_w   = ui_text_w(add_lbl, 7) + 16;
  Rectangle mcb = {(float)(rx + rw - 10 - clear_w), (float)(ry + 6),
                   (float)clear_w, 18.0f};
  Rectangle mab = {mcb.x - 4.0f - (float)add_w, (float)(ry + 6),
                   (float)add_w, 18.0f};
  {
    char cnt[24];
    snprintf(cnt, sizeof(cnt), "%d", g_mon_count);
    int bx = cx + 9 + ui_text_w("İZLEME LİSTESİ", 9) + 6;
    if (bx + ui_text_w(cnt, 7) + 14 < (int)mab.x) {
      ui_pill_badge(bx, ry + 7, cnt, 7,
                    g_mon_count > 0 ? COLOR_GREEN : COLOR_TEXT_DIM);
    }
  }

  if (ui_action_btn(mab, add_lbl, COLOR_ACCENT2,
                    g_scan.device_count > 0, 7)) {
    for (int i = 0; i < g_scan.device_count; i++) {
      const char *dip = g_scan.devices[i].ip;
      if (!dip[0] || mon_list_has(dip)) continue;
      if (mon_list_toggle(dip) < 0) break;
    }
  }
  if (ui_action_btn(mcb, "BOŞALT", COLOR_RED, g_mon_count > 0, 7)) {
    g_mon_count = 0;
    g_scroll_mon_list = 0;
    mon_list_sync_scope();
    if (g_capture_all || g_capture_active_ip[0]) capture_stop_all();
  }

  DrawRectangle(rx + 6, ry + 29, rw - 12, 1, ui_alpha(COLOR_BORDER, 90));

  int list_top = ry + 34;
  int list_h   = rh - 52;
  if (list_h < 24) list_h = 24;

  if (g_mon_count == 0) {
    ui_clip_text(cx, list_top + 4, 8, COLOR_TEXT_DIM, cw,
                 "Liste boş — sol listeden İZLE veya TÜMÜNÜ EKLE ile ekleyin.");
    ui_clip_text(cx, list_top + 19, 7, ui_alpha(COLOR_TEXT_DIM, 160), cw,
                 "Boş liste = paket izleme, ARP spoof ve IDS kapsamı kapalı.");
  } else {
    int item_h = 24;
    float content_h = (float)(g_mon_count * item_h);
    float max_scroll = content_h - (float)list_h;
    if (max_scroll < 0) max_scroll = 0;
    if (g_scroll_mon_list > max_scroll) g_scroll_mon_list = max_scroll;
    if (g_scroll_mon_list < 0) g_scroll_mon_list = 0;

    Rectangle area = {(float)rx, (float)list_top, (float)rw, (float)list_h};
    if (CheckCollisionPointRec(GetMousePosition(), area) && max_scroll > 0) {
      g_scroll_mon_list -= GetMouseWheelMove() * 26.0f;
      if (g_scroll_mon_list < 0) g_scroll_mon_list = 0;
      if (g_scroll_mon_list > max_scroll) g_scroll_mon_list = max_scroll;
    }

    BeginScissorModeScaled(rx + 4, list_top,
                           max_scroll > 0 ? (rw - 12) : (rw - 8), list_h);
    for (int i = 0; i < g_mon_count; i++) {
      int iy = list_top + i * item_h - (int)g_scroll_mon_list;
      if (iy + item_h < list_top || iy > list_top + list_h) continue;
      int row_w = rw - (max_scroll > 0 ? 18 : 12);
      Rectangle row = {(float)(rx + 6), (float)iy, (float)row_w,
                       (float)(item_h - 2)};
      int hov = CheckCollisionPointRec(GetMousePosition(), row);
      int sel = (strcmp(g_mon_ips[i], g_selected_device_ip) == 0);

      if (sel) {
        DrawRectangleRounded(row, 0.16f, 4, ui_alpha(COLOR_ACCENT, 26));
        DrawRectangleRoundedLinesEx(row, 0.16f, 4, 1.0f,
                                    ui_alpha(COLOR_ACCENT, 110));
      } else if (hov) {
        DrawRectangleRounded(row, 0.16f, 4, (Color){255, 255, 255, 10});
      } else if (i & 1) {
        DrawRectangleRounded(row, 0.16f, 4, (Color){255, 255, 255, 3});
      }

      DrawCircle((int)row.x + 8, iy + 11, 2.5f, COLOR_GREEN);

      Rectangle xb = {row.x + row.width - 22, (float)(iy + 3), 18.0f, 16.0f};
      int over_x = CheckCollisionPointRec(GetMousePosition(), xb);

      int ip_x = (int)row.x + 17;
      DrawTextC(g_mon_ips[i], ip_x, iy + 6, 9, COLOR_TEXT);

      const char *mm = mon_list_mac_of(g_mon_ips[i]);
      if (mm && mm[0]) {
        int mac_x = ip_x + ui_text_w(g_mon_ips[i], 9) + 10;
        int mac_max = (int)xb.x - 6 - mac_x;
        if (mac_max > 40)
          ui_clip_text(mac_x, iy + 7, 7, COLOR_TEXT_DIM, mac_max, mm);
      }

      if (ui_action_btn(xb, "X", COLOR_RED, 1, 7)) {
        mon_list_remove_at(i);
        break;
      }
      if (hov && !over_x && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        strncpy(g_selected_device_ip, g_mon_ips[i], MAX_IP_LEN - 1);
        g_selected_device_ip[MAX_IP_LEN - 1] = '\0';
        g_scroll_device_detail = 0;
        g_selected_packet_num = -1;
        break;
      }
    }
    EndScissorMode();
    if (max_scroll > 0)
      draw_custom_scrollbar((float)(rx + rw - 7), (float)list_top, 5.0f,
                            (float)list_h, content_h, &g_scroll_mon_list);
  }

  const char *foot = mon_list_active()
                         ? "Kapsam aktif: paket izleme ve IDS bu IP'lerle sınırlı."
                         : "Kapsam pasif: izleme için en az bir cihaz ekleyin.";
  ui_clip_text(cx, ry + rh - 14, 7, COLOR_TEXT_DIM, cw, foot);
}

/* ========== Orta-Sag Kart: Engellenen Cihazlar (ARP Black-Hole) ========== */
static void draw_blocked_list_panel(int x, int y, int w, int h, int blk_eng) {
  int blk_n = g_arp_block.count;
  Color bdr = blk_n > 0 ? ui_alpha(COLOR_RED, 130)
                        : ui_alpha(COLOR_BORDER, 130);
  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                   COLOR_SURFACE, bdr);

  int cx = x + 10;
  int cw = w - 20;

  /* Motor durumu */
  int mot_left = x + w - 10;
  {
    const char *mst = blk_eng ? "MOTOR AKTİF" : "MOTOR YOK";
    Color msc = blk_eng ? COLOR_GREEN : COLOR_RED;
    int mw = ui_text_w(mst, 7);
    int mx = x + w - 10 - mw;
    mot_left = mx - 14;
    draw_led((float)(mx - 7), (float)(y + 13), 2.5f, msc, 0);
    DrawTextC(mst, mx, y + 10, 7, msc);
  }

  DrawRectangle(cx, y + 10, 3, 9, COLOR_RED);
  int title_max = mot_left - (cx + 9) - 4;
  ui_clip_text(cx + 9, y + 9, 9, blk_n > 0 ? COLOR_RED : COLOR_TEXT,
               title_max > 40 ? title_max : 40, "ENGELLENEN CİHAZLAR");
  if (blk_n > 0) {
    char cnt[24];
    snprintf(cnt, sizeof(cnt), "%d", blk_n);
    int bx = cx + 9 + ui_text_w("ENGELLENEN CİHAZLAR", 9) + 6;
    if (bx + ui_text_w(cnt, 7) + 12 < mot_left)
      ui_pill_badge(bx, y + 7, cnt, 7, COLOR_RED);
  }

  DrawRectangle(x + 6, y + 29, w - 12, 1, ui_alpha(COLOR_BORDER, 90));

  int blist_top = y + 34;
  int blist_h   = h - 52;
  if (blist_h < 24) blist_h = 24;

  if (blk_n == 0) {
    ui_clip_text(
        cx, blist_top + 4, 8,
        blk_eng ? COLOR_TEXT_DIM : ui_alpha(COLOR_RED, 180), cw,
        blk_eng ? "Engelli cihaz yok — sol listeden KES ile ağdan kesin."
                : "ARP motoru kapalı (root / cap_net_raw gerekli).");
  } else {
    int row_h = 28;
    float content_h = (float)(blk_n * row_h);
    float max_blk = content_h - (float)blist_h;
    if (max_blk < 0) max_blk = 0;
    if (g_scroll_blk > max_blk) g_scroll_blk = max_blk;
    if (g_scroll_blk < 0) g_scroll_blk = 0;

    Rectangle area = {(float)x, (float)blist_top, (float)w, (float)blist_h};
    if (CheckCollisionPointRec(GetMousePosition(), area) && max_blk > 0) {
      g_scroll_blk -= GetMouseWheelMove() * 26.0f;
      if (g_scroll_blk < 0) g_scroll_blk = 0;
      if (g_scroll_blk > max_blk) g_scroll_blk = max_blk;
    }

    BeginScissorModeScaled(x + 4, blist_top,
                           max_blk > 0 ? (w - 12) : (w - 8), blist_h);
    for (int i = 0; i < blk_n; i++) {
      ArpBlockEntry *be = &g_arp_block.entries[i];
      int by = blist_top + i * row_h - (int)g_scroll_blk;
      if (by + row_h < blist_top || by > blist_top + blist_h) continue;

      int row_w = w - (max_blk > 0 ? 18 : 12);
      Rectangle brow = {(float)(x + 6), (float)by, (float)row_w,
                        (float)(row_h - 2)};
      int bhov = CheckCollisionPointRec(GetMousePosition(), brow);
      if (bhov)
        DrawRectangleRounded(brow, 0.14f, 4, ui_alpha(COLOR_RED, 22));
      else if (i & 1)
        DrawRectangleRounded(brow, 0.14f, 4, (Color){255, 255, 255, 3});

      DrawCircle((int)brow.x + 8, by + 13, 2.5f, COLOR_RED);

      Rectangle rbtn = {brow.x + brow.width - 56, (float)(by + 4), 52.0f, 18.0f};
      int text_max = (int)rbtn.x - 6 - ((int)brow.x + 17);
      ui_clip_text((int)brow.x + 17, by + 3, 9, COLOR_RED, text_max, be->ip);

      char meta[96];
      snprintf(meta, sizeof(meta), "%s  ·  %s",
               be->mac[0] ? be->mac : "--:--:--:--:--:--",
               be->blocked_at[0] ? be->blocked_at : "--:--:--");
      ui_clip_text((int)brow.x + 17, by + 15, 7, COLOR_TEXT_DIM, text_max,
                   meta);

      if (ui_action_btn(rbtn, "GERİ AL", COLOR_GREEN, 1, 7)) {
        arp_block_set(be->ip, be->mac, 0);
        arp_block_get_snapshot(&g_arp_block);
        break;
      }
    }
    EndScissorMode();
    if (max_blk > 0)
      draw_custom_scrollbar((float)(x + w - 7), (float)blist_top, 5.0f,
                            (float)blist_h, content_h, &g_scroll_blk);
  }

  ui_clip_text(cx, y + h - 14, 7, COLOR_TEXT_DIM, cw,
               "ARP black-hole ile seçili cihazın ağ erişimi kesilir.");
}

/* ========== Ana Dashboard Paneli (2-Bolgeli Sonar/Audit Mimarisi) ========== */
void draw_panel_dashboard(int W, int H) {
  int y0      = GUI_CONTENT_Y;
  int pad     = 12;
  int gap     = 10;
  int total_h = H - y0 - pad;
  if (total_h < 200) total_h = 200;

  int blk_eng = arp_block_engine_ok();

  /* 1) Sol Bolge: Agdaki Cihazlar (SONAR sol paneliyle ayni genislik/ritim) */
  int left_w = (W < 1020) ? 320 : 384;
  draw_dash_devices_panel(pad, y0, left_w, total_h, blk_eng);

  /* 2) Sag Bolge: Telemetri + Izleme/Engel + Detay/Canli Log */
  int rx = pad + left_w + gap;
  int rw = W - rx - pad;
  if (rw < 300) rw = 300;

  /* 2a) Ust telemetri seridi: 3 kompakt kart (CIHAZ / AG GECIDI / BU CIHAZ) */
  int top_h = 54;
  int card_gap = 8;
  int cw = (rw - card_gap * 2) / 3;
  char buf[64], sub[128];

  snprintf(buf, sizeof(buf), "%d", g_scan.total);
  snprintf(sub, sizeof(sub), "Ağ: %s",
           g_scan.network_range[0] ? g_scan.network_range : "...");
  draw_stat_card((Rectangle){(float)rx, (float)y0, (float)cw, (float)top_h},
                 "CİHAZ", buf, COLOR_ACCENT, sub);

  snprintf(buf, sizeof(buf), "%s",
           g_scan.gateway_ip[0] ? g_scan.gateway_ip : "...");
  snprintf(sub, sizeof(sub), "MAC: %s",
           g_scan.gateway_mac[0] ? g_scan.gateway_mac : "-");
  draw_stat_card(
      (Rectangle){(float)(rx + cw + card_gap), (float)y0, (float)cw, (float)top_h},
      "AĞ GEÇİDİ", buf, COLOR_ACCENT2, sub);

  snprintf(buf, sizeof(buf), "%s",
           g_scan.local_ip[0] ? g_scan.local_ip : "...");
  snprintf(sub, sizeof(sub), "%s",
           g_scan.local_iface[0] ? g_scan.local_iface : "arayüz yok");
  int c3x = rx + (cw + card_gap) * 2;
  draw_stat_card(
      (Rectangle){(float)c3x, (float)y0, (float)(rx + rw - c3x), (float)top_h},
      "BU CİHAZ", buf, COLOR_GREEN, sub);

  /* 2b) Orta satir: yan yana Izleme Listesi ve Engellenen Cihazlar */
  int mid_y = y0 + top_h + gap;
  int mid_h = (total_h - top_h - gap * 2) * 39 / 100;
  if (mid_h < 164) mid_h = 164;
  if (mid_h > 220) mid_h = 220;
  int half_w = (rw - gap) / 2;

  draw_mon_list_panel(rx, mid_y, half_w, mid_h);
  draw_blocked_list_panel(rx + half_w + gap, mid_y, rw - half_w - gap, mid_h,
                          blk_eng);

  /* 2c) Alt bolge: cihaz seciliyse kompakt Cihaz Detayi + altta Tarama Kayitlari;
   * secili degilse Tarama Kayitlari tam yukseklik. */
  int bot_y = mid_y + mid_h + gap;
  int bot_h = (y0 + total_h) - bot_y;
  if (bot_h < 80) bot_h = 80;

  if (g_selected_device_ip[0]) {
    int det_h = 132;
    if (bot_h - det_h - gap < 90) det_h = bot_h / 2;
    if (det_h < 100) det_h = 100;
    draw_right_panel_device(rx, bot_y, rw, det_h);
    int log_y = bot_y + det_h + gap;
    int log_h = (bot_y + bot_h) - log_y;
    if (log_h >= 64) draw_right_panel_logs(rx, log_y, rw, log_h);
  } else {
    draw_right_panel_logs(rx, bot_y, rw, bot_h);
  }
}

/* --- Trafik yakalama yardimcilari (per-device capture) --- */
void capture_stop_all(void) {
  if (arp_spoof_is_running()) arp_spoof_stop();
  full_monitor_stop();
  full_monitor_pcap_record_stop();
  /* DURDURMA PAKETLERI SILMEZ: kullanici trafigi durdurup geriye donuk
     inceleme yapabilsin. Buffer'lar Temizle butonu ile ayrıca silinir. */
  g_capture_active_ip[0] = '\0';
  g_capture_all = 0;
  g_capture_iface[0] = '\0';
  /* SIPHON akis kilidi pasif duruma doner, listeye yansir */
  g_nm_flow_paused = 0;
  g_nm_flow_dirty = 1;
}

/* Tum ag izleme: full_monitor + gateway ARP spoof (tum cihazlar) */
void capture_start_all(void) {
  /* BOS liste = izleme kapsami yok: tum agi izlemeye CALISMA. Kullanici
   * once 'TUMUNU EKLE' / IZLE ile cihazlari listeye almalidir. */
  if (g_mon_count == 0) {
    mon_notice_set("İzleme listesi boş: önce cihaz ekleyin (TÜMÜNÜ EKLE)");
    return;
  }
  capture_stop_all();
  full_monitor_clear();
  g_capture_all = 1;
  /* Paket yakalama, trafigin ve ARP spoof'un actigi arayuzde olmali
     (enp6s0); aksi halde otomatik secim wlan0'a takilir ve hic paket
     gorunmez. */
  strncpy(g_capture_iface, g_scan.local_iface, MAX_IFACE_LEN - 1);
  full_monitor_start(g_scan.local_iface[0] ? g_scan.local_iface : NULL);
  arp_spoof_sync_partners(NULL, 0, NULL, NULL, NULL);
  arp_spoof_set_full_mitm(0);
  if (g_scan.gateway_ip[0] && g_scan.local_iface[0]) {
    arp_spoof_start_all(g_scan.gateway_ip, g_scan.local_iface);
  }
}

void capture_start_for(const char *ip) {
  /* Once varsa eskisini durdur */
  capture_stop_all();

  /* NOT: buffer temizlenmez. Cihaz listesinde tiklama/yeniden secim
   * sirasinda liste bosalmasin; gecmis gercek paketler korunur ve
   * gorunum hedef filtresiyle cizilir. Tam silme yalnizca "Temizle"
   * butonu ile yapilir. */

  /* Hedef IP'yi kaydet */
  strncpy(g_capture_active_ip, ip, MAX_IP_LEN - 1);

  /* pcap'i baslat — spoof/trafik arayuzuyle ayni NIC (default route) */
  strncpy(g_capture_iface, g_scan.local_iface, MAX_IFACE_LEN - 1);
  full_monitor_start(g_scan.local_iface[0] ? g_scan.local_iface : NULL);

  /* Yerel cihaz degilse ARP spoof baslat.
   * TAM MITM: hedefin LAN'daki diger TUM cihazlarla olan trafigi de
   * bizden gecsin (hedef <-> partner 2 yonlu zehirleme). Boylece hedef
   * TV'ye, laptop'a vs. ne gonderiyorsa paketleri gorunur olur. */
  int is_local = (strcmp(ip, g_scan.local_ip) == 0);
  if (!is_local && g_scan.gateway_ip[0] && g_scan.local_iface[0]) {
    arp_spoof_sync_partners(g_scan.devices, g_scan.device_count,
                            ip, g_scan.local_ip, g_scan.gateway_ip);
    arp_spoof_set_full_mitm(1);
    arp_spoof_start(ip, g_scan.gateway_ip, g_scan.local_iface);
  } else {
    arp_spoof_sync_partners(NULL, 0, NULL, NULL, NULL);
    arp_spoof_set_full_mitm(0);
  }
}

/* Alt sag panel: Tarama kayitlari (SENTINEL AUDIT CANLI LOG ile birebir dil) */
static void draw_right_panel_logs(int rx, int ry, int rw, int rh) {
  DrawRoundedPanel((Rectangle){(float)rx, (float)ry, (float)rw, (float)rh},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  char sc[32];
  snprintf(sc, sizeof(sc), "Oturum #%d", g_scan.scan_count);
  int sc_x = rx + rw - ui_text_w(sc, 7) - 12;
  DrawTextC(sc, sc_x, ry + 10, 7, COLOR_TEXT_DIM);

  int cx = rx + 10;
  DrawRectangle(cx, ry + 10, 3, 9, COLOR_ACCENT2);
  DrawTextC("TARAMA KAYITLARI", cx + 9, ry + 9, 9, COLOR_TEXT);
  int sub_x = cx + 9 + ui_text_w("TARAMA KAYITLARI", 9) + 12;
  int sub_max = sc_x - 10 - sub_x;
  if (sub_max > 40)
    ui_clip_text(sub_x, ry + 10, 7, COLOR_TEXT_DIM, sub_max,
                 "scanner.log  ·  en yeni üstte");

  Rectangle lr = {(float)(rx + 10), (float)(ry + 26), (float)(rw - 20),
                  (float)(rh - 34)};
  if (lr.height < 24.0f) return;

  DrawRectangleRounded(lr, 0.025f, 4, COLOR_TERMINAL_BG);
  DrawRectangleRoundedLinesEx(lr, 0.025f, 4, 1.0f, ui_alpha(COLOR_BORDER, 90));

  int line_h = 13;
  int total = g_scanlog.count;
  float content_h = (float)(total * line_h + 8);
  float max_sc = content_h - lr.height;
  if (max_sc < 0) max_sc = 0;
  if (g_scroll_scanlog > max_sc) g_scroll_scanlog = max_sc;
  if (g_scroll_scanlog < 0) g_scroll_scanlog = 0;

  if (CheckCollisionPointRec(GetMousePosition(), lr) && max_sc > 0) {
    g_scroll_scanlog -= GetMouseWheelMove() * 32.0f;
    if (g_scroll_scanlog < 0) g_scroll_scanlog = 0;
    if (g_scroll_scanlog > max_sc) g_scroll_scanlog = max_sc;
  }

  BeginScissorModeScaled((int)lr.x + 2, (int)lr.y + 2, (int)lr.width - 10,
                         (int)lr.height - 4);
  if (total == 0) {
    DrawTextC("Otonom ağ taraması bekleniyor...", (int)lr.x + 8, (int)lr.y + 8,
              8, COLOR_TEXT_DIM);
  } else {
    int maxw = (int)lr.width - 18;
    for (int i = 0; i < total; i++) {
      int ly = (int)lr.y + 5 + i * line_h - (int)g_scroll_scanlog;
      if (ly + line_h < (int)lr.y || ly > (int)(lr.y + lr.height)) continue;
      /* En yeni kayit en ustte */
      int rev = total - 1 - i;
      int idx =
          (g_scanlog.write_idx - total + rev + MAX_SCAN_LOG_LINES * 2) %
          MAX_SCAN_LOG_LINES;
      if (idx < 0 || idx >= MAX_SCAN_LOG_LINES) continue;
      const char *ln = g_scanlog.lines[idx];
      Color lc = COLOR_TEXT_SEC;
      if (str_contains(ln, "hata") || str_contains(ln, "HATA") ||
          str_contains(ln, "basarisiz"))
        lc = COLOR_RED;
      else if (str_contains(ln, "bulundu") || str_contains(ln, "tamamlandi") ||
               str_contains(ln, "tamam"))
        lc = COLOR_GREEN;
      else if (str_contains(ln, "baslatiliyor") || str_contains(ln, "tarama"))
        lc = COLOR_ACCENT2;

      ui_clip_text((int)lr.x + 8, ly, 8, lc, maxw, ln);
    }
  }
  EndScissorMode();

  if (max_sc > 0)
    draw_custom_scrollbar(lr.x + lr.width - 6, lr.y + 2, 5.0f, lr.height - 4,
                          content_h, &g_scroll_scanlog);
}

/* Alt sag ust kart: Secili cihaz detayi (kompakt 2-sutunlu taktik kart) */
static void draw_right_panel_device(int rx, int ry, int rw, int rh) {
  DrawRoundedPanel((Rectangle){(float)rx, (float)ry, (float)rw, (float)rh},
                   COLOR_SURFACE, ui_alpha(COLOR_ACCENT, 115));

  int cx = rx + 10;
  int cw = rw - 20;

  Rectangle xbtn = {(float)(rx + rw - 28), (float)(ry + 6), 18.0f, 18.0f};
  if (ui_action_btn(xbtn, "X", COLOR_RED, 1, 8)) {
    g_selected_device_ip[0] = '\0';
    return;
  }

  /* Baslik + secili IP + rozetler */
  DrawRectangle(cx, ry + 10, 3, 9, COLOR_ACCENT);
  DrawTextC("CİHAZ DETAYI", cx + 9, ry + 9, 9, COLOR_TEXT);
  int bx = cx + 9 + ui_text_w("CİHAZ DETAYI", 9) + 10;
  int ip_lim = (int)xbtn.x - 10 - bx;
  if (ip_lim > 40) {
    ui_clip_text(bx, ry + 8, 10, COLOR_ACCENT2, ip_lim, g_selected_device_ip);
    int ipw = ui_text_w(g_selected_device_ip, 10);
    if (ipw > ip_lim) ipw = ip_lim;
    bx += ipw + 10;
  }

  /* Cihaz bilgilerini bul */
  Device *dev = NULL;
  for (int i = 0; i < g_scan.device_count; i++) {
    if (strcmp(g_scan.devices[i].ip, g_selected_device_ip) == 0) {
      dev = &g_scan.devices[i];
      break;
    }
  }

  int is_gw    = dev && (strcmp(dev->ip, g_scan.gateway_ip) == 0);
  int is_local = dev && (strcmp(dev->ip, g_scan.local_ip) == 0);
  int mon_in   = dev && mon_list_has(dev->ip);
  int blk_act  = dev && arp_block_is_blocked(dev->ip);

  if (dev) {
    int badge_lim = (int)xbtn.x - 8;
    const char *role = is_gw ? "AĞ GEÇİDİ"
                             : (is_local ? "BU CİHAZ" : "AĞ İSTEMCİSİ");
    Color rolec = is_gw ? COLOR_ACCENT2 : (is_local ? COLOR_GREEN : COLOR_TEXT_SEC);
    if (bx + ui_text_w(role, 7) + 12 <= badge_lim)
      bx += ui_pill_badge(bx, ry + 7, role, 7, rolec) + 5;
    if (mon_in && bx + ui_text_w("İZLENİYOR", 7) + 12 <= badge_lim)
      bx += ui_pill_badge(bx, ry + 7, "İZLENİYOR", 7, COLOR_GREEN) + 5;
    if (blk_act && bx + ui_text_w("AĞDAN KESİLDİ", 7) + 12 <= badge_lim)
      ui_pill_badge(bx, ry + 7, "AĞDAN KESİLDİ", 7, COLOR_RED);
  }

  DrawRectangle(rx + 6, ry + 28, rw - 12, 1, ui_alpha(COLOR_BORDER, 90));

  if (!dev) {
    DrawTextC("Cihaz bilgisi bulunamadı.", cx, ry + 38, 9, COLOR_TEXT_DIM);
    return;
  }

  /* 2-sutunlu kompakt ozellik izgarasi */
  char last_seen[32] = "-";
  if (dev->last_seen > 0) {
    struct tm tmv;
    time_t lt = dev->last_seen;
    localtime_r(&lt, &tmv);
    strftime(last_seen, sizeof(last_seen), "%H:%M:%S", &tmv);
  }

  int col_gap = 16;
  int col_w   = (cw - col_gap) / 2;
  int c1x     = cx;
  int c2x     = cx + col_w + col_gap;
  int lbl_w   = 74;
  int gy      = ry + 35;

  struct {
    const char *l1; const char *v1; Color c1;
    const char *l2; const char *v2; Color c2;
  } grid[3] = {
    { "IP ADRESİ",   dev->ip[0] ? dev->ip : "-", COLOR_TEXT,
      "HOSTNAME",    dev->hostname[0] ? dev->hostname : "-",
      dev->hostname[0] ? COLOR_TEXT : COLOR_TEXT_DIM },
    { "MAC ADRESİ",  dev->mac[0] ? dev->mac : "-", COLOR_TEXT_SEC,
      "ÜRETİCİ",     dev->vendor[0] ? dev->vendor : "-",
      dev->vendor[0] ? COLOR_SOFT_ORANGE : COLOR_TEXT_DIM },
    { "SON GÖRÜLME", last_seen, COLOR_GREEN,
      "KAPSAM",      mon_in ? "İzleme listesinde" : "Kapsam dışı",
      mon_in ? COLOR_GREEN : COLOR_TEXT_DIM },
  };

  int row_step = (rh < 118) ? 14 : 17;
  for (int i = 0; i < 3; i++) {
    int yrow = gy + i * row_step;
    DrawTextC(grid[i].l1, c1x, yrow + 1, 7, COLOR_TEXT_DIM);
    ui_clip_text(c1x + lbl_w, yrow, 9, grid[i].c1, col_w - lbl_w, grid[i].v1);

    DrawTextC(grid[i].l2, c2x, yrow + 1, 7, COLOR_TEXT_DIM);
    ui_clip_text(c2x + lbl_w, yrow, 9, grid[i].c2, col_w - lbl_w, grid[i].v2);
  }

  /* Alt aksiyon seridi */
  int div_y = ry + rh - 34;
  DrawRectangle(rx + 6, div_y, rw - 12, 1, ui_alpha(COLOR_BORDER, 80));

  int ay = div_y + 6;
  const char *mlab = mon_in ? "LİSTEDEN ÇIKAR" : "İZLEME LİSTESİNE EKLE";
  int mw = ui_text_w(mlab, 8) + 24;
  if (mw < 130) mw = 130;
  Rectangle monb = {(float)cx, (float)ay, (float)mw, 22.0f};
  if (ui_action_btn(monb, mlab, mon_in ? COLOR_RED : COLOR_GREEN, 1, 8)) {
    mon_list_toggle(dev->ip);
  }

  int blk_off = !g_arp_block.engine_ok || is_gw || is_local;
  const char *alab = blk_act ? "AĞI GERİ VER" : "AĞDAN KES";
  int aw = ui_text_w(alab, 8) + 24;
  if (aw < 96) aw = 96;
  Rectangle abtn = {monb.x + monb.width + 8.0f, (float)ay, (float)aw, 22.0f};
  if (ui_action_btn(abtn, alab, blk_act ? COLOR_ACCENT2 : COLOR_RED, !blk_off,
                    8)) {
    arp_block_set(dev->ip, dev->mac, blk_act ? 0 : 1);
    arp_block_get_snapshot(&g_arp_block);
  }

  int dw = ui_text_w("DOSSIER 360°", 8) + 20;
  Rectangle dbtn = {abtn.x + abtn.width + 8.0f, (float)ay, (float)dw, 22.0f};
  if (ui_action_btn(dbtn, "DOSSIER 360°", COLOR_ACCENT2, 1, 8)) {
    gui_dossier_focus_ip(dev->ip);
  }

  const char *hint;
  if (is_gw || is_local)
    hint = "Ağ geçidi ve bu cihaz engellenemez.";
  else if (!g_arp_block.engine_ok)
    hint = "ARP motoru kapalı (root / cap_net_raw gerekli).";
  else if (blk_act)
    hint = "Cihaz ARP black-hole ile ağdan kesildi.";
  else if (mon_in)
    hint = "Paket izleme, ARP spoof ve IDS uyarıları açık.";
  else
    hint = "İzleme veya ağdan kesme için aksiyon seçin.";

  int hx = (int)(dbtn.x + dbtn.width) + 12;
  int hmax = (rx + rw - 10) - hx;
  if (hmax > 80) ui_clip_text(hx, ay + 7, 7, COLOR_TEXT_DIM, hmax, hint);
}
