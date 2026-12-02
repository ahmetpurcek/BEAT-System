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

/* ===== Dosya ici prototipler ===== */
static const char *mon_list_mac_of(const char *ip);
static void draw_mon_list_panel(int rx, int ry, int rw, int rh);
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
  const char *labels[] = {"DASHBOARD", "WARDEN", "SIPHON",
                            "SONAR", "ARBITER", "SENTINEL"};
  int font_sz = (W < 960) ? 10 : 11;
  float tab_sp = 1.0f;
  int tab_gap = (W < 1060) ? 14 : 22;
  int tws[TAB_COUNT];
  int total_tabs_w = 0;
  for (int i = 0; i < (int)TAB_COUNT; i++) {
    tws[i] = ui_text_w_sp(labels[i], font_sz, tab_sp);
    total_tabs_w += tws[i];
    if (i + 1 < (int)TAB_COUNT) total_tabs_w += tab_gap;
  }

  int tx = (W - total_tabs_w) / 2;
  if (tx + total_tabs_w > fixed_right_bound)
    tx = fixed_right_bound - total_tabs_w;
  if (tx < left_end)
    tx = left_end;

  int ty = (H - font_sz) / 2;
  for (int i = 0; i < (int)TAB_COUNT; i++) {
    int tw = tws[i];
    Rectangle hit = {(float)(tx - 6), 5.0f, (float)(tw + 12), (float)(H - 10)};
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

/* ========== Stat Card ========== */
void draw_stat_card(Rectangle r, const char *label, const char *value,
                           Color valColor, const char *sub) {
  DrawRoundedPanel(r, COLOR_SURFACE, ui_alpha(COLOR_BORDER, 140));

  /* Sol vurgu cizgisi */
  DrawRectangle(r.x + 1, r.y + 8, 2, r.height - 16, ui_alpha(valColor, 90));

  /* Ustte mini etiket + renk noktasi */
  DrawCircle(r.x + 14, r.y + 13, 2.5f, valColor);
  DrawTextC(label, r.x + 22, r.y + 7, 9, COLOR_TEXT_SEC);

  DrawTextC(value, r.x + 13, r.y + 24, 20, valColor);
  if (sub && sub[0]) {
    char s[96];
    strncpy(s, sub, sizeof(s) - 1);
    s[sizeof(s) - 1] = '\0';
    int sw = ui_text_w(s, 10);
    while (sw > r.width - 22 && strlen(s) > 1) {
      size_t n = strlen(s) - 1;
      s[n] = '\0';
      while (n > 0 && (((unsigned char)s[n - 1]) & 0xC0) == 0x80)
        s[--n] = '\0';
      sw = ui_text_w(s, 10);
    }
    DrawTextC(s, r.x + 13, r.y + 46, 10, COLOR_TEXT_SEC);
  }
}

/* Engellenen cihaz listesini motor snapshot'u ile tazele */
void blocklist_refresh(void) { arp_block_get_snapshot(&g_arp_block); }

/* Izleme listesi paneli: kapsam altindaki IP'ler + kaldir butonu.
 * Satira tiklamak ilgili cihazin detayini acar (detay paneli aynen
 * genislikte kalir). */
static const char *mon_list_mac_of(const char *ip) {
  for (int i = 0; i < g_scan.device_count; i++)
    if (strcmp(g_scan.devices[i].ip, ip) == 0) return g_scan.devices[i].mac;
  return NULL;
}

static void draw_mon_list_panel(int rx, int ry, int rw, int rh) {
  DrawRoundedPanel((Rectangle){rx, ry, rw, rh}, COLOR_PANEL,
                   ui_alpha(COLOR_BORDER, 140));
  draw_panel_title(rx + 10, ry + 10, "İZLEME LİSTESİ", 12, COLOR_GREEN);
  DrawTextC(mon_list_active() ? "Paket izleme bu IP'lerle sınırlı"
                              : "Boş: izleme kapalı - cihaz ekleyin",
            rx + 10, ry + 24, 8, COLOR_TEXT_DIM);
  /* Tum cihazlari listeye ekle / listeyi bosalt */
  int abw = (rw - 20 - 6) / 2;
  Rectangle mab = {rx + 10, ry + 34, abw, 22};
  Rectangle mcb = {rx + 16 + abw, ry + 34, abw, 22};
  int mah = CheckCollisionPointRec(GetMousePosition(), mab);
  DrawRectangleRounded(mab, 0.3f, 6, ui_alpha(COLOR_ACCENT, mah ? 100 : 55));
  DrawRectangleRoundedLinesEx(mab, 0.3f, 6, 1.0f, ui_alpha(COLOR_ACCENT, 190));
  DrawTextC("TÜMÜNÜ EKLE", mab.x + (abw - ui_text_w("TÜMÜNÜ EKLE", 9)) / 2,
            ry + 41, 9, COLOR_TEXT);
  if (mah && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
    for (int i = 0; i < g_scan.device_count; i++) {
      const char *dip = g_scan.devices[i].ip;
      if (!dip[0] || mon_list_has(dip)) continue;
      if (mon_list_toggle(dip) < 0) break; /* liste dolu */
    }
  }
  int mch = CheckCollisionPointRec(GetMousePosition(), mcb);
  Color mcc = (g_mon_count > 0) ? COLOR_RED : COLOR_TEXT_DIM;
  DrawRectangleRounded(mcb, 0.3f, 6, ui_alpha(mcc, mch ? 70 : 16));
  DrawRectangleRoundedLinesEx(mcb, 0.3f, 6, 1.0f, ui_alpha(mcc, mch ? 220 : 50));
  DrawTextC("BOŞALT", mcb.x + (abw - ui_text_w("BOŞALT", 9)) / 2, ry + 41, 9,
            g_mon_count > 0 ? COLOR_TEXT : ui_alpha(COLOR_TEXT_DIM, 150));
  if (mch && g_mon_count > 0 && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
    g_mon_count = 0;
    g_scroll_mon_list = 0;
    mon_list_sync_scope();   /* kapsam bosaldi: IDS artik hicbir sey izlemez */
    if (g_capture_all || g_capture_active_ip[0]) capture_stop_all();
  }

  DrawRectangle(rx + 6, ry + 60, rw - 12, 1, ui_alpha(COLOR_BORDER, 110));

  int item_h = 36;
  int list_top = ry + 66;
  int list_h = rh - 80;
  float max_scroll = g_mon_count * item_h - list_h;
  if (max_scroll < 0) max_scroll = 0;
  if (g_scroll_mon_list > max_scroll) g_scroll_mon_list = max_scroll;

  Rectangle area = {rx, list_top, rw - 10, list_h};
  if (CheckCollisionPointRec(GetMousePosition(), area)) {
    g_scroll_mon_list -= GetMouseWheelMove() * 30;
    if (g_scroll_mon_list < 0) g_scroll_mon_list = 0;
    if (g_scroll_mon_list > max_scroll) g_scroll_mon_list = max_scroll;
  }

  if (g_mon_count == 0) {
    DrawTextC("Liste boş. 'TÜMÜNÜ EKLE' ile hepsini ekleyin.", rx + 10,
              list_top + 8, 9, COLOR_TEXT_DIM);
    DrawTextC("Boş liste = izleme kapalı (otomatik izleme yok).", rx + 10,
              list_top + 26, 8, ui_alpha(COLOR_TEXT_DIM, 150));
    DrawTextC("İzleme yalnızca listedeki IP'lere uygulanır.",
              rx + 10, ry + rh - 14, 7, ui_alpha(COLOR_TEXT_DIM, 160));
    return;
  }

  BeginScissorModeScaled(area.x, area.y, area.width, area.height);
  for (int i = 0; i < g_mon_count; i++) {
    int iy = list_top + i * item_h - (int)g_scroll_mon_list;
    if (iy + item_h < list_top || iy > list_top + list_h) continue;
    Rectangle row = {rx + 8, iy, rw - 30, item_h - 3};
    int hov = CheckCollisionPointRec(GetMousePosition(), row);
    int selected = (strcmp(g_mon_ips[i], g_selected_device_ip) == 0);
    if (selected)
      DrawRectangleRounded(row, 0.12f, 6, COLOR_SELECTED);
    else if (hov)
      DrawRectangleRounded(row, 0.12f, 6, COLOR_PANEL_HOVER);
    if (selected)
      DrawRectangle(row.x, row.y + 5, 3, row.height - 10, COLOR_GREEN);
    DrawTextC(g_mon_ips[i], row.x + 12, iy + 4, 12, COLOR_TEXT);
    const char *mm = mon_list_mac_of(g_mon_ips[i]);
    DrawTextC(mm ? mm : "--:--:--:--:--:--", row.x + 12, iy + 21, 8,
              COLOR_TEXT_DIM);
    /* Kaldir (X): satiri secmeden listeden cikarir */
    Rectangle xb = {row.x + row.width - 26, iy + 8, 24, 20};
    int xhov = CheckCollisionPointRec(GetMousePosition(), xb);
    DrawRectangleRounded(xb, 0.3f, 4,
                         xhov ? ui_alpha(COLOR_RED, 70)
                              : ui_alpha(COLOR_RED, 16));
    DrawRectangleRoundedLinesEx(xb, 0.3f, 4, 1.0f,
                                xhov ? ui_alpha(COLOR_RED, 220)
                                     : ui_alpha(COLOR_RED, 50));
    DrawTextC("X", xb.x + (24 - ui_text_w("X", 10)) / 2, iy + 11, 10,
              xhov ? COLOR_RED : ui_alpha(COLOR_RED, 150));
    if (xhov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      mon_list_remove_at(i);
      break;
    }
    if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      strncpy(g_selected_device_ip, g_mon_ips[i], MAX_IP_LEN - 1);
      g_scroll_device_detail = 0;
      g_selected_packet_num = -1;
      break;
    }
  }
  EndScissorMode();
  draw_custom_scrollbar(area.x + area.width - 6, list_top, 8, list_h,
                        g_mon_count * item_h, &g_scroll_mon_list);

  DrawTextC("İzleme yalnızca listedeki IP'lere uygulanır.",
            rx + 10, ry + rh - 14, 7, ui_alpha(COLOR_TEXT_DIM, 160));
}

void draw_panel_dashboard(int W, int H) {
  int y0 = GUI_CONTENT_Y;
  char buf[64], sub[128];

  /* Ust istatistik karti: Cihaz / Gateway / Bu Cihaz */
  int cw = (W - 32) / 3;
  snprintf(buf, sizeof(buf), "%d", g_scan.total);
  snprintf(sub, sizeof(sub), "Ağ: %s",
           g_scan.network_range[0] ? g_scan.network_range : "...");
  draw_stat_card((Rectangle){12, y0, cw, 62}, "CİHAZ", buf, COLOR_ACCENT,
                 sub);

  snprintf(buf, sizeof(buf), "%s",
           g_scan.gateway_ip[0] ? g_scan.gateway_ip : "...");
  snprintf(sub, sizeof(sub), "MAC: %s",
           g_scan.gateway_mac[0] ? g_scan.gateway_mac : "-");
  draw_stat_card((Rectangle){12 + cw + 4, y0, cw, 62}, "AĞ GEÇİDİ", buf,
                 COLOR_GREEN, sub);

  snprintf(buf, sizeof(buf), "%s",
           g_scan.local_ip[0] ? g_scan.local_ip : "...");
  snprintf(sub, sizeof(sub), "%s",
           g_scan.local_iface[0] ? g_scan.local_iface : "arayüz yok");
  draw_stat_card((Rectangle){12 + (cw + 4) * 2, y0, cw, 62}, "BU CİHAZ", buf,
                 COLOR_CYAN, sub);

  /* Sol: Cihaz listesi | Sag: Detay veya Log */
  int list_w = 350;
  int mon_w = 300; /* Izleme Listesi paneli genisligi */
  int list_y = y0 + 70;
  int list_h = H - list_y - 8;

  /* Sol panel */
  DrawRoundedPanel((Rectangle){12, list_y, list_w, list_h}, COLOR_PANEL,
                   ui_alpha(COLOR_BORDER, 140));
  draw_panel_title(24, list_y + 10, "AĞDAKİ CİHAZLAR", 12, COLOR_ACCENT);
  DrawTextC("Yenileme: otonom", 24, list_y + 24, 8, COLOR_TEXT_DIM);

  /* Tarama badge */
  {
    int bx = 12 + list_w - 74;
    DrawRectangleRounded((Rectangle){(float)bx, (float)(list_y + 7), 62, 16},
                         0.5f, 4,
                         g_scan.is_scanning
                             ? ui_alpha(COLOR_AMBER, 30)
                             : ui_alpha(COLOR_GREEN, 22));
    DrawTextC(g_scan.is_scanning ? "TARANIYOR" : "HAZIR", bx + 9,
              list_y + 10, 8,
              g_scan.is_scanning ? COLOR_AMBER : COLOR_GREEN);
    DrawCircle(bx + 5, list_y + 15, 3,
               g_scan.is_scanning ? COLOR_AMBER : COLOR_GREEN);
  }

  /* Orta kolon geometrisi: ustte Izleme Listesi, altta Engellenen Cihazlar.
   * Kamera listesi Dashboard'dan kalkti (SENTINEL sekmesinde yasiyor). */
  int rx = 12 + list_w + 8;
  int ry = list_y;
  int rh = list_h;
  int mon_h = rh / 2 - 4;

  /* Engellenen cihazlar (Agdan Kesme / ARP black-hole) paneli — orta kolonun
   * alt yarisini tamamen doldurur; tasma durumunda ic kaydirma kullanilir. */
  int blk_eng = arp_block_engine_ok();
  int blk_n = g_arp_block.count;
  int blk_top = ry + mon_h + 8;
  int blk_x = rx;
  int blk_w = mon_w;
  int blk_h = rh - mon_h - 8;
  int dev_h = list_h - 40 - 6;   /* cihaz listesi artik tam yukseklik */
  if (dev_h < 30) dev_h = 30;

  int item_h = 40;
  int visible_items = (dev_h - 6) / item_h;
  float max_scroll = (g_scan.device_count - visible_items) * item_h;
  if (max_scroll < 0)
    max_scroll = 0;

  Rectangle list_area = {12, list_y + 40, list_w, dev_h};
  if (CheckCollisionPointRec(GetMousePosition(), list_area)) {
    g_scroll_devices -= GetMouseWheelMove() * 30;
    if (g_scroll_devices < 0)
      g_scroll_devices = 0;
    if (g_scroll_devices > max_scroll)
      g_scroll_devices = max_scroll;
  }

  BeginScissorModeScaled(12, list_y + 40, list_w, dev_h);
  for (int i = 0; i < g_scan.device_count; i++) {
    int iy = list_y + 42 + i * item_h - (int)g_scroll_devices;
    if (iy + item_h < list_y + 40 || iy > list_y + 40 + dev_h)
      continue;

    Device *d = &g_scan.devices[i];
    Rectangle item_r = {16, iy, list_w - 24, item_h - 3};
    int is_sel = (strcmp(d->ip, g_selected_device_ip) == 0);
    int hover = CheckCollisionPointRec(GetMousePosition(), item_r);
    int is_gw = (strcmp(d->ip, g_scan.gateway_ip) == 0);
    int is_local = (strcmp(d->ip, g_scan.local_ip) == 0);
    int is_blk = arp_block_is_blocked(d->ip);
    Color tagc = is_gw ? COLOR_AMBER : (is_local ? COLOR_GREEN : COLOR_TEXT_DIM);
    const char *tag =
        is_gw ? "AĞ GEÇİDİ" : (is_local ? "BU CİHAZ" : "CİHAZ");

    /* Zemin: secili / hover / engelli (kirmizi ton) */
    Color bg = is_sel ? COLOR_SELECTED
                      : (hover ? COLOR_PANEL_HOVER : (Color){0, 0, 0, 0});
    if (is_blk)
      bg = ui_mix(bg, COLOR_RED, 0.10f);
    if (is_sel || hover || is_blk)
      DrawRectangleRounded(item_r, 0.12f, 6, bg);
    if (is_sel)
      DrawRectangle(item_r.x, item_r.y + 6, 3, item_r.height - 12,
                    COLOR_ACCENT);

    /* Hizli engelle/geri al butonu sagda; rozet IZLE'in solunda */
    int btn_x = item_r.x + item_r.width - 44;
    Rectangle mbtn = {btn_x - 40, iy + 8, 34, 22};
    int tagw = ui_text_w(tag, 7) + 10;

    /* Uzun IPv6 adresleri rozete carpmasin */
    char ip_fit[MAX_IP_LEN];
    snprintf(ip_fit, sizeof(ip_fit), "%s", d->ip);
    int ip_max_w = (int)(mbtn.x - tagw - 12) - (int)(item_r.x + 14);
    if (ip_max_w > 24 && ui_text_w(ip_fit, 12) > ip_max_w) {
      int dots_w = ui_text_w("...", 12);
      size_t n = strlen(ip_fit);
      while (n > 1 && ui_text_w(ip_fit, 12) + dots_w > ip_max_w)
        ip_fit[--n] = '\0';
      snprintf(ip_fit + n, sizeof(ip_fit) - n, "...");
    }
    DrawTextC(ip_fit, item_r.x + 14, iy + 5, 12, COLOR_TEXT);
    if (is_sel)
      DrawTextC(ip_fit, item_r.x + 15, iy + 6, 12, COLOR_ACCENT);
    if (is_blk)
      DrawTextC(ip_fit, item_r.x + 14, iy + 5, 12, COLOR_RED);
    DrawTextC(d->mac, item_r.x + 14, iy + 21, 8, COLOR_TEXT_DIM);

    /* Izleme listesi ekle/cikar butonu (izin butonunun solunda) */
    int mon_act = mon_list_has(d->ip);
    int mhov = CheckCollisionPointRec(GetMousePosition(), mbtn);
    /* Izlenmiyor: yesil (ekle) — izleniyor: red (listede) — KES/AÇ ile karismaz */
    Color mcol = mon_act ? COLOR_RED_MON : COLOR_GREEN;
    DrawRectangleRounded(mbtn, 0.3f, 6, ui_alpha(mcol, mhov ? 150 : 80));
    DrawRectangleRoundedLinesEx(mbtn, 0.3f, 6, 1.0f, ui_alpha(mcol, 235));
    DrawTextC("İZLE", mbtn.x + (34 - ui_text_w("İZLE", 8)) / 2, iy + 15, 8,
              COLOR_TEXT);
    if (mhov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      mon_list_toggle(d->ip);
      continue;
    }

    DrawRectangleRounded(
        (Rectangle){mbtn.x - tagw - 6, iy + 6, tagw, 12}, 0.5f, 4,
        ui_alpha(tagc, 18));
    DrawTextC(tag, mbtn.x - tagw - 1, iy + 8, 7, tagc);

    int can_toggle = blk_eng && !is_gw && !is_local;
    Rectangle tbtn = {btn_x, iy + 8, 36, 22};
    int bhov = CheckCollisionPointRec(GetMousePosition(), tbtn);
    if (can_toggle) {
      /* KES: kirmizi — AÇ (engeli kaldir): amber; İZLE yesil/cyan */
      Color bcol = is_blk ? COLOR_AMBER : COLOR_RED;
      DrawRectangleRounded(tbtn, 0.3f, 6, ui_alpha(bcol, bhov ? 150 : 80));
      DrawRectangleRoundedLinesEx(tbtn, 0.3f, 6, 1.0f, ui_alpha(bcol, 235));
      DrawTextC(is_blk ? "AÇ" : "KES",
                tbtn.x + (36 - ui_text_w(is_blk ? "AÇ" : "KES", 8)) / 2,
                iy + 15, 8, COLOR_TEXT);
      if (bhov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        /* KES/AC — satir secimini tetikleme */
        arp_block_set(d->ip, d->mac, is_blk ? 0 : 1);
        arp_block_get_snapshot(&g_arp_block);
        continue;
      }
    } else {
      /* Ag gecidi / bu cihaz engellenemez: pasif buton */
      DrawRectangleRounded(tbtn, 0.3f, 6, (Color){255, 255, 255, 10});
      DrawTextC(is_blk ? "AÇ" : "KES",
                tbtn.x + (36 - ui_text_w(is_blk ? "AÇ" : "KES", 8)) / 2,
                iy + 15, 8, ui_alpha(COLOR_TEXT_DIM, 120));
    }

    if (hover && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      if (is_sel) {
        /* Cihaz deselect — izleme header'dan yonetilir, burada durmaz */
        g_selected_device_ip[0] = '\0';
        g_selected_packet_num = -1;
      } else {
        /* Baska cihaz secildi — izleme header'dan yonetilir, burada durmaz */
        strncpy(g_selected_device_ip, d->ip, MAX_IP_LEN - 1);
        g_scroll_device_detail = 0;
        g_selected_packet_num = -1;
      }
    }
  }
  EndScissorMode();

  draw_custom_scrollbar(12 + list_w - 10, list_y + 40, 10, dev_h,
                        g_scan.device_count * item_h, &g_scroll_devices);

  /* --- Engellenen cihazlar paneli --- */
  {
    Color blk_border = blk_n > 0 ? ui_alpha(COLOR_RED, 130)
                                 : ui_alpha(COLOR_BORDER, 120);
    DrawRoundedPanel((Rectangle){blk_x, blk_top, blk_w, blk_h},
                     COLOR_SURFACE, blk_border);

    DrawTextC("ENGELLENEN CIHAZLAR", blk_x + 10, blk_top + 8, 9,
              blk_n > 0 ? COLOR_RED : COLOR_ACCENT);
    const char *mst = blk_eng ? "MOTOR AKTIF" : "MOTOR YOK";
    Color msc = blk_eng ? COLOR_GREEN : COLOR_RED;
    draw_led(blk_x + blk_w - 20, blk_top + 13, 2.0f, msc, 0);
    DrawTextC(mst, blk_x + blk_w - 20 - ui_text_w(mst, 7) - 8, blk_top + 9,
              7, msc);
    DrawRectangle(blk_x + 6, blk_top + 24, blk_w - 12, 1,
                  ui_alpha(COLOR_BORDER, 110));

    int blist_top = blk_top + 30;
    int blist_h = blk_h - 32;

    if (blk_n == 0) {
      DrawTextC(blk_eng
                    ? "Engel yok. Cihaz satırındaki 'KES' ile ağdan kesin."
                    : "ARP motoru kapalı (root/cap_net_raw gerekli).",
                blk_x + 10, blist_top, 8,
                blk_eng ? COLOR_TEXT_DIM : ui_alpha(COLOR_RED, 170));
    } else {
      int blk_row_h = 30;
      float max_blk = blk_n * blk_row_h - (blist_h - 2);
      if (max_blk < 0) max_blk = 0;
      if (g_scroll_blk > max_blk)
        g_scroll_blk = max_blk;
      Rectangle blk_area = {blk_x, blist_top, blk_w - 8, blist_h};
      if (CheckCollisionPointRec(GetMousePosition(), blk_area)) {
        g_scroll_blk -= GetMouseWheelMove() * 30;
        if (g_scroll_blk < 0)
          g_scroll_blk = 0;
        if (g_scroll_blk > max_blk)
          g_scroll_blk = max_blk;
      }
      BeginScissorModeScaled(blk_x, blist_top, blk_w, blist_h);
      for (int i = 0; i < blk_n; i++) {
        ArpBlockEntry *be = &g_arp_block.entries[i];
        int by = blist_top + i * blk_row_h - (int)g_scroll_blk;
        if (by + blk_row_h < blist_top || by > blist_top + blist_h)
          continue;
        Rectangle brow = {blk_x + 6, by, blk_w - 22, blk_row_h - 2};
        int bhov = CheckCollisionPointRec(GetMousePosition(), brow);
        if (bhov)
          DrawRectangleRounded(brow, 0.1f, 4, ui_alpha(COLOR_RED, 20));
        DrawTextC(be->ip, brow.x + 6, by + 4, 9, COLOR_RED);
        char bl2[96];
        snprintf(bl2, sizeof(bl2), "%s  |  %s",
                 be->mac[0] ? be->mac : "--:--:--:--:--:--",
                 be->blocked_at[0] ? be->blocked_at : "--:--:--");
        DrawTextC(bl2, brow.x + 6, by + 16, 7, COLOR_TEXT_DIM);
        Rectangle rbtn = {brow.x + brow.width - 64, by + 5, 60, 18};
        int rhov = CheckCollisionPointRec(GetMousePosition(), rbtn);
        DrawRectangleRounded(rbtn, 0.25f, 4,
                             ui_alpha(COLOR_GREEN, rhov ? 100 : 50));
        DrawRectangleRoundedLinesEx(rbtn, 0.25f, 4, 1.0f,
                                    ui_alpha(COLOR_GREEN, 160));
        DrawTextC("GERİ AL", rbtn.x + (60 - ui_text_w("GERİ AL", 8)) / 2,
                  by + 10, 8, COLOR_TEXT);
        if (rhov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
          arp_block_set(be->ip, be->mac, 0);
          arp_block_get_snapshot(&g_arp_block);
        }
      }
      EndScissorMode();
      draw_custom_scrollbar(blk_x + blk_w - 10, blist_top, 10, blist_h,
                            blk_n * blk_row_h, &g_scroll_blk);
    }
  }

  /* Orta kolon: ustte Izleme Listesi; altta Engellenen Cihazlar (yukarida
   * cizildi). Sag: detay veya log. */
  draw_mon_list_panel(rx, ry, mon_w, mon_h);
  int lrx = rx + mon_w + 8;
  if (g_selected_device_ip[0]) {
    draw_right_panel_device(lrx, ry, W - lrx - 12, rh);
  } else {
    draw_right_panel_logs(lrx, ry, W - lrx - 12, rh);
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

/* Sag panel: Tarama loglari (cihaz secili degilken) */
static void draw_right_panel_logs(int rx, int ry, int rw, int rh) {
  DrawRoundedPanel((Rectangle){rx, ry, rw, rh}, COLOR_PANEL,
                   ui_alpha(COLOR_BORDER, 140));
  draw_panel_title(rx + 12, ry + 10, "TARAMA KAYITLARI", 12, COLOR_GREEN);

  char sc[32];
  snprintf(sc, sizeof(sc), "Oturum #%d", g_scan.scan_count);
  int scw = ui_text_w(sc, 9);
  DrawTextC(sc, rx + rw - scw - 14, ry + 12, 9, COLOR_TEXT_DIM);

  /* Terminal gorunumu: basligin altinda terminal zemini */
  DrawRectangle(rx + 10, ry + 32, rw - 20, rh - 42, COLOR_TERMINAL_BG);
  DrawRectangleLinesEx((Rectangle){rx + 10, ry + 32, rw - 20, rh - 42}, 1,
                       ui_alpha(COLOR_BORDER, 120));

  /* Terminal usti cubugu */
  DrawRectangle(rx + 10, ry + 32, rw - 20, 16, COLOR_TERMINAL_BG);
  DrawCircle(rx + 21, ry + 40, 3, COLOR_RED);
  DrawCircle(rx + 30, ry + 40, 3, COLOR_AMBER);
  DrawCircle(rx + 39, ry + 40, 3, COLOR_GREEN);
  DrawTextC("scanner.log", rx + 50, ry + 35, 8, COLOR_TEXT_DIM);

  BeginScissorModeScaled(rx + 12, ry + 50, rw - 24, rh - 62);
  int log_y = ry + 52;
  for (int i = 0; i < g_scanlog.count; i++) {
    int idx =
        (g_scanlog.write_idx - g_scanlog.count + i + MAX_SCAN_LOG_LINES * 2) %
        MAX_SCAN_LOG_LINES;
    if (idx < 0 || idx >= MAX_SCAN_LOG_LINES)
      continue;
    const char *ln = g_scanlog.lines[idx];
    Color lc = str_contains(ln, "hata")   ? COLOR_RED
               : str_contains(ln, "bulundu") ? COLOR_GREEN
                                             : (Color){120, 200, 160, 255};
    char lbuf[268];
    snprintf(lbuf, sizeof(lbuf), "> %s", ln);
    DrawTextC(lbuf, rx + 14, log_y + i * 14, 10, lc);
  }
  EndScissorMode();
}

/* Sag panel: Secili cihaz bilgisi */
static void draw_right_panel_device(int rx, int ry, int rw, int rh) {
  DrawRoundedPanel((Rectangle){rx, ry, rw, rh}, COLOR_PANEL,
                   ui_alpha(COLOR_BORDER, 140));

  /* Baslik */
  char tbuf[128];
  snprintf(tbuf, sizeof(tbuf), "CİHAZ DETAYI");
  draw_panel_title(rx + 12, ry + 10, tbuf, 12, COLOR_CYAN);
  DrawTextC(g_selected_device_ip, rx + 110, ry + 11, 10, COLOR_TEXT_SEC);

  /* Kapat (X) butonu */
  Rectangle xbtn = {rx + rw - 28, ry + 6, 20, 20};
  int xhov = CheckCollisionPointRec(GetMousePosition(), xbtn);
  if (xhov)
    DrawRectangleRounded(xbtn, 0.3f, 4, (Color){255, 255, 255, 14});
  DrawTextC("X", rx + rw - 22, ry + 9, 12, xhov ? COLOR_RED : COLOR_TEXT_DIM);
  if (xhov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
    g_selected_device_ip[0] = '\0';
    return;
  }

  DrawRectangle(rx + 10, ry + 30, rw - 20, 1, ui_alpha(COLOR_BORDER, 160));

  /* Cihaz bilgilerini bul */
  Device *dev = NULL;
  for (int i = 0; i < g_scan.device_count; i++) {
    if (strcmp(g_scan.devices[i].ip, g_selected_device_ip) == 0) {
      dev = &g_scan.devices[i];
      break;
    }
  }

  int cy = ry + 44;
  if (dev) {
    /* Kimlik ozet karti */
    DrawRoundedPanel((Rectangle){rx + 12, cy, rw - 24, 64}, COLOR_SURFACE,
                     ui_alpha(COLOR_BORDER, 120));
    draw_shield_icon(rx + 38, cy + 32, 22, ui_alpha(COLOR_CYAN, 26),
                     COLOR_CYAN);

    int is_gw = (strcmp(dev->ip, g_scan.gateway_ip) == 0);
    int is_local = (strcmp(dev->ip, g_scan.local_ip) == 0);
    Color rolec = is_gw ? COLOR_AMBER : (is_local ? COLOR_GREEN : COLOR_TEXT_SEC);
    const char *role = is_gw ? "AĞ GEÇİDİ (ROUTER)"
                       : (is_local ? "BU CİHAZ (YEREL)" : "AĞ İSTEMCİSİ");
    DrawTextC(role, rx + 58, cy + 10, 10, rolec);
    DrawTextC(dev->ip, rx + 58, cy + 26, 17, COLOR_TEXT);
    DrawTextC(dev->mac, rx + 58, cy + 46, 9, COLOR_TEXT_DIM);
    cy += 76;

    /* Ozellikler tablosu */
    DrawTextC("ÖZELLİKLER", rx + 16, cy, 9, COLOR_TEXT_DIM);
    cy += 18;

    typedef struct { const char *label; const char *value; Color c; } DvRow;
    DvRow rows[10];
    int rc = 0;

    rows[rc++] = (DvRow){"IP Adresi", dev->ip[0] ? dev->ip : "-", COLOR_TEXT};
    rows[rc++] = (DvRow){"MAC Adresi", dev->mac[0] ? dev->mac : "-", COLOR_TEXT};
    if (dev->hostname[0])
      rows[rc++] = (DvRow){"Hostname", dev->hostname, COLOR_TEXT};
    if (dev->vendor[0])
      rows[rc++] = (DvRow){"Üretici", dev->vendor, COLOR_CYAN};

    char last_seen[64] = "-";
    if (dev->last_seen > 0) {
      struct tm tmv;
      time_t lt = dev->last_seen;
      localtime_r(&lt, &tmv);
      strftime(last_seen, sizeof(last_seen), "%H:%M:%S", &tmv);
    }
    char tmpbuf[160];
    snprintf(tmpbuf, sizeof(tmpbuf), "Son görülme: %s", last_seen);
    rows[rc++] = (DvRow){"Durum", tmpbuf, COLOR_GREEN};

    for (int i = 0; i < rc; i++) {
      DrawTextC(rows[i].label, rx + 18, cy, 10, COLOR_TEXT_DIM);
      /* Deger sutunu, uzun degerler kisaltilir */
      char vbuf[200];
      strncpy(vbuf, rows[i].value, sizeof(vbuf) - 1);
      vbuf[sizeof(vbuf) - 1] = '\0';
      int maxw = rw - 180;
      if (maxw > 10) {
        int vw = ui_text_w(vbuf, 10);
        while (vw > maxw && strlen(vbuf) > 2) {
          size_t n = strlen(vbuf) - 1;
          vbuf[n] = '\0';
          while (n > 0 && (((unsigned char)vbuf[n - 1]) & 0xC0) == 0x80)
            vbuf[--n] = '\0';
          vw = ui_text_w(vbuf, 10);
        }
      }
      DrawTextC(vbuf, rx + 160, cy, 10, rows[i].c);
      cy += 17;
    }
    cy += 6;

    /* Guvenlik bayraklari */
    DrawRectangle(rx + 10, cy, rw - 20, 1, ui_alpha(COLOR_BORDER, 120));
    cy += 12;
    DrawTextC("GÜVENLİK BAYRAKLARI", rx + 16, cy, 9, COLOR_TEXT_DIM);
    cy += 20;

    int fx = rx + 16;
    if (is_gw) {
      draw_badge(fx, cy, "Ağ geçidi", 8, COLOR_AMBER);
      fx += ui_text_w("Ağ geçidi", 8) + 22;
    }
    if (is_local) {
      draw_badge(fx, cy, "Yerel cihaz", 8, COLOR_GREEN);
      fx += ui_text_w("Yerel cihaz", 8) + 22;
    }
    cy += 26;

    /* --- Izleme Listesi (paket izleme kapsami) --- */
    DrawRectangle(rx + 10, cy, rw - 20, 1, ui_alpha(COLOR_BORDER, 120));
    cy += 12;
    DrawTextC("İZLEME LİSTESİ", rx + 16, cy, 9, COLOR_TEXT_DIM);
    cy += 20;
    int mon_in = mon_list_has(dev->ip);
    Rectangle monb = {rx + 16, cy, 200, 26};
    const char *mlab = mon_in ? "Listeden Çıkar" : "İzleme Listesine Ekle";
    int mnhov = CheckCollisionPointRec(GetMousePosition(), monb);
    Color mncol = mon_in ? COLOR_RED : COLOR_GREEN;
    DrawRectangleRounded(monb, 0.3f, 6, ui_alpha(mncol, mnhov ? 100 : 55));
    DrawRectangleRoundedLinesEx(monb, 0.3f, 6, 1.0f, ui_alpha(mncol, 200));
    DrawTextC(mlab, rx + 16 + (200 - ui_text_w(mlab, 10)) / 2, cy + 8, 10,
              COLOR_TEXT);
    if (mnhov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      mon_list_toggle(dev->ip);
    }
    DrawTextC(mon_in ? "Paket izleme, ARP spoof ve IDS uyarıları bu cihaz için AÇIK."
                     : "Listede değil: bu cihaz için paket izleme/uyarı gösterilmez.",
              rx + 16, cy + 31, 8, COLOR_TEXT_DIM);

    cy += 47;

    /* --- Agdan Kes (ARP black-hole) --- */
    DrawRectangle(rx + 10, cy, rw - 20, 1, ui_alpha(COLOR_BORDER, 120));
    cy += 12;
    DrawTextC("AĞDAN KESME", rx + 16, cy, 9, COLOR_TEXT_DIM);
    cy += 20;

    int blk_act = arp_block_is_blocked(dev->ip);
    int blk_off = !g_arp_block.engine_ok || is_gw || is_local;
    Rectangle abtn = {rx + 16, cy, 200, 26};
    const char *alab = blk_act ? "Ağı Geri Ver" : "Ağdan Kes";
    if (!blk_off) {
      int abhov = CheckCollisionPointRec(GetMousePosition(), abtn);
      Color abcol = blk_act ? COLOR_GREEN : COLOR_RED;
      DrawRectangleRounded(abtn, 0.3f, 6, ui_alpha(abcol, abhov ? 100 : 55));
      DrawRectangleRoundedLinesEx(abtn, 0.3f, 6, 1.0f, ui_alpha(abcol, 200));
      DrawTextC(alab, rx + 16 + (200 - ui_text_w(alab, 10)) / 2, cy + 8, 10,
                COLOR_TEXT);
      if (abhov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        arp_block_set(dev->ip, dev->mac, blk_act ? 0 : 1);
        arp_block_get_snapshot(&g_arp_block);
      }
    } else {
      DrawRectangleRounded(abtn, 0.3f, 6, (Color){255, 255, 255, 10});
      DrawRectangleRoundedLinesEx(abtn, 0.3f, 6, 1.0f,
                                  ui_alpha(COLOR_TEXT_DIM, 60));
      DrawTextC(alab, rx + 16 + (200 - ui_text_w(alab, 10)) / 2, cy + 8, 10,
                ui_alpha(COLOR_TEXT_DIM, 130));
    }
    const char *ahint;
    if (is_gw || is_local)
      ahint = "Ağ geçidi ve bu cihaz engellenemez.";
    else if (!g_arp_block.engine_ok)
      ahint = "ARP motoru kapalı (root/cap_net_raw gerekli).";
    else if (blk_act)
      ahint = "Cihaz ağdan kesildi. Geri vermek için butona basın.";
    else
      ahint = "Cihazın ağ erişimini anında keser (ARP black-hole).";
    DrawTextC(ahint, rx + 16, cy + 31, 8, COLOR_TEXT_DIM);
  } else {
    DrawTextC("Cihaz bilgisi bulunamadı.", rx + 16, cy, 11, COLOR_TEXT_DIM);
  }
}
