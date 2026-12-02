/*
 * gui_alarms.c — alarm merkezi paneli
 *
 * src/gui.c'den bolunen BEAT System arayuz modulu.
 * Fonksiyon govipleri ve davranis DEGISTIRILMEDI; yalnizca dosya siniri,
 * include'lar ve paylasim icin extern/prototip bildirimleri duzenlendi.
 */
#include "gui_internal.h"

/* ===== Modul durumu ===== */
static float g_scroll_alerts = 0;

/* ========== Alarm Merkezi (IDS) ========== */
void draw_panel_security(int W, int H) {
  int y0 = 86;
  char buf[256];

  /* Severity sayaclari (IDS snapshot uzerinden) */
  int cnt_kritik = 0, cnt_yuksek = 0, cnt_orta = 0, cnt_dusuk = 0;
  for (int i = 0; i < g_ids_alert_view_count; i++) {
    IdsGuiAlert *va = &g_ids_alerts_snapshot[g_ids_alert_map[i]];
    if (strcmp(va->severity, "KRITIK") == 0) cnt_kritik++;
    else if (strcmp(va->severity, "YUKSEK") == 0) cnt_yuksek++;
    else if (strcmp(va->severity, "ORTA") == 0) cnt_orta++;
    else cnt_dusuk++;
  }

  /* Stat kartlari */
  int cw = (W - 40) / 4;
  struct { const char *label; int val; Color color; } cats[] = {
    {"KRİTİK", cnt_kritik, COLOR_RED},
    {"YÜKSEK", cnt_yuksek, COLOR_ORANGE},
    {"ORTA",   cnt_orta,   COLOR_YELLOW},
    {"DÜŞÜK",  cnt_dusuk,  COLOR_GREEN},
  };
  char nbuf[16];
  for (int i = 0; i < 4; i++) {
    snprintf(nbuf, sizeof(nbuf), "%d", cats[i].val);
    draw_stat_card((Rectangle){12 + i * (cw + 4), y0, cw, 62},
                   cats[i].label, nbuf, cats[i].color,
                   i == 0 ? "Anında müdahale gerekli"
                          : (i == 1 ? "Öncelikli inceleme"
                                    : (i == 2 ? "İzleme önerilir"
                                              : "Bilgilendirme")));
  }

  int py = y0 + 70;

  /* IDS durum paneli */
  DrawRoundedPanel((Rectangle){12, py, W - 24, 36}, COLOR_SURFACE,
                   ui_alpha(COLOR_BORDER, 160));
  draw_led(22, py + 18, 4, COLOR_ACCENT, 0);

  snprintf(buf, sizeof(buf), "Kural: %d", g_ids.rule_count);
  DrawTextC(buf, 36, py + 13, 10, COLOR_TEXT_SEC);
  snprintf(buf, sizeof(buf), "Paket: %lu",
           (unsigned long)g_ids.total_pkts_processed);
  DrawTextC(buf, 136, py + 13, 10, COLOR_TEXT_SEC);
  snprintf(buf, sizeof(buf), "Akış: %d", g_ids.active_trackers);
  DrawTextC(buf, 236, py + 13, 10, COLOR_TEXT_SEC);
  snprintf(buf, sizeof(buf), "Toplam Uyarı: %lu",
           (unsigned long)g_ids.total_alerts);
  DrawTextC(buf, 336, py + 13, 10, COLOR_TEXT_SEC);

  /* Izleme gostergesi + baslat/durdur butonu sag ust header'a tasindi
   * (draw_header): her sekmeden erisilebilir. */

  py += 42;

  /* Alarm listesi paneli */
  DrawRoundedPanel((Rectangle){12, py, W - 24, H - py - 8},
                   COLOR_PANEL, ui_alpha(COLOR_BORDER, 140));

  /* Panel basligi + onem derecesi legendi */
  snprintf(buf, sizeof(buf), "TEHDİT ALARMLARI (%d)", g_ids_alert_view_count);
  draw_panel_title(24, py + 10, buf, 12, COLOR_RED);

  /* Onem derecesi filtresi siniri (legend'in ustune binmemesi icin) */
  int f_w = 56, f_gap = 4;
  int f_x = W - 110 - 12 - (5 * f_w + 4 * f_gap);

  /* Legend (basligin saginda; dar pencerede filtre butonlarina carpmaz) */
  {
    const char *sevs[] = {"KRİTİK", "YÜKSEK", "ORTA", "DÜŞÜK"};
    Color scs[] = {COLOR_RED, COLOR_ORANGE, COLOR_YELLOW,
                   COLOR_GREEN};
    char hbuf[80];
    snprintf(hbuf, sizeof(hbuf), "TEHDİT ALARMLARI (%d)", g_ids_alert_view_count);
    int lxx = 24 + ui_text_w(hbuf, 12) + 24;
    for (int li = 0; li < 4; li++) {
      int lw = ui_text_w(sevs[li], 7) + 12;
      if (lxx + lw > f_x - 10) break;
      DrawCircle(lxx + 4, py + 16, 3, scs[li]);
      DrawTextC(sevs[li], lxx + 12, py + 11, 7, scs[li]);
      lxx += lw + 8;
    }
  }

  /* Onem derecesi filtresi (analist triyaji): TUMU + 4 seviye */
  {
    const char *flabels[] = {"TÜMÜ", "KRİTİK", "YÜKSEK", "ORTA", "DÜŞÜK"};
    int fvals[] = {-1, 0, 1, 2, 3};
    Color fcolors[] = {COLOR_ACCENT, COLOR_RED, COLOR_ORANGE,
                       COLOR_YELLOW, COLOR_GREEN};
    int fw = f_w, fgap = f_gap;
    int fx = f_x;
    for (int fi = 0; fi < 5; fi++) {
      Rectangle fr = {fx + fi * (fw + fgap), py + 6, fw, 20};
      int sel = (g_ids_sev_filter == fvals[fi]);
      int hov = CheckCollisionPointRec(GetMousePosition(), fr);
      Color fc = fcolors[fi];
      DrawRectangleRounded(fr, 0.35f, 6,
                           sel ? ui_alpha(fc, 60)
                               : (hov ? ui_alpha(fc, 26)
                                      : ui_alpha(COLOR_SURFACE2, 200)));
      DrawRectangleRoundedLinesEx(fr, 0.35f, 6, 1.0f,
                                  sel ? ui_alpha(fc, 200)
                                      : ui_alpha(fc, 70));
      int tw = ui_text_w(flabels[fi], 8);
      DrawTextC(flabels[fi], (int)(fr.x + (fw - tw) / 2), py + 12, 8,
                sel ? fc : ui_mix(fc, COLOR_TEXT, 0.35f));
      if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT) && hov) {
        g_ids_sev_filter = (g_ids_sev_filter == fvals[fi]) ? -1 : fvals[fi];
        g_scroll_alerts = 0;
        ids_rebuild_alert_view();
      }
    }
  }

  /* Temizle butonu */
  Rectangle clr_btn = {W - 110, py + 6, 80, 20};
  if (GuiButton(clr_btn, "TEMİZLE")) {
    ids_clear_alerts();
    g_ids_alert_count =
        ids_get_alerts_snapshot(g_ids_alerts_snapshot, IDS_MAX_GUI_ALERTS);
    ids_rebuild_alert_view();
  }

  if (g_ids_alert_view_count == 0) {
    int cx = W / 2;
    int cy = py + (H - py) / 2;
    draw_shield_icon((float)cx, (float)cy - 10, 34,
                     ui_alpha(COLOR_GREEN, 24), COLOR_GREEN);
    DrawTextC("Aktif tehdit alarmı yok.", cx - 75, cy + 26, 13, COLOR_GREEN);
    if (!g_ids.running)
      DrawTextC("IDS pasif — 'Ağı İzle' ile ağ trafiğini analiz edin.",
                cx - 190, cy + 48, 10, COLOR_TEXT_DIM);
    return;
  }

  int item_h = 74;
  Rectangle area = {12, py + 30, W - 24, H - py - 42};
  if (CheckCollisionPointRec(GetMousePosition(), area)) {
    g_scroll_alerts -= GetMouseWheelMove() * 40;
    if (g_scroll_alerts < 0) g_scroll_alerts = 0;
    float mx = (g_ids_alert_view_count * item_h) - area.height;
    if (mx < 0) mx = 0;
    if (g_scroll_alerts > mx) g_scroll_alerts = mx;
  }

  BeginScissorModeScaled(area.x, area.y, area.width, area.height);
  int removed_idx = -1;
  for (int i = g_ids_alert_view_count - 1; i >= 0; i--) {
    int draw_idx = g_ids_alert_view_count - 1 - i;
    int iy = area.y + draw_idx * item_h - (int)g_scroll_alerts;
    if (iy + item_h < area.y || iy > area.y + area.height) continue;

    IdsGuiAlert *al = &g_ids_alerts_snapshot[g_ids_alert_map[i]];
    /* Scrollbar icin sagdan 32px bosluk: satirlar ezilmiyor */
    Rectangle ir = {area.x + 4, iy, area.width - 32, item_h - 4};

    /* Arka plan rengi severity'ye gore */
    Color sc = severity_color(al->severity);
    Color bg = strcmp(al->severity, "KRITIK") == 0
                   ? (Color){26, 10, 10, 255}
                   : strcmp(al->severity, "YUKSEK") == 0
                         ? (Color){30, 16, 6, 255}
                         : strcmp(al->severity, "ORTA") == 0
                               ? (Color){28, 25, 6, 255}
                               : COLOR_SURFACE;
    DrawRectangleRounded(ir, 0.08f, 6, bg);
    DrawRectangleRoundedLinesEx(ir, 0.08f, 6, 1.0f, ui_alpha(sc, 60));

    /* Sol severity bari */
    DrawRectangleRounded((Rectangle){ir.x, ir.y + 4, 3, ir.height - 8}, 0.3f,
                         3, sc);

    /* Severity badge */
    int slw = ui_text_w(sev_tr(al->severity), 8) + 12;
    DrawRectangleRounded((Rectangle){ir.x + 10, ir.y + 6, slw, 14}, 0.5f, 4,
                         ui_alpha(sc, 40));
    DrawRectangleRoundedLinesEx(
        (Rectangle){ir.x + 10, ir.y + 6, slw, 14}, 0.5f, 4, 1.0f,
        ui_alpha(sc, 120));
    DrawTextC(sev_tr(al->severity), ir.x + 16, ir.y + 8, 8, sc);

    /* Skor badge */
    snprintf(buf, sizeof(buf), "%.0f%% risk skoru", al->score * 100);
    int skw = ui_text_w(buf, 8) + 10;
    DrawRectangleRounded(
        (Rectangle){ir.x + 12 + slw + 6, ir.y + 6, skw, 14}, 0.5f, 4,
        ui_alpha(sc, 18));
    DrawTextC(buf, ir.x + 17 + slw + 6, ir.y + 8, 8,
              ui_mix(sc, COLOR_TEXT, 0.25f));

    /* Zaman (skor badge'in hemen saginda) */
    DrawTextC(al->timestamp, ir.x + 12 + slw + 6 + skw + 8, ir.y + 9, 8,
              COLOR_TEXT_SEC);

    /* Imza adi */
    DrawTextC(al->sig_name, ir.x + 14, ir.y + 25, 12, COLOR_TEXT);

    /* Yon: port-tetiklemeli kurallarda (Meterpreter vb.) port sahibi
       saldirgandir; motor port_owner_attacker ile isaretler. */
    int ly = ir.y + 43;
    const char *a_ip = al->port_owner_attacker ? al->dst_ip : al->src_ip;
    uint16_t a_port = al->port_owner_attacker ? al->dst_port : al->src_port;
    snprintf(buf, sizeof(buf), "%s:%d", a_ip, a_port);
    DrawTextC(buf, ir.x + 14, ly, 9, COLOR_TEXT);
    int ax = ir.x + 14 + ui_text_w(buf, 9) + 8;
    DrawTextC("->", ax, ly, 9, COLOR_TEXT_DIM);
    int hx = ax + ui_text_w("->", 9) + 8;
    const char *v_ip = al->port_owner_attacker ? al->src_ip : al->dst_ip;
    uint16_t v_port = al->port_owner_attacker ? al->src_port : al->dst_port;
    snprintf(buf, sizeof(buf), "%s:%d", v_ip, v_port);
    DrawTextC(buf, hx, ly, 9, COLOR_TEXT_DIM);

    /* Aciklama (silme butonuna carpmayacak sekilde kisaltilmis) */
    char dshort[160];
    snprintf(dshort, sizeof(dshort), "%s", al->description);
    int dmax = (int)ir.width - 44;
    if (dmax > 20) {
      while (dshort[0] && ui_text_w(dshort, 8) > dmax) {
        size_t n = strlen(dshort);
        if (n <= 1) break;
        dshort[--n] = '\0';
        while (n > 0 && (((unsigned char)dshort[n - 1]) & 0xC0) == 0x80)
          dshort[--n] = '\0';
      }
    }
    DrawTextC(dshort, ir.x + 14, ir.y + 57, 8, COLOR_TEXT_DIM);

    /* Satir bazli silme (X) butonu */
    Rectangle del_btn = {ir.x + ir.width - 20, ir.y + 26, 18, 18};
    int del_hover = CheckCollisionPointRec(GetMousePosition(), del_btn);
    DrawRectangleRounded(del_btn, 0.3f, 4,
                         del_hover ? ui_alpha(COLOR_RED, 70)
                                   : ui_alpha(COLOR_RED, 16));
    DrawRectangleRoundedLinesEx(del_btn, 0.3f, 4, 1.0f,
                                del_hover ? ui_alpha(COLOR_RED, 220)
                                          : ui_alpha(COLOR_RED, 50));
    Color xc = del_hover ? COLOR_RED : ui_mix(COLOR_RED, COLOR_TEXT, 0.35f);
    DrawLine((int)del_btn.x + 5, (int)del_btn.y + 5, (int)del_btn.x + 13,
             (int)del_btn.y + 13, xc);
    DrawLine((int)del_btn.x + 13, (int)del_btn.y + 5, (int)del_btn.x + 5,
             (int)del_btn.y + 13, xc);
    if (del_hover && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      removed_idx = i;
      break;
    }
  }
  EndScissorMode();

  /* Tek silme sonrasi snapshot'i yenile ve scroll'u sinirla */
  if (removed_idx >= 0) {
    ids_remove_alert(g_ids_alert_map[removed_idx]);
    g_ids_alert_count =
        ids_get_alerts_snapshot(g_ids_alerts_snapshot, IDS_MAX_GUI_ALERTS);
    ids_rebuild_alert_view();
    float mx = (g_ids_alert_view_count * item_h) - area.height;
    if (mx < 0) mx = 0;
    if (g_scroll_alerts > mx) g_scroll_alerts = mx;
  }

  draw_custom_scrollbar(area.x + area.width - 10, area.y, 10, area.height,
                        g_ids_alert_view_count * item_h, &g_scroll_alerts);
}
