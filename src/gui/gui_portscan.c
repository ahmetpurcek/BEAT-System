/*
 * gui_portscan.c — port tarayici paneli
 *
 * src/gui.c'den bolunen BEAT System arayuz modulu.
 * Fonksiyon govipleri ve davranis DEGISTIRILMEDI; yalnizca dosya siniri,
 * include'lar ve paylasim icin extern/prototip bildirimleri duzenlendi.
 */
#include "gui_internal.h"

/* ===== Modul durumu ===== */
static PortScanResults g_portscan;
static float g_scroll_tool_ports = 0;
static int g_ps_selected_vuln_port = -1; /* secili port vulnerability detail */
static char g_ps_target[MAX_IP_LEN] = {0};      /* port tarayici secili hedef */
static float g_scroll_ps_devices = 0;    /* port scanner cihaz listesi scroll */

/* ========== Port Tarayici ========== */
void draw_panel_ports(int W, int H) {
  int py = 86;
  int panel_h = H - py - 12;
  char buf[256];

  {
    int ctrl_w = 260;
    int result_w = W - 24 - ctrl_w - 8;

    /* --- Sol panel: Kontroller --- */
    DrawRoundedPanel((Rectangle){12, py, ctrl_w, panel_h}, COLOR_PANEL,
                     ui_alpha(COLOR_BORDER, 150));
    draw_panel_title(18, py + 8, "Port Tarayıcı", 13, COLOR_ACCENT2);

    portscan_get_results(&g_portscan);
    int is_this =
        (g_ps_target[0] && strcmp(g_portscan.target_ip, g_ps_target) == 0);
    int scanning = (is_this && g_portscan.is_scanning);

    int cy = py + 28;

    /* --- Hedef IP secimi (chip + scrollable liste) --- */
    DrawTextC("Hedef:", 24, cy, 10, COLOR_TEXT_SEC);
    if (g_ps_target[0]) {
      int chip_w = 6 + MeasureText(g_ps_target, 10) + 12;
      DrawRectangleRounded((Rectangle){66, cy - 2, chip_w, 14}, 0.5f, 4,
                           ui_alpha(COLOR_ACCENT2, 26));
      DrawRectangleRoundedLinesEx((Rectangle){66, cy - 2, chip_w, 14}, 0.5f, 4,
                                  1.0f, ui_alpha(COLOR_ACCENT2, 90));
      DrawTextC(g_ps_target, 72, cy, 10, COLOR_ACCENT2);
    }
    cy += 16;

    int ip_list_h = 80;
    Rectangle ip_area = {20, cy, ctrl_w - 28, ip_list_h};
    DrawRectangleRounded(ip_area, 0.04f, 4, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx(ip_area, 0.04f, 4, 1.0f,
                                ui_alpha(COLOR_BORDER, 110));
    int item_h = 20;
    float ip_max_scroll = g_scan.device_count * item_h - ip_list_h;
    if (ip_max_scroll < 0)
      ip_max_scroll = 0;
    if (CheckCollisionPointRec(GetMousePosition(), ip_area)) {
      g_scroll_ps_devices -= GetMouseWheelMove() * 20;
      if (g_scroll_ps_devices < 0)
        g_scroll_ps_devices = 0;
      if (g_scroll_ps_devices > ip_max_scroll)
        g_scroll_ps_devices = ip_max_scroll;
    }
    BeginScissorModeScaled(ip_area.x, ip_area.y, ip_area.width, ip_area.height);
    for (int i = 0; i < g_scan.device_count; i++) {
      int iy = cy + i * item_h - (int)g_scroll_ps_devices;
      if (iy + item_h < cy || iy > cy + ip_list_h)
        continue;
      Rectangle db = {22, iy + 1, ctrl_w - 44, item_h - 2};
      int sel = (strcmp(g_ps_target, g_scan.devices[i].ip) == 0);
      int hov = CheckCollisionPointRec(GetMousePosition(), db);
      if (sel)
        DrawRectangleRounded(db, 0.2f, 4, COLOR_SELECTED);
      else if (hov)
        DrawRectangleRounded(db, 0.2f, 4, COLOR_PANEL_HOVER);
      if (sel)
        DrawRectangle(db.x, db.y + 3, 3, db.height - 6, COLOR_ACCENT2);
      DrawTextC(g_scan.devices[i].ip, db.x + 10, db.y + 4, 10,
                sel ? COLOR_ACCENT2 : COLOR_TEXT);
      if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT))
        strncpy(g_ps_target, g_scan.devices[i].ip, MAX_IP_LEN - 1);
    }
    EndScissorMode();
    draw_custom_scrollbar(ip_area.x + ip_area.width - 10, ip_area.y, 10,
                          ip_list_h, g_scan.device_count * item_h,
                          &g_scroll_ps_devices);
    cy += ip_list_h + 8;

    DrawRectangle(24, cy, ctrl_w - 40, 1, ui_alpha(COLOR_BORDER, 140));
    cy += 8;

    /* --- Tarama butonlari / ilerleme durumu --- */
    if (g_ps_target[0] == '\0') {
      DrawTextC("Bir hedef IP seçin.", 24, cy + 4, 11, COLOR_TEXT_DIM);
      cy += 20;
    } else if (!scanning) {
      DrawTextC("Tarama Başlat:", 24, cy, 10, COLOR_TEXT_SEC);
      cy += 16;
      int bw = (ctrl_w - 56) / 2;
      if (GuiButton((Rectangle){24, cy, bw, 26}, "Top Portlar"))
        portscan_start_top(g_ps_target, PS_SCAN_CONNECT);
      if (GuiButton((Rectangle){28 + bw, cy, bw, 26}, "1 - 1024"))
        portscan_start(g_ps_target, PS_SCAN_CONNECT, 1, 1024);
      cy += 30;
      if (GuiButton((Rectangle){24, cy, bw, 26}, "1 - 10000"))
        portscan_start(g_ps_target, PS_SCAN_CONNECT, 1, 10000);
      if (GuiButton((Rectangle){28 + bw, cy, bw, 26}, "Tam (65535)"))
        portscan_start(g_ps_target, PS_SCAN_CONNECT, 1, 65535);
      cy += 34;
    } else {
      /* Ilerleme cubugu (scanning) */
      int target = g_portscan.total_target_ports > 0
                       ? g_portscan.total_target_ports
                       : 100;
      float prog = (float)g_portscan.total_scanned / (float)target;
      if (prog > 1.0f)
        prog = 1.0f;
      int pbar_w = ctrl_w - 48;

      draw_led(30, cy + 8, 4, COLOR_AMBER, 1);
      DrawTextC("Tarama devam ediyor...", 38, cy + 3, 10, COLOR_AMBER);
      snprintf(buf, sizeof(buf), "%d / %d  (%.0f%%)",
               g_portscan.total_scanned, target, prog * 100);
      DrawTextC(buf, 24 + pbar_w - MeasureText(buf, 9), cy + 3, 9,
                COLOR_TEXT_DIM);
      cy += 18;
      DrawRectangleRounded((Rectangle){24, cy, pbar_w, 18}, 0.5f, 4,
                           (Color){16, 16, 18, 255});
      DrawRectangleRoundedLinesEx((Rectangle){24, cy, pbar_w, 18}, 0.5f, 4,
                                  1.0f, ui_alpha(COLOR_BORDER, 110));
      if (prog > 0.005f)
        DrawRectangleRounded((Rectangle){24, cy, (int)(pbar_w * prog), 18},
                             0.5f, 4, ui_mix(COLOR_ACCENT2, COLOR_BG, 0.55f));
      snprintf(buf, sizeof(buf), "%d / %d  (%.0f%%)", g_portscan.total_scanned,
               target, prog * 100);
      DrawTextC(buf, 30, cy + 4, 9, COLOR_AMBER);
      cy += 22;
      if (GuiButton((Rectangle){24, cy, pbar_w, 22}, "Durdur"))
        portscan_stop();
      cy += 28;
    }

    DrawRectangle(24, cy, ctrl_w - 40, 1, ui_alpha(COLOR_BORDER, 140));
    cy += 8;

    /* --- Sonuc ozeti --- */
    if (is_this && (g_portscan.open_count > 0 || g_portscan.scan_complete)) {
      snprintf(buf, sizeof(buf), "Açık: %d", g_portscan.open_count);
      DrawTextC(buf, 24, cy, 12, COLOR_GREEN);
      cy += 16;
      snprintf(buf, sizeof(buf), "Filtrelenmiş: %d", g_portscan.filtered_count);
      DrawTextC(buf, 24, cy, 10, COLOR_AMBER);
      cy += 13;
      snprintf(buf, sizeof(buf), "Taranan: %d / Süre: %.1fs",
               g_portscan.total_scanned, g_portscan.scan_time_sec);
      DrawTextC(buf, 24, cy, 10, COLOR_TEXT_SEC);
      cy += 13;
      if (g_portscan.os_guess[0]) {
        snprintf(buf, sizeof(buf), "OS: %s (%d%%)", g_portscan.os_guess,
                 g_portscan.os_confidence);
        DrawTextC(buf, 24, cy, 10, COLOR_CYAN);
        cy += 13;
      }
      if (g_portscan.total_vulns_found > 0) {
        snprintf(buf, sizeof(buf), "Zafiyet: %d", g_portscan.total_vulns_found);
        DrawTextC(buf, 24, cy, 10, COLOR_RED);
      }
    } else if (g_ps_target[0] && !is_this && !scanning) {
      DrawTextC("Sonuç yok.", 24, cy, 10, COLOR_TEXT_DIM);
    }

    /* --- Sag panel: Sonuc tablosu --- */
    int rx = 12 + ctrl_w + 8;
    DrawRoundedPanel((Rectangle){rx, py, result_w, panel_h}, COLOR_PANEL,
                     ui_alpha(COLOR_BORDER, 150));
    draw_panel_title(rx + 12, py + 8, "Tarama Sonuçları", 13, COLOR_ACCENT2);

    /* Durum LED'i (sag panel basligi yaninda) */
    if (is_this) {
      int tw = MeasureText("Tarama Sonuçları", 13);
      Color led_c = scanning ? COLOR_AMBER
                   : (g_portscan.scan_complete && g_portscan.open_count > 0)
                       ? COLOR_GREEN
                       : COLOR_TEXT_DIM;
      draw_led((float)(rx + 32 + tw + 26), (float)(py + 14), 3.5f, led_c,
               scanning || g_portscan.is_scanning);
    }

    if (is_this && g_ps_target[0]) {
      snprintf(buf, sizeof(buf), "%s", g_ps_target);
      int bw2 = MeasureText(buf, 9);
      int chip_w = bw2 + 14;
      DrawRectangleRounded(
          (Rectangle){(float)(rx + result_w - chip_w - 14), py + 7,
                      (float)chip_w, 15},
          0.5f, 4, ui_alpha(COLOR_ACCENT2, 22));
      DrawRectangleRoundedLinesEx(
          (Rectangle){(float)(rx + result_w - chip_w - 14), py + 7,
                      (float)chip_w, 15},
          0.5f, 4, 1.0f, ui_alpha(COLOR_ACCENT2, 80));
      DrawTextC(buf, rx + result_w - bw2 - 20, py + 9, 9, COLOR_ACCENT2);
    }

    /* Tablo basligi */
    int hdr_y = py + 28;
    DrawRectangle(rx + 4, hdr_y, result_w - 8, 18, COLOR_SURFACE);
    DrawRectangle(rx + 4, hdr_y + 17, result_w - 8, 1,
                  ui_alpha(COLOR_ACCENT2, 80));
    DrawTextC("Port", rx + 10, hdr_y + 4, 9, COLOR_TEXT_SEC);
    DrawTextC("Durum", rx + 60, hdr_y + 4, 9, COLOR_TEXT_SEC);
    DrawTextC("Servis", rx + 120, hdr_y + 4, 9, COLOR_TEXT_SEC);
    DrawTextC("Ürün/Versiyon", rx + 200, hdr_y + 4, 9, COLOR_TEXT_SEC);
    DrawTextC("Vuln", rx + result_w - 140, hdr_y + 4, 9, COLOR_TEXT_SEC);
    DrawTextC("SSL", rx + result_w - 100, hdr_y + 4, 9, COLOR_TEXT_SEC);
    DrawTextC("RTT", rx + result_w - 60, hdr_y + 4, 9, COLOR_TEXT_SEC);

    int list_y0 = hdr_y + 20;
    int list_h = panel_h - (list_y0 - py) - 4;

    if (!is_this || (g_portscan.open_count == 0 && !g_portscan.scan_complete)) {
      const char *msg =
          scanning ? "Tarama devam ediyor..." : "Tarama başlatılmadı.";
      int mw = MeasureText(msg, 12);
      DrawTextC(msg, rx + result_w / 2 - mw / 2, py + panel_h / 2, 12,
                COLOR_TEXT_SEC);
    } else if (g_portscan.open_count == 0 && g_portscan.scan_complete) {
      DrawTextC("Açık port bulunamadı.", rx + result_w / 2 - 70,
                py + panel_h / 2, 12, COLOR_GREEN);
    } else {
      /* Row height: normal=22, expanded vuln=22 + vuln_count*16 + 8 */
      /* Toplam yuksekligi hesapla (scroll matematigi buna bagli) */
      int total_h = 0;
      for (int i = 0; i < g_portscan.open_count; i++) {
        total_h += 22;
        if (g_ps_selected_vuln_port == g_portscan.ports[i].port &&
            g_portscan.ports[i].vuln_count > 0)
          total_h += g_portscan.ports[i].vuln_count * 16 + 8;
      }
      float ms = total_h - list_h;
      if (ms < 0)
        ms = 0;
      Rectangle la = {rx, list_y0, result_w, list_h};
      if (CheckCollisionPointRec(GetMousePosition(), la)) {
        g_scroll_tool_ports -= GetMouseWheelMove() * 30;
        if (g_scroll_tool_ports < 0)
          g_scroll_tool_ports = 0;
        if (g_scroll_tool_ports > ms)
          g_scroll_tool_ports = ms;
      }

      BeginScissorModeScaled(rx, list_y0, result_w, list_h);
      int ry2 = list_y0 - (int)g_scroll_tool_ports;
      for (int i = 0; i < g_portscan.open_count; i++) {
        PortResult *pr = &g_portscan.ports[i];
        if (ry2 > list_y0 + list_h)
          break;

        int row_h = 22;
        int expanded =
            (g_ps_selected_vuln_port == pr->port && pr->vuln_count > 0);
        if (expanded)
          row_h += pr->vuln_count * 16 + 8;

        if (ry2 + row_h >= list_y0) {
          /* Ana satir (zebra + hover + secili ton) */
          Rectangle rr = {rx + 4, ry2, result_w - 24, 21};
          int hov = CheckCollisionPointRec(GetMousePosition(), rr);
          Color rbg =
              hov ? COLOR_PANEL_HOVER
                  : ((i % 2 == 0) ? (Color){18, 18, 20, 255} : COLOR_SURFACE);
          if (expanded)
            rbg = ui_mix(rbg, COLOR_ACCENT2, 0.08f);
          DrawRectangleRec(rr, rbg);
          if (hov)
            DrawRectangle(rx + 4, ry2, 2, 21, ui_alpha(COLOR_ACCENT2, 160));

          /* Vuln sidebar (en kritik seviyeye gore renk) */
          if (pr->vuln_count > 0) {
            Color vc = COLOR_AMBER;
            for (int v = 0; v < pr->vuln_count; v++)
              if (strcmp(pr->vulns[v].severity, "CRITICAL") == 0) {
                vc = COLOR_RED;
                break;
              }
            DrawRectangle(rx + 6, ry2, 3, 21, vc);
          }

          char pb[16];
          snprintf(pb, sizeof(pb), "%d", pr->port);
          DrawTextC(pb, rx + 12, ry2 + 5, 10, COLOR_TEXT);

          const char *status_str = pr->status == PORT_OPEN       ? "open"
                                   : pr->status == PORT_FILTERED ? "filtered"
                                                                 : "open|flt";
          Color stc = pr->status == PORT_OPEN ? COLOR_GREEN : COLOR_AMBER;
          DrawCircle(rx + 55, ry2 + 10, 2.5f, stc);
          DrawTextC(status_str, rx + 60, ry2 + 5, 10, stc);

          int danger = (pr->port == 4444 || pr->port == 5555 ||
                        pr->port == 31337 || pr->port == 6667);
          DrawTextC(pr->service, rx + 120, ry2 + 5, 10,
                    danger ? COLOR_RED : COLOR_CYAN);

          /* Product/version (sutun genisligine sinirla) */
          char pv[80];
          if (pr->product[0] && pr->version[0])
            snprintf(pv, sizeof(pv), "%.30s %.15s", pr->product, pr->version);
          else if (pr->product[0])
            snprintf(pv, sizeof(pv), "%.45s", pr->product);
          else
            pv[0] = '\0';
          int max_pv_px = (result_w - 144 - 12) - 200;
          if (max_pv_px < 20)
            max_pv_px = 20;
          while (pv[0] && MeasureText(pv, 9) > max_pv_px &&
                 strlen(pv) > 1)
            pv[strlen(pv) - 1] = '\0';
          DrawTextC(pv, rx + 200, ry2 + 5, 9, COLOR_TEXT_DIM);

          /* Vuln count badge */
          if (pr->vuln_count > 0) {
            snprintf(pb, sizeof(pb), "%d", pr->vuln_count);
            int bww = MeasureText(pb, 9) + 10;
            Color bc = COLOR_AMBER;
            for (int v = 0; v < pr->vuln_count; v++)
              if (strcmp(pr->vulns[v].severity, "CRITICAL") == 0) {
                bc = COLOR_RED;
                break;
              }
            DrawRectangleRounded(
                (Rectangle){rx + result_w - 144, ry2 + 4, bww, 14}, 0.5f, 4,
                ui_alpha(bc, 50));
            DrawRectangleRoundedLinesEx(
                (Rectangle){rx + result_w - 144, ry2 + 4, bww, 14}, 0.5f, 4,
                1.0f, ui_alpha(bc, 120));
            DrawTextC(pb, rx + result_w - 140, ry2 + 5, 9, bc);
          }

          /* SSL badge */
          if (pr->is_ssl)
            DrawTextC("TLS", rx + result_w - 96, ry2 + 5, 9, COLOR_GREEN);

          snprintf(pb, sizeof(pb), "%.0fms", pr->rtt_ms);
          DrawTextC(pb, rx + result_w - 56, ry2 + 5, 9, COLOR_TEXT_SEC);

          /* Click: zafiyet detayini ac/kapa */
          if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT) &&
              pr->vuln_count > 0) {
            if (g_ps_selected_vuln_port == pr->port)
              g_ps_selected_vuln_port = -1;
            else
              g_ps_selected_vuln_port = pr->port;
          }

          /* Genisletilmis zafiyet detaylari */
          if (expanded) {
            int vy = ry2 + 24;
            for (int v = 0; v < pr->vuln_count; v++) {
              VulnerabilityNote *vn = &pr->vulns[v];
              Color sc2 = cve_severity_color(vn->severity);
              DrawRectangle(rx + 8, vy, result_w - 16, 15,
                            (Color){sc2.r / 6, sc2.g / 6, sc2.b / 6, 255});
              DrawRectangle(rx + 8, vy, 2, 15, sc2);

              int svw = MeasureText(vn->severity, 8) + 6;
              DrawRectangleRounded((Rectangle){rx + 16, vy + 2, svw, 11}, 0.5f,
                                   4, ui_alpha(sc2, 40));
              DrawTextC(vn->severity, rx + 19, vy + 3, 8, sc2);
              DrawTextC(vn->cve_id, rx + 20 + svw, vy + 3, 8, COLOR_TEXT);

              char desc_short[80];
              strncpy(desc_short, vn->description, 79);
              desc_short[79] = '\0';
              DrawTextC(desc_short,
                        rx + 20 + svw + MeasureText(vn->cve_id, 8) + 8, vy + 3,
                        8, COLOR_TEXT_DIM);
              vy += 16;
            }
          }
        }
        ry2 += row_h;
      }
      EndScissorMode();
      draw_custom_scrollbar(rx + result_w - 10, list_y0, 10, list_h, total_h,
                            &g_scroll_tool_ports);
    }
  }
}
