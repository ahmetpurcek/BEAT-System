/*
 * gui_app.c — uygulama yasam dongusu ve ana cizim dongusu
 *
 * Ashwire arayuz modulu.
 * Fonksiyon govipleri ve davranis DEGISTIRILMEDI; yalnizca dosya siniri,
 * include'lar ve paylasim icin extern/prototip bildirimleri duzenlendi.
 */
#include "gui_internal.h"

/* ===== Modul durumu ===== */
GuiTab g_active_tab = TAB_DASHBOARD;
static double g_aegis_last_tick = -10.0;

static int aegis_wl_set_cb(const char *ip, int add) {
  if (!ip || !ip[0]) return 0;
  int has = mon_list_has(ip);
  if (add && !has) return mon_list_toggle(ip) > 0 ? 1 : 0;
  if (!add && has) return mon_list_toggle(ip) == 0 ? 1 : 0;
  return 0;
}

/* ========== Public API ========== */
void gui_init(int width, int height) {
  (void)width;
  (void)height;

  /* Pencere: boyutlandirilabilir + MSAA */
  SetConfigFlags(FLAG_WINDOW_RESIZABLE | FLAG_MSAA_4X_HINT);
  InitWindow(1280, 720, "Ashwire");

  /* Masaustu / gorev cubugu pencere ikonu (brand/png/icon varsa yuklenir) */
  {
    const char *app_dir = GetApplicationDirectory();
    const char *icands[] = {
      TextFormat("%s../brand/png/icon/ashwire-icon-dark-256px.png", app_dir),
      TextFormat("%sbrand/png/icon/ashwire-icon-dark-256px.png", app_dir),
      "brand/png/icon/ashwire-icon-dark-256px.png",
      "../brand/png/icon/ashwire-icon-dark-256px.png",
    };
    for (int i = 0; i < (int)(sizeof(icands) / sizeof(icands[0])); i++) {
      if (FileExists(icands[i])) {
        Image icon = LoadImage(icands[i]);
        if (icon.data) {
          SetWindowIcon(icon);
          UnloadImage(icon);
        }
        break;
      }
    }
  }

  /* FLAG_WINDOW_MAXIMIZED bayragi raylib'de güvenilir çalışmıyor;
   * MaximizeWindow() ile açıkça maximize ediyoruz. */
  MaximizeWindow();
  SetWindowMinSize(800, 600);

  SetTargetFPS(30);

  /* raygui style — koyu gri / siyah tema */
  GuiSetStyle(DEFAULT, TEXT_SIZE, 12);
  GuiSetStyle(DEFAULT, BACKGROUND_COLOR, ColorToInt(COLOR_PANEL));
  GuiSetStyle(BUTTON, BASE_COLOR_NORMAL, ColorToInt(COLOR_SURFACE2));
  GuiSetStyle(BUTTON, BASE_COLOR_FOCUSED,
              ColorToInt(ui_mix(COLOR_SURFACE2, COLOR_ACCENT, 0.16f)));
  GuiSetStyle(BUTTON, BASE_COLOR_PRESSED,
              ColorToInt(ui_mix(COLOR_SURFACE2, COLOR_BG, 0.5f)));
  GuiSetStyle(BUTTON, TEXT_COLOR_NORMAL, ColorToInt(COLOR_TEXT));
  GuiSetStyle(BUTTON, TEXT_COLOR_FOCUSED, ColorToInt(COLOR_ACCENT));
  GuiSetStyle(BUTTON, TEXT_COLOR_PRESSED, ColorToInt(COLOR_ACCENT2));
  GuiSetStyle(BUTTON, BORDER_COLOR_NORMAL, ColorToInt(COLOR_BORDER));
  GuiSetStyle(BUTTON, BORDER_COLOR_FOCUSED,
              ColorToInt(ui_alpha(COLOR_ACCENT, 220)));
  GuiSetStyle(BUTTON, BORDER_WIDTH, 1);

  /* Filtre kutusu (GuiTextBox) koyu temaya uysun */
  GuiSetStyle(TEXTBOX, BASE_COLOR_NORMAL, ColorToInt(COLOR_SURFACE2));
  GuiSetStyle(TEXTBOX, BASE_COLOR_FOCUSED,
              ColorToInt(ui_mix(COLOR_SURFACE2, COLOR_ACCENT, 0.22f)));
  GuiSetStyle(TEXTBOX, BASE_COLOR_PRESSED,
              ColorToInt(ui_mix(COLOR_SURFACE2, COLOR_ACCENT, 0.22f)));
  GuiSetStyle(TEXTBOX, TEXT_COLOR_NORMAL, ColorToInt(COLOR_TEXT));
  GuiSetStyle(TEXTBOX, TEXT_COLOR_FOCUSED, ColorToInt(COLOR_ACCENT));
  GuiSetStyle(TEXTBOX, BORDER_COLOR_NORMAL, ColorToInt(COLOR_BORDER));
  GuiSetStyle(TEXTBOX, BORDER_COLOR_FOCUSED,
              ColorToInt(ui_alpha(COLOR_ACCENT, 220)));
  GuiSetStyle(TEXTBOX, BORDER_WIDTH, 1);

  /* TTF Font yukle ve yapilandir.
   * Yol calisma dizinine degil, calistirilabilir dosyanin konumuna gore
   * cozulur: boylece uygulama herhangi bir dizinden baslatilsa da
   * (ornek: proje kokunden ./build/ashwire) ayni gorunumu verir. */
  {
    const char *app_dir = GetApplicationDirectory();
    const char *candidates[] = {
      TextFormat("%s../assets/fonts/Roboto-Regular.ttf", app_dir),
      TextFormat("%sassets/fonts/Roboto-Regular.ttf", app_dir),
      "assets/fonts/Roboto-Regular.ttf",    /* CWD = proje koku */
      "../assets/fonts/Roboto-Regular.ttf", /* CWD = build/ (eski davranis) */
    };
    const char *font_path = 0;
    for (int i = 0; i < (int)(sizeof(candidates) / sizeof(candidates[0]));
         i++) {
      if (FileExists(candidates[i])) {
        font_path = candidates[i];
        break;
      }
    }
    if (font_path) {
      /* Türkçe glifler (ıİşŞğĞçÇöÖüÜ) ASCII'de yok; LoadFontEx'e codepoints
       * verilmezse yalnızca ASCII (ilk 250 glif) yüklenir ve Türkçe harfler
       * '?' olarak çizilir. Latin-1 Supplement + Latin Extended-A'yı (0xA0..
       * 0x017F) ve arayüzde kullanılan ek işaretleri açıkça istiyoruz. */
      int cps[0x0180 - 0x20 + 16];
      int n = 0;
      for (int cp = 0x20; cp < 0x7F; cp++)   cps[n++] = cp; /* ASCII */
      for (int cp = 0xA0; cp < 0x0180; cp++) cps[n++] = cp; /* Latin-1 + Ext-A */
      {
        static const int extras[] = {0x2013, 0x2014, 0x2018, 0x2019,
                                     0x201C, 0x201D, 0x2022, 0x2026,
                                     0x2190, 0x2192, 0x25B8};
        for (unsigned k = 0; k < sizeof(extras) / sizeof(extras[0]); k++)
          cps[n++] = extras[k];
      }
      g_custom_font = LoadFontEx(font_path, 64, cps, n);
      TraceLog(LOG_INFO, "FONT: %s yüklendi (%d glif)", font_path, n);
    } else {
      TraceLog(LOG_WARNING,
               "FONT: Roboto-Regular.ttf bulunamadı, varsayılan fonta düşülüyor");
    }
  }
  if (g_custom_font.texture.id > 0) {
    SetTextureFilter(g_custom_font.texture, TEXTURE_FILTER_BILINEAR);
    GuiSetFont(g_custom_font);
  }

  /* Kamera kesif/erisim/izleme modulu (backend + yuzeyler) */
  gui_camera_init();

  /* AEGIS izleme listesi kancalari */
  aegis_set_watchlist_hooks(mon_list_has, aegis_wl_set_cb);
}

void gui_cleanup(void) {
  gui_atlas_cleanup();
  gui_sonar_cleanup();
  dui_job_shutdown();
  gui_camera_cleanup();
  if (g_custom_font.texture.id > 0)
    UnloadFont(g_custom_font);
  CloseWindow();
}

int gui_should_close(void) { return WindowShouldClose(); }

Font  gui_font(void)  { return g_custom_font; }

float gui_scale(void) { return g_ui_scale; }

void gui_draw(void) {
  int monitor = GetCurrentMonitor();
  int m_height = GetMonitorHeight(monitor);
  if (m_height <= 0)
    m_height = GetScreenHeight();

  /* Monitor cozunurlugune gore olcek (720p -> 1.0, 1080p -> 1.5, 2K -> 2.0,
   * 4K -> 3.0). Text'lerin kucuk kalmamasi icin native DPI tarzi olcek. */
  g_ui_scale = (float)m_height / 720.0f;
  if (g_ui_scale < 0.8f)
    g_ui_scale = 0.8f;

  int W = GetScreenWidth();
  int H = GetScreenHeight();

  /* Mantiksal (Logical) ekran boyutunu hesapla */
  int V_WIDTH = (int)(W / g_ui_scale);
  int V_HEIGHT = (int)(H / g_ui_scale);

  /* Mouse koordinatlarini logical koordinatlara cevir */
  SetMouseScale(1.0f / g_ui_scale, 1.0f / g_ui_scale);
  SetMouseOffset(0, 0);

  /* Periyodik veri yenileme (her 2 saniye) */
  double now = GetTime();
  if (now - g_last_refresh > 2.0) {
    scanner_get_results(&g_scan);
    scanner_get_log(&g_scanlog);

    /* Arayuz degisti (enp6s0 dustu -> wlan0 kaldi): aktif izleme eski
       NIC'e takili kalmasin; yeni default-route arayuzunde yeniden
       baslat (spoof dahil). Tarayici her taramada local_iface'i
       canli gunceller. */
    if ((g_capture_all || g_capture_active_ip[0]) && g_scan.local_iface[0] &&
        g_capture_iface[0] && strcmp(g_capture_iface, g_scan.local_iface) != 0) {
      fprintf(stderr,
              "[GUI] Arayüz değişti: %s -> %s, izleme yeniden başlatılıyor\n",
              g_capture_iface, g_scan.local_iface);
      int was_all = g_capture_all;
      char saved_ip[MAX_IP_LEN];
      strncpy(saved_ip, g_capture_active_ip, MAX_IP_LEN - 1);
      capture_stop_all();
      if (was_all)
        capture_start_all();
      else if (saved_ip[0])
        capture_start_for(saved_ip);
    }

    ids_set_mac_context(g_scan.local_mac, g_scan.gateway_mac,
                        g_scan.gateway_ip, g_scan.local_ip);
    arp_block_set_context(g_scan.local_iface, g_scan.local_mac,
                          g_scan.gateway_ip, g_scan.gateway_mac,
                          g_scan.local_ip);
    blocklist_refresh();
    g_ids_alert_count =
        ids_get_alerts_snapshot(g_ids_alerts_snapshot, IDS_MAX_GUI_ALERTS);
    ids_rebuild_alert_view();
    if (g_capture_all) {
      /* Izleme listesi kapsami: yalnizca listedeki cihazlar spoof edilir.
       * Bos listede izleme zaten baslatilamaz (capture_start_all kapisi). */
      Device mondevs[MAX_DEVICES];
      int mcnt = 0;
      for (int mi = 0; mi < g_scan.device_count && mcnt < MAX_DEVICES; mi++)
        if (mon_list_has(g_scan.devices[mi].ip))
          mondevs[mcnt++] = g_scan.devices[mi];
      arp_spoof_sync_targets(mondevs, mcnt, g_scan.gateway_ip,
                             g_scan.local_ip);
    }
    g_last_refresh = now;
  }

  /* Kamera modulu: backend durum senkronizasyonu + stream yoklama */
  gui_camera_tick();

  /* AEGIS otonom mudahale motoru: her 0.5 sn'de tum sensorleri degerlendir + TTL */
  if (now - g_aegis_last_tick >= 0.5) {
    aegis_tick(&g_scan);
    blocklist_refresh();
    g_aegis_last_tick = now;
  }

  BeginDrawing();
  ClearBackground(COLOR_BG);

  /* Vektorel zoom islemini uygulayan kamera */
  Camera2D camera = {0};
  camera.zoom = g_ui_scale;
  BeginMode2D(camera);

  /* Metin secimi & sag-tik kopyalama menusu — kare basi hazirlik */
  ui_textsel_begin_frame(V_WIDTH, V_HEIGHT);

  /* Butun cizimler logical boyutlarda yapilir (birlesik HUD + sekmeler) */
  draw_header(V_WIDTH);

  switch (g_active_tab) {
  case TAB_DASHBOARD:
    draw_panel_dashboard(V_WIDTH, V_HEIGHT);
    break;
  case TAB_ATLAS:
    draw_panel_atlas(V_WIDTH, V_HEIGHT);
    break;
  case TAB_WARDEN:
    draw_panel_warden(V_WIDTH, V_HEIGHT);
    break;
  case TAB_SIPHON:
    draw_panel_siphon(V_WIDTH, V_HEIGHT);
    break;
  case TAB_SONAR:
    draw_panel_sonar(V_WIDTH, V_HEIGHT);
    break;
  case TAB_ARBITER:
    draw_panel_arbiter(V_WIDTH, V_HEIGHT);
    break;
  case TAB_AEGIS:
    draw_panel_aegis(V_WIDTH, V_HEIGHT);
    break;
  case TAB_SENTINEL:
    draw_panel_sentinel(V_WIDTH, V_HEIGHT);
    break;
  default:
    break;
  }

  /* Metin secimi vurgusu, sag-tik menusu ve kopyalama bildirimi (en ustte) */
  ui_textsel_end_frame(V_WIDTH, V_HEIGHT);

  EndMode2D();
  EndDrawing();

  /* Input state reset (sistem diger elemanlari etkilemesin diye) */
  SetMouseScale(1, 1);
}

void gui_select_device(const char *ip) {
  strncpy(g_selected_device_ip, ip, MAX_IP_LEN - 1);
  g_scroll_device_detail = 0;
}
