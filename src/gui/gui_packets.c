/*
 * gui_packets.c — paket izleme paneli + gorunum ring tamponlari
 *
 * src/gui.c'den bolunen BEAT System arayuz modulu.
 * Fonksiyon govipleri ve davranis DEGISTIRILMEDI; yalnizca dosya siniri,
 * include'lar ve paylasim icin extern/prototip bildirimleri duzenlendi.
 */
#include "gui_internal.h"

/* ===== Paket Izleme gorunum tamponu (delta akis) =====
 * Eski tasarim her 100 ms'de ring'in TAMAMINI (16K x ~14.5 KB ~ 237 MB)
 * global_lock altinda kopyaliyordu; capture thread'i bloke olup kernel
 * paket dusuruyor, liste titriyor, sayfa bosaliyor ve sayac geriye
 * gidiyordu. Yeni tasarim: yalnizca son cekilen paket numarasindan sonra
 * gelen paketler (delta) kopyalanir; tam yenileme yalnizca nesil/filtre/
 * hedef degisiminde yapilir. */
#define NM_DISPLAY_MAX 16384
#define NM_DELTA_MAX 512
#define NM_DELTA_BUDGET 2048
static PacketRecord nm_all_packets[NM_DISPLAY_MAX]; /* tam yenileme ara tamponu */

/* ===== Modul durumu ===== */
static float g_scroll_nm_flows = 0;
int g_selected_packet_num = -1;
static float g_scroll_pdu_detail = 0;
static int g_selected_layer = -1;
static float g_scroll_nm_devices = 0;    /* network monitor cihaz listesi scroll */
static char g_nm_target[MAX_IP_LEN] = {0}; /* network monitor secili hedef */
static int g_nm_prev_packet_count = 0;  /* auto-scroll icin onceki paket sayisi */
static int g_nm_auto_scroll = 1;        /* 1=en altta, otomatik kaydir */
int g_nm_flow_paused = 0;        /* Paket Izleme akis kilidi (izleme SURUYOR) */
int g_nm_flow_dirty = 1;         /* kilitli akis tek seferlik yenilensin mi */
static char g_pkt_filter[256];         /* display filtre ifadesi (Paket Izleme) */
static char g_pkt_filter_prev[256];    /* onceki ifade: degisiklik algilamak icin */
static int g_pkt_filter_active = 0;    /* filtre kutusu odakli mi (metin girisi) */
static int g_nm_hide_own_arp = 1;      /* kendi (spoof) ARP trafigini gizle (varsayilan acik) */
static int g_pcap_rec_fail = 0;        /* PCAP kayit baslatma hatasi (geri bildirim) */
static PacketRecord nm_all_packets[NM_DISPLAY_MAX]; /* tam yenileme ara tamponu */
static PacketRecord nm_dev_packets[NM_DISPLAY_MAX]; /* gorunum ring'i (kronolojik) */
static PacketRecord nm_delta_buf[NM_DELTA_MAX];     /* delta cekme tamponu */
static int nm_dpc = 0;          /* gorunum ring'indeki paket sayisi */
static int nm_dstart = 0;       /* gorunum ring'inin en eski elemani */
static int nm_cursor = 0;       /* son gorulen paket numarasi (delta) */
static unsigned nm_fm_gen = 0; /* son tam yenilemedeki ring nesli */
static double g_nm_last_refresh = 0.0; /* akis zaman esigi (throttle) */

/* ===== Dosya ici prototipler ===== */
static PacketRecord *nm_disp_get(int i);
static void nm_disp_append(const PacketRecord *p);
static int nm_filter_match(const PacketRecord *p, const char *own_mac, int have_own_mac);

/* Gorunum ring'indeki i. paket (kronolojik sirada) */
static PacketRecord *nm_disp_get(int i) {
  return &nm_dev_packets[(nm_dstart + i) % NM_DISPLAY_MAX];
}

/* Gorunum ring'ine paket ekle; doluysa en eskiyi at (tail -f semantigi) */
static void nm_disp_append(const PacketRecord *p) {
  int w = (nm_dstart + nm_dpc) % NM_DISPLAY_MAX;
  nm_dev_packets[w] = *p;
  if (nm_dpc < NM_DISPLAY_MAX)
    nm_dpc++;
  else
    nm_dstart = (nm_dstart + 1) % NM_DISPLAY_MAX;
}

/* Gorunum filtresi: kendi ARP trafigini gizle + hedef eslesmesi + display filtre */
static int nm_filter_match(const PacketRecord *p, const char *own_mac,
                           int have_own_mac) {
  if (g_nm_hide_own_arp && have_own_mac &&
      strcmp(p->src_mac, own_mac) == 0)
    return 0;
  if (strcmp(p->src_ip, g_nm_target) == 0 ||
      strcmp(p->dst_ip, g_nm_target) == 0 ||
      strcmp(p->src_mac, g_nm_target) == 0 ||
      strcmp(p->dst_mac, g_nm_target) == 0)
    return filter_engine_packet_matches(p, g_pkt_filter);
  return 0;
}

/* Metni piksel genisligine gore UTF-8 guvenli kirpar */
static void nm_clip_text(const char *in, char *out, size_t outsz, int maxw,
                         int size) {
  if (!out || outsz == 0) return;
  snprintf(out, outsz, "%s", in ? in : "");
  if (maxw <= 0) {
    out[0] = '\0';
    return;
  }
  while (out[0] && ui_text_w(out, size) > maxw) {
    size_t n = strlen(out);
    if (n <= 1) break;
    out[--n] = '\0';
    while (n > 0 && (((unsigned char)out[n - 1]) & 0xC0) == 0x80)
      out[--n] = '\0';
  }
}

/* ========== Paket Izleme ========== */
void draw_panel_packets(int W, int H) {
  int py = 86;
  int panel_h = H - py - 12;
  char buf[256];

  {
    int ctrl_w = 300;
    int result_w = W - 24 - ctrl_w - 8;

    /* --- Sol panel: Kontroller --- */
    int lx = 24;
    int lw = ctrl_w - 24; /* sol/sag esit 12px ic bosluk */
    DrawRoundedPanel((Rectangle){12, py, ctrl_w, panel_h}, COLOR_PANEL,
                     ui_alpha(COLOR_BORDER, 150));
    draw_panel_title(lx, py + 8, "Paket İzleme", 13, COLOR_ACCENT);

    int capture_for_this =
        (g_capture_all ||
         (g_capture_active_ip[0] && g_nm_target[0] &&
          strcmp(g_capture_active_ip, g_nm_target) == 0));

    /* Paket listesi gosterim karari: izleme DURDURULDUKTAN sonra da
       (IP secimi degismedigi surece) buffer'daki paketler gorunsun. */
    int show_packets = (g_capture_all || g_nm_target[0]);

    int cy = py + 44;

    /* --- Mod gostergesi (pcap / procfs / kapali) --- */
    {
      int mode = full_monitor_get_mode();
      const char *mstr = (mode == 2) ? "PCAP" : (mode == 1) ? "PROCFS" : "KAPALI";
      Color mc = (mode == 2) ? COLOR_GREEN
                : (mode == 1) ? COLOR_AMBER
                : (Color){120, 114, 108, 255};
      draw_led((float)(lx + 6), (float)(cy + 6), 4, mc, mode != 0);
      DrawTextC("Mod:", lx + 16, cy + 1, 9, COLOR_TEXT_DIM);
      DrawTextC(mstr, lx + 16 + ui_text_w("Mod:", 9) + 8, cy + 1, 9, mc);
      char ownm[MAX_MAC_LEN];
      if (full_monitor_own_mac(ownm, sizeof(ownm)) == 0) {
        DrawTextC(ownm, lx + lw - ui_text_w(ownm, 7), cy + 3, 7,
                  COLOR_TEXT_DIM);
      }
      cy += 18;
    }

    /* --- Hedef IP secimi (scrollable liste) --- */
    DrawTextC("Hedef:", lx, cy, 10, COLOR_TEXT_SEC);
    if (g_nm_target[0]) {
      int chip_x = lx + ui_text_w("Hedef:", 10) + 8;
      int chip_w = ui_text_w(g_nm_target, 10) + 16;
      int max_cw = (lx + lw) - chip_x;
      if (chip_w > max_cw) chip_w = max_cw;
      DrawRectangleRounded((Rectangle){(float)chip_x, (float)(cy - 3),
                                       (float)chip_w, 16},
                           0.4f, 4, COLOR_SELECTED);
      DrawRectangleRoundedLinesEx((Rectangle){(float)chip_x, (float)(cy - 3),
                                              (float)chip_w, 16},
                                  0.4f, 4, 1.0f, ui_alpha(COLOR_ACCENT, 80));
      DrawTextC(g_nm_target, chip_x + 8, cy, 10, COLOR_ACCENT);
    }
    cy += 18;

    int ip_list_h = 100;
    Rectangle ip_area = {(float)lx, (float)cy, (float)lw, (float)ip_list_h};
    DrawRectangleRounded(ip_area, 0.04f, 4, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx(ip_area, 0.04f, 4, 1.0f,
                                ui_alpha(COLOR_BORDER, 90));
    int item_h = 20;
    int ip_rows = g_mon_count; /* yalniz izleme listesi; "Tüm Ağ" satiri kaldirildi */
    float ip_max_scroll = ip_rows * item_h - ip_list_h;
    if (ip_max_scroll < 0)
      ip_max_scroll = 0;
    if (CheckCollisionPointRec(GetMousePosition(), ip_area)) {
      g_scroll_nm_devices -= GetMouseWheelMove() * 20;
      if (g_scroll_nm_devices < 0)
        g_scroll_nm_devices = 0;
      if (g_scroll_nm_devices > ip_max_scroll)
        g_scroll_nm_devices = ip_max_scroll;
    }
    BeginScissorModeScaled(ip_area.x, ip_area.y, ip_area.width, ip_area.height);
    /* "Tüm Ağ" satiri kaldirildi: liste yalnizca izleme listesindeki
     * cihazlari gosterir. "AĞI İZLE" (spoof) yalnizca arka plan
     * yakalamayi yonetir; paket listesi IP secilinceye kadar bos durur. */
    for (int i = 0; i < g_mon_count; i++) {
      int iy = cy + i * item_h - (int)g_scroll_nm_devices;
      if (iy + item_h < cy || iy > cy + ip_list_h)
        continue;
      Rectangle db = {(float)(lx + 2), (float)(iy + 1), (float)(lw - 16),
                      (float)(item_h - 2)};
      int sel = (strcmp(g_nm_target, g_mon_ips[i]) == 0);
      int hov = CheckCollisionPointRec(GetMousePosition(), db);
      if (sel)
        DrawRectangleRounded(db, 0.2f, 4, COLOR_SELECTED);
      else if (hov)
        DrawRectangleRounded(db, 0.2f, 4, COLOR_PANEL_HOVER);
      if (sel)
        DrawRectangle(db.x, db.y + 3, 3, db.height - 6, COLOR_ACCENT);
      DrawTextC(g_mon_ips[i], db.x + 10, db.y + 4, 10,
                sel ? COLOR_ACCENT : COLOR_TEXT);
      if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        /* Hedef degisti: izleme SURUYOR, yalnizca gorunum filtresi degisir */
        strncpy(g_nm_target, g_mon_ips[i], MAX_IP_LEN - 1);
        g_selected_packet_num = -1;
        g_nm_prev_packet_count = 0;
        g_nm_auto_scroll = 1;
        g_scroll_nm_flows = 0;
        g_nm_flow_dirty = 1;
      }
    }
    if (g_mon_count == 0)
      DrawTextC("Liste boş: izleme listesine cihaz ekleyin.",
                lx + 6, cy + item_h - 2, 8, ui_alpha(COLOR_TEXT_DIM, 160));
    EndScissorMode();
    draw_custom_scrollbar(ip_area.x + ip_area.width - 10, ip_area.y, 10,
                          ip_list_h, ip_rows * item_h,
                          &g_scroll_nm_devices);
    cy += ip_list_h + 8;

    DrawRectangle(lx, cy, lw, 1, ui_alpha(COLOR_BORDER, 140));
    cy += 8;

    /* --- Paket akisi kontrolleri (izleme yalnizca Alarm Merkezi'nden durur) --- */
    if (g_capture_all || g_capture_active_ip[0]) {
      draw_led(30, cy + 8, 4, COLOR_GREEN, 1);
      DrawTextC("Trafik İzleniyor", 38, cy + 3, 10, COLOR_GREEN);
      DrawTextC(g_capture_all ? "Tüm Ağ" : g_nm_target,
                38 + ui_text_w("Trafik İzleniyor", 10) + 10, cy + 3, 10,
                COLOR_TEXT_SEC);
      cy += 18;
      const char *flbl = g_nm_flow_paused ? "Devam Et" : "Durdur";
      int fbw = ui_text_w(flbl, 12) + 48;
      if (fbw < 130) fbw = 130;
      if (fbw > 180) fbw = 180;
      if (GuiButton((Rectangle){24, cy, fbw, 26}, flbl)) {
        g_nm_flow_paused = !g_nm_flow_paused;
        g_nm_flow_dirty = 1;
      }
      cy += 30;
    } else if (g_nm_target[0] == '\0') {
      DrawTextC("Bir hedef IP seçin.", 24, cy + 4, 11, COLOR_TEXT_DIM);
      cy += 20;
    } else {
      /* Izleme pasif: once izleme listesine cihaz eklenmeli */
      DrawTextC("İzleme pasif — önce izleme listesine",
                24, cy + 2, 9, COLOR_TEXT_DIM);
      DrawTextC("cihaz ekleyin, sonra AĞI İZLE.",
                24, cy + 14, 9, COLOR_TEXT_DIM);
      cy += 28;
    }

    /* --- MITM / ARP spoof saglik paneli (root, forward, zehirleme durumu) --- */
    if (capture_for_this || g_capture_all) {
      int spoof_on = arp_spoof_is_running();
      int mitm = arp_spoof_get_full_mitm();
      int pcount = arp_spoof_get_partner_count();
      int fwd4 = arp_spoof_ip_forward_status();
      int fwd6 = arp_spoof_ipv6_forward_status();
      int wlan = (g_scan.local_iface[0] == 'w' && g_scan.local_iface[1] == 'l');

      DrawRectangle(lx, cy, lw, 1, ui_alpha(COLOR_BORDER, 140));
      cy += 8;

      if (spoof_on) {
        draw_led(30, cy + 7, 3, COLOR_GREEN, 1);
        DrawTextC("ARP SPOOF: AKTIF", 38, cy + 2, 9, COLOR_GREEN);
      } else {
        draw_led(30, cy + 7, 3, COLOR_RED, 1);
        DrawTextC("ARP SPOOF: KAPALI", 38, cy + 2, 9, COLOR_RED);
      }
      cy += 16;

      if (mitm) {
        snprintf(buf, sizeof(buf), "TAM MITM: hedef <-> %d cihaz zehirli", pcount);
        DrawTextC(buf, 24, cy, 8, COLOR_CYAN);
      } else if (g_capture_all) {
        snprintf(buf, sizeof(buf), "%d cihaz gateway üzerinden zehirli",
                 arp_spoof_get_target_count());
        DrawTextC(buf, 24, cy, 8, COLOR_TEXT_SEC);
      }
      cy += 14;

      snprintf(buf, sizeof(buf), "IP forward: v4 %s | v6 %s",
               fwd4 == 1 ? "AÇIK" : (fwd4 == 0 ? "KAPALI" : "?"),
               fwd6 == 1 ? "AÇIK" : (fwd6 == 0 ? "KAPALI" : "?"));
      DrawTextC(buf, 24, cy, 8, fwd4 == 1 ? COLOR_TEXT_SEC : COLOR_AMBER);
      cy += 14;

      if (!spoof_on) {
        DrawTextC("Root / cap_net_raw gerekli - ARP spoof açılamadı.", 24, cy,
                  8, COLOR_RED);
        cy += 14;
      }
      if (wlan) {
        DrawTextC("Wi-Fi yönetim modu: karşı cihaz kareleri 1'e 1 görünmez!",
                  24, cy, 8, COLOR_AMBER);
        cy += 14;
        DrawTextC("Ethernet + SPAN/rogue AP önerilir.", 24, cy, 8,
                  COLOR_TEXT_DIM);
        cy += 14;
      }
      cy += 4;
    }

    DrawRectangle(lx, cy, lw, 1, ui_alpha(COLOR_BORDER, 140));
    cy += 8;

    /* --- Kendi ARP trafigini gizle (toggle) + PCAP disk kaydi --- */
    if (capture_for_this) {
      Rectangle tog = {(float)lx, (float)cy, (float)lw, 20};
      int th = CheckCollisionPointRec(GetMousePosition(), tog);
      Rectangle box = {28, cy + 5, 10, 10};
      if (g_nm_hide_own_arp) {
        DrawRectangleRounded(box, 0.25f, 4, COLOR_GREEN);
        /* Tik isareti (font ASCII sinirinda, cizgi ile ciz) */
        DrawLine((int)box.x + 2, (int)box.y + 6, (int)box.x + 5,
                 (int)box.y + 9, COLOR_TERMINAL_BG);
        DrawLine((int)box.x + 5, (int)box.y + 9, (int)box.x + 9,
                 (int)box.y + 3, COLOR_TERMINAL_BG);
      } else {
        DrawRectangleRoundedLinesEx(box, 0.25f, 4, 1.0f,
                                    ui_alpha(COLOR_BORDER, 150));
      }
      DrawTextC("Kendi ARP trafiğini gizle", 44, cy + 4, 9,
                th ? COLOR_TEXT : COLOR_TEXT_SEC);
      if (th && IsMouseButtonPressed(MOUSE_BUTTON_LEFT))
        g_nm_hide_own_arp = !g_nm_hide_own_arp;
      cy += 24;

      if (full_monitor_pcap_record_is_active()) {
        draw_led(32, cy + 9, 4, COLOR_RED, 1);
        int kbw = ui_text_w("Kaydı Durdur", 12) + 28;
        if (kbw < 110) kbw = 110;
        if (kbw > 160) kbw = 160;
        if (GuiButton((Rectangle){44, cy, kbw, 22}, "Kaydı Durdur")) {
          full_monitor_pcap_record_stop();
          g_pcap_rec_fail = 0;
        }
        unsigned long long rb = full_monitor_pcap_record_bytes();
        snprintf(buf, sizeof(buf), "%.1f KB", rb / 1024.0);
        DrawTextC(buf, 44 + kbw + 8, cy + 6, 9, COLOR_GREEN);
        char pp[200], pfit[200];
        full_monitor_pcap_record_path(pp, sizeof(pp));
        nm_clip_text(pp[0] ? pp : "/tmp/beat_system.pcap", pfit, sizeof(pfit),
                     ctrl_w - 28, 7);
        DrawTextC(pfit, 24, cy + 24, 7, COLOR_TEXT_DIM);
        cy += 36;
      } else {
        int pbw = ui_text_w("PCAP Kaydet", 12) + 48;
        if (pbw < 130) pbw = 130;
        if (pbw > 180) pbw = 180;
        if (GuiButton((Rectangle){24, cy, pbw, 22}, "PCAP Kaydet")) {
          if (full_monitor_pcap_record_start("/tmp/beat_system.pcap") != 0)
            g_pcap_rec_fail = 1;
          else
            g_pcap_rec_fail = 0;
        }
        DrawTextC("İzleme aktifken tüm trafiği .pcap dosyasına kaydeder", 24,
                  cy + 24, 7, COLOR_TEXT_DIM);
        if (g_pcap_rec_fail) {
          DrawTextC("Kayıt için önce bir izleme başlatın!", 24, cy + 34, 7,
                    COLOR_RED);
          cy += 44;
        } else {
          cy += 32;
        }
      }
      cy += 8;
    }

    /* --- Yakalanan paket ozeti --- */
    /* Gorunum tamponu ve yardimcilar dosya kapsaminda tanimli (yukarida):
     * delta akis + tam yenileme karari orada yonetilir. */

    /* Kendi (spoof) ARP trafigini gizleme icin kendi MAC'imiz */
    char own_mac_buf[MAX_MAC_LEN] = "";
    int have_own_mac =
        (full_monitor_own_mac(own_mac_buf, sizeof(own_mac_buf)) == 0);

    int c0 = full_monitor_packet_count(); /* ring'deki mevcut paket sayisi */
    /* Akis yenileme: pcap modunda (mode==2) yalnizca DELTA paketler kopyalanir
     * (kucuk, kilit kisa); tam yenileme yalnizca nesil degisimi, filtre/hedef
     * degisimi veya duraklatma/resume'de yapilir. Fallback modda (mode==1)
     * eski 10 Hz tam yenileme korunur (procnet ring'i 2 sn'de sifirlanir,
     * delta guvenilmez).
     * DURDUR tusu akisi dondurur (yakalama arka planda surer): kilitliyken
     * yalnizca dirty=1 ise bir kez yenilenir, diger karelerde gorunum
     * ring'ine dokunulmaz; Devam Et dirty=1 ile tam yenileme yapar. */
    int nm_do_full = 0;
    if (show_packets && g_nm_target[0]) {
      unsigned gencur = full_monitor_generation();
      if (gencur != nm_fm_gen) {
        g_nm_flow_dirty = 1;
        nm_fm_gen = gencur;
      }
      int mode = full_monitor_get_mode();
      double nowt = GetTime();
      if (mode == 2 && !g_nm_flow_dirty && !g_nm_flow_paused) {
        /* Surekli delta akisi: kare basina NM_DELTA_BUDGET pakete kadar */
        int budget = NM_DELTA_BUDGET;
        while (budget > 0) {
          int want = (budget < NM_DELTA_MAX) ? budget : NM_DELTA_MAX;
          int got = full_monitor_get_new_packets(&nm_cursor, nm_delta_buf, want);
          if (got <= 0) break;
          for (int i = 0; i < got; i++) {
            if (nm_filter_match(&nm_delta_buf[i], own_mac_buf, have_own_mac))
              nm_disp_append(&nm_delta_buf[i]);
          }
          budget -= got;
        }
        g_nm_last_refresh = nowt;
      } else if ((mode != 0 || g_nm_flow_dirty) &&
                 (!g_nm_flow_paused || g_nm_flow_dirty)) {
        /* Tam yenileme: throttle 0.1 sn (fallback modda eski davranis).
         * Duraklatilmis akis yalnizca dirty'de tek seferlik yenilenir. */
        if (g_nm_flow_dirty ||
            (!g_nm_flow_paused && (nowt - g_nm_last_refresh) >= 0.1)) {
          nm_do_full = 1;
          g_nm_last_refresh = nowt;
        }
      }
      /* mode==0 (kapali) veya duraklatilmis ve !dirty: donmus gorunum */
    } else {
      nm_dpc = 0;
      nm_dstart = 0;
      nm_cursor = 0;
      g_nm_flow_dirty = 1; /* sekme tekrar acilinca tam yenileme */
    }
    if (nm_do_full) {
      g_nm_flow_dirty = 0;
      nm_dpc = 0;
      nm_dstart = 0;
      int c = full_monitor_get_packets(nm_all_packets, NM_DISPLAY_MAX, 0);
      /* Kronolojik (eski->yeni) tara; eslesenleri gorunum ring'ine ekle.
       * Ring tasarsa en yeni NM_DISPLAY_MAX eslesme kalir. */
      for (int i = 0; i < c; i++) {
        if (nm_filter_match(&nm_all_packets[i], own_mac_buf, have_own_mac))
          nm_disp_append(&nm_all_packets[i]);
      }
      nm_cursor = (c > 0) ? nm_all_packets[c - 1].packet_number : 0;
    }

    if (show_packets) {
      draw_dot_label(24, cy, COLOR_GREEN, "Toplam: ", 10, COLOR_TEXT_DIM);
      snprintf(buf, sizeof(buf), "%d paket", nm_dpc);
      if (g_pkt_filter[0]) snprintf(buf + strlen(buf), sizeof(buf) - strlen(buf), " (filtre)");
      int d = ui_text_w("Toplam: ", 10);
      DrawTextC(buf, 24 + d + 14, cy, 10, COLOR_GREEN);
      if (g_nm_flow_paused) {
        DrawTextC("AKIŞ DURAKLATILDI - izleme arka planda sürüyor", 24,
                  cy + 12, 8, COLOR_AMBER);
      } else if (!capture_for_this) {
        char st[128];
        snprintf(st, sizeof(st), "DURDURULDU - buffer korundu (%d kalan)", c0);
        DrawTextC(st, 24, cy + 12, 8, COLOR_AMBER);
      }
    } else if (g_nm_target[0]) {
      DrawTextC("İzleme başlatılmadı.", 24, cy, 10, COLOR_TEXT_DIM);
    }
    cy += 24;

    /* Sol panel alt bilgi alani (paket turu legendi) */
    if (show_packets) {
      int ly = py + panel_h - 100;
      DrawRectangle(lx, ly, lw, 1, ui_alpha(COLOR_BORDER, 120));
      DrawTextC("AKTİVİTE (son 12)", lx, ly + 8, 8, COLOR_TEXT_DIM);

      char slots[512];
      int nslots = full_monitor_activity_slots(slots, sizeof(slots));
      static const char *atoks[12];
      int nt = 0;
      {
        char *p = slots;
        while (p && *p && nt < 12) {
          char *comma = strchr(p, ',');
          if (comma) *comma = '\0';
          if (*p) atoks[nt++] = p;
          if (!comma) break;
          p = comma + 1;
        }
      }
      /* En yeni aktivite sagda olacak sekilde 12 nokta */
      for (int i = 0; i < 12; i++) {
        int idx = nt - 1 - i;
        int sx = 24 + i * 14 + 3;
        Color sc = (Color){58, 56, 54, 255};
        if (idx >= 0) {
          const char *pr = atoks[idx] ? strrchr(atoks[idx], '|') : NULL;
          pr = pr ? pr + 1 : "";
          sc = (idx < nslots) ? proto_color(pr) : (Color){58, 56, 54, 255};
        }
        DrawCircle(sx, ly + 22, 3.5f, sc);
      }
      if (nt > 0 && atoks[0]) {
        char ipx[128], afit[256];
        size_t plen = strcspn(atoks[0], "|");
        if (plen >= sizeof(ipx)) plen = sizeof(ipx) - 1;
        memcpy(ipx, atoks[0], plen);
        ipx[plen] = '\0';
        snprintf(buf, sizeof(buf), "son: %s (aktif %d)", ipx, nslots);
        nm_clip_text(buf, afit, sizeof(afit), ctrl_w - 28, 7);
        DrawTextC(afit, 24, ly + 30, 7, COLOR_TEXT_DIM);
      }

      /* PROTO legend */
      DrawTextC("PROTO", 24, ly + 46, 8, COLOR_TEXT_DIM);
      const char *pl[] = {"TCP", "UDP", "DNS", "ARP", "ICMP"};
      Color pc[] = {COLOR_CYAN, COLOR_ACCENT2, COLOR_GREEN, COLOR_AMBER,
                    COLOR_RED};
      int px2 = 24;
      for (int p = 0; p < 5; p++) {
        DrawCircle(px2 + 3, ly + 63, 2.5f, pc[p]);
        DrawTextC(pl[p], px2 + 9, ly + 57, 8, COLOR_TEXT_SEC);
        px2 += ui_text_w(pl[p], 8) + 20;
        if (px2 > 12 + ctrl_w - 24)
          break;
      }
    }

    /* --- Sag panel: Paket listesi ve detay --- */
    int rx = 12 + ctrl_w + 8;
    DrawRoundedPanel((Rectangle){rx, py, result_w, panel_h}, COLOR_PANEL,
                     ui_alpha(COLOR_BORDER, 150));

    if (g_nm_target[0]) {
      snprintf(buf, sizeof(buf), "Trafik: %s", g_nm_target);
      draw_panel_title(rx + 12, py + 8, buf, 13, COLOR_ACCENT);
    } else {
      /* Hedef secilmeden liste akmaz; baslik da "Paket Listesi" kalir.
       * Spoof/tum-ag durumu sol paneldeki "Trafik İzleniyor" satiriyla
       * aynen gorunur. */
      draw_panel_title(rx + 12, py + 8, "Paket Listesi", 13, COLOR_ACCENT);
    }
    /* SPAN / port mirror tespiti: yabanci MAC kaynakli kareler yuksekse uyar */
    if (capture_for_this && full_monitor_mirror_suspected()) {
      char mbuf[96];
      snprintf(mbuf, sizeof(mbuf), "MIRROR? yabancı:%d",
               full_monitor_get_foreign_frame_count());
      draw_badge(rx + 150, py + 7, mbuf, 8, COLOR_AMBER);
    }
    if (g_selected_packet_num != -1) {
      Rectangle back_btn = {rx + result_w - 80, py + 5, 70, 18};
      if (GuiButton(back_btn, "Geri Dön")) {
        g_selected_packet_num = -1;
        g_scroll_pdu_detail = 0;
      }
    }

    int hdr_y = py + 28;
    DrawRectangle(rx + 4, hdr_y, result_w - 8, 1, ui_alpha(COLOR_BORDER, 160));


    if (g_selected_packet_num == -1) {
      /* --- Paket Listesi Gorunumu --- */
      int tbl_y = hdr_y + 4;

      /* --- Wireshark-tarzi display filtre cubugu --- */
      int fv = (g_pkt_filter[0] == '\0') ||
               filter_engine_expr_valid(g_pkt_filter);
      int fb_y = tbl_y + 3;
      Rectangle fbb = {rx + 54, fb_y, result_w - 54 - 86, 24};
      DrawTextC("Filtre:", rx + 10, fb_y + 7, 11, COLOR_TEXT_SEC);

      /* Odak yonetimi: kutuya tiklayinca yazi girisi baslar, disari
         tiklayinca veya Enter/Tab ile biter */
      if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        if (CheckCollisionPointRec(GetMousePosition(), fbb))
          g_pkt_filter_active = 1;
        else
          g_pkt_filter_active = 0;
      }
      GuiTextBox(fbb, g_pkt_filter, (int)sizeof(g_pkt_filter),
                 g_pkt_filter_active != 0);
      if (IsKeyPressed(KEY_ENTER) || IsKeyPressed(KEY_TAB))
        g_pkt_filter_active = 0;

      /* Ifade degisti: kaydirma ve auto-scroll durumunu sifirla */
      if (strcmp(g_pkt_filter, g_pkt_filter_prev) != 0) {
        strncpy(g_pkt_filter_prev, g_pkt_filter,
                sizeof(g_pkt_filter_prev) - 1);
        g_pkt_filter_prev[sizeof(g_pkt_filter_prev) - 1] = '\0';
        g_scroll_nm_flows = 0;
        g_nm_auto_scroll = 1;
        g_nm_prev_packet_count = 0;
        g_nm_flow_dirty = 1;
      }

      /* Gecersiz ifade: kirmizi cerceve + panel usti uyari yazisi */
      if (!fv) {
        DrawRectangleLinesEx(fbb, 1, COLOR_RED);
        DrawTextC("Geçersiz ifade", rx + result_w - 170, py + 10, 9,
                  COLOR_RED);
      }

      /* Temizle: filtre + scroll/Secim sifirlanir VE paket buffer'i
       * gercekten bosaltilir (ring + istatistik + aktivite). Aksi halde
       * buton yalnizca filtre kutusunu temizliyor, liste dolu kaliyordu. */
      if (GuiButton((Rectangle){rx + result_w - 78, fb_y, 70, 24}, "Temizle")) {
        full_monitor_clear();
        g_pkt_filter[0] = '\0';
        g_pkt_filter_prev[0] = '\0';
        g_pkt_filter_active = 0;
        g_scroll_nm_flows = 0;
        g_nm_auto_scroll = 1;
        g_nm_prev_packet_count = 0;
        g_selected_packet_num = -1;
        g_scroll_pdu_detail = 0;
        g_nm_flow_dirty = 1;
      }

      tbl_y += 32; /* filtre cubugunun altindan tablo baslar */
      DrawRectangle(rx + 4, tbl_y, result_w - 8, 16, COLOR_SURFACE2);
      DrawTextC("No", rx + 8, tbl_y + 3, 9, COLOR_TEXT_DIM);
      DrawTextC("Zaman", rx + 56, tbl_y + 3, 9, COLOR_TEXT_DIM);
      DrawTextC("Kaynak", rx + 108, tbl_y + 3, 9, COLOR_TEXT_DIM);
      DrawTextC("Hedef", rx + 212, tbl_y + 3, 9, COLOR_TEXT_DIM);
      DrawTextC("Proto", rx + 316, tbl_y + 3, 9, COLOR_TEXT_DIM);
      DrawTextC("Len", rx + 372, tbl_y + 3, 9, COLOR_TEXT_DIM);
      DrawTextC("Bilgi", rx + 414, tbl_y + 3, 9, COLOR_TEXT_DIM);
      tbl_y += 18;

      if (nm_dpc == 0) {
        const char *msg;
        if (!g_nm_target[0])
          msg = "Bir hedef IP seçin."; /* Port Tarayici davranisi: once hedef */
        else if (!capture_for_this)
          msg = "İzleme başlatılmadı.";
        else if (g_pkt_filter[0])
          msg = "Filtreye uyan paket yok.";
        else
          msg = "Henüz paket yakalanmadı.";
        int mw = ui_text_w(msg, 12);
        DrawTextC(msg, rx + result_w / 2 - mw / 2, py + panel_h / 2, 12,
                  COLOR_TEXT_SEC);
      } else {
        int lh = panel_h - (tbl_y - py) - 4;
        float ms = nm_dpc * 18 - lh;
        if (ms < 0)
          ms = 0;
        /* Liste kisalirsa (filtre/tam yenileme) scroll ust siniri asili
         * kalmasin: aksi halde gorunum bos sayfa gosterir. */
        if (g_scroll_nm_flows > ms)
          g_scroll_nm_flows = ms;

        /* Wireshark tarzi auto-scroll: eger kullanici en alttaysa yeni
           paketler geldiginde otomatik asagiya kaydir */
        float scroll_threshold = 4.0f; /* px tolerans */

        Rectangle fa = {rx, tbl_y, result_w, lh};
        float wheel = GetMouseWheelMove();
        if (CheckCollisionPointRec(GetMousePosition(), fa) && wheel != 0.0f) {
          g_scroll_nm_flows -= wheel * 25;
          if (g_scroll_nm_flows < 0)
            g_scroll_nm_flows = 0;
          if (g_scroll_nm_flows > ms)
            g_scroll_nm_flows = ms;
          /* Kullanici yukari scroll yaptiysa auto-scroll kapat */
          g_nm_auto_scroll = (g_scroll_nm_flows >= ms - scroll_threshold);
        }

        /* Yeni paket geldiyse ve auto-scroll aktifse en alta kaydir */
        if (nm_dpc > g_nm_prev_packet_count && g_nm_auto_scroll && ms > 0) {
          g_scroll_nm_flows = ms;
        }
        /* En altta olup olmadigini tekrar kontrol et */
        if (g_scroll_nm_flows >= ms - scroll_threshold) {
          g_nm_auto_scroll = 1;
        }
        g_nm_prev_packet_count = nm_dpc;
        BeginScissorModeScaled(rx, tbl_y, result_w, lh);
        for (int i = 0; i < nm_dpc; i++) {
          int iy = tbl_y + i * 18 - (int)g_scroll_nm_flows;
          if (iy + 18 < tbl_y || iy > tbl_y + lh)
            continue;
          PacketRecord *p = nm_disp_get(i);

          Rectangle pr = {rx + 4, iy, result_w - 24, 17};
          int hover = CheckCollisionPointRec(GetMousePosition(), pr);
          Color rbg =
              hover ? COLOR_PANEL_HOVER
                    : ((i % 2 == 0) ? (Color){18, 18, 20, 255} : COLOR_SURFACE);
          DrawRectangleRec(pr, rbg);

          Color pc = proto_color(p->protocol);

          char sbuf[32];
          snprintf(sbuf, sizeof(sbuf), "%d", p->packet_number);
          DrawTextC(sbuf, rx + 8, iy + 3, 9, COLOR_TEXT_DIM);
          /* Gerçek saat (HH:MM:SS): eski kod epoch'un yalnizca saniyelik
           * kesrini bastigi icin "0.52" gibi anlamsiz sayilar gorunuyordu */
          {
            time_t ts = (time_t)p->timestamp;
            struct tm *lt = localtime(&ts);
            if (lt)
              snprintf(sbuf, sizeof(sbuf), "%02d:%02d:%02d",
                       lt->tm_hour, lt->tm_min, lt->tm_sec);
            else
              sbuf[0] = '\0';
          }
          DrawTextC(sbuf, rx + 56, iy + 3, 9, COLOR_TEXT_SEC);

          DrawTextC(p->src_ip[0] ? p->src_ip : p->src_mac, rx + 108, iy + 3, 9,
                    COLOR_TEXT);
          DrawTextC(p->dst_ip[0] ? p->dst_ip : p->dst_mac, rx + 212, iy + 3, 9,
                    COLOR_TEXT);

          DrawTextC(p->protocol, rx + 316, iy + 3, 9, pc);

          snprintf(sbuf, sizeof(sbuf), "%d", p->length);
          DrawTextC(sbuf, rx + 372, iy + 3, 9, COLOR_TEXT_SEC);

          char infoshort[128], infofit[128];
          strncpy(infoshort, p->info, 127);
          infoshort[127] = '\0';
          for (int c = 0; c < 127 && infoshort[c]; c++)
            if (infoshort[c] == '\n' || infoshort[c] == '\r')
              infoshort[c] = ' ';
          /* Bilgi sutununu scroll cubuguna tasmayacak sekilde kisalt */
          int max_info_px = (int)((rx + result_w - 30) - (rx + 414));
          if (max_info_px < 20)
            max_info_px = 20;
          nm_clip_text(infoshort, infofit, sizeof(infofit), max_info_px, 9);
          DrawTextC(infofit, rx + 414, iy + 3, 9, COLOR_TEXT_DIM);

          if (hover && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
            g_selected_packet_num = p->packet_number;
            g_scroll_pdu_detail = 0;
            g_selected_layer = -1;
          }
        }
        EndScissorMode();
        draw_custom_scrollbar(rx + result_w - 10, tbl_y, 10, lh,
                              nm_dpc * 18, &g_scroll_nm_flows);
      }
    }

    else {
      PacketRecord *sel_p = NULL;
      for (int i = 0; i < nm_dpc; i++) {
        if (nm_disp_get(i)->packet_number == g_selected_packet_num) {
          sel_p = nm_disp_get(i);
          break;
        }
      }

      if (!sel_p) {
        g_selected_packet_num = -1;
      } else {
        /* Ustte sabit paket bilgi cipi; detay bunun altinda kayar */
        int chip_h = 26;
        int view_y = hdr_y + 4 + chip_h;
        int lh = panel_h - (view_y - py) - 4;

        /* Detay scroll limiti hesabi */
        int d_y = 0;
        for (int i = 0; i < sel_p->layer_count; i++) {
          d_y += 24;
          if (g_selected_layer == i) {
            int lines = 1;
            for (int c2 = 0; sel_p->layers[i].fields[c2]; c2++)
              if (sel_p->layers[i].fields[c2] == '\n')
                lines++;
            d_y += lines * 14 + 10;
          }
        }
        d_y += 30;
        d_y += ((sel_p->raw_len + 15) / 16) * 14 + 10;
        float ms_pdu = d_y - lh;
        if (ms_pdu < 0)
          ms_pdu = 0;

        Rectangle da = {rx, view_y, result_w, lh};
        if (CheckCollisionPointRec(GetMousePosition(), da)) {
          g_scroll_pdu_detail -= GetMouseWheelMove() * 25;
          if (g_scroll_pdu_detail < 0)
            g_scroll_pdu_detail = 0;
          if (g_scroll_pdu_detail > ms_pdu)
            g_scroll_pdu_detail = ms_pdu;
        }

        /* Paket bilgi cipi */
        snprintf(buf, sizeof(buf), "Paket #%d  |  %s  |  %d bayt",
                 sel_p->packet_number, sel_p->protocol, sel_p->length);
        int cw2 = ui_text_w(buf, 9) + 16;
        DrawRectangleRounded((Rectangle){rx + 12, hdr_y + 6, cw2, 16}, 0.5f, 4,
                             ui_alpha(COLOR_ACCENT, 22));
        DrawRectangleRoundedLinesEx(
            (Rectangle){rx + 12, hdr_y + 6, cw2, 16}, 0.5f, 4, 1.0f,
            ui_alpha(COLOR_ACCENT, 60));
        DrawTextC(buf, rx + 20, hdr_y + 8, 9, COLOR_TEXT_SEC);

        BeginScissorModeScaled(rx, view_y, result_w, lh);
        int cy2 = view_y - (int)g_scroll_pdu_detail;

        for (int i = 0; i < sel_p->layer_count; i++) {
          PduLayer *l = &sel_p->layers[i];

          Rectangle lr = {rx + 8, cy2, result_w - 28, 22};
          int hover = CheckCollisionPointRec(GetMousePosition(), lr);
          DrawRectangleRounded(lr, 0.06f, 4,
                               hover ? COLOR_PANEL_HOVER : COLOR_SURFACE);
          DrawRectangleRoundedLinesEx(lr, 0.06f, 4, 1.0f,
                                      ui_alpha(COLOR_BORDER, 140));

          /* Katman turune gore renkli ikon kutusu (ac/kapa durumu) */
          Color lc = COLOR_TEXT_SEC;
          if (strncmp(l->name, "Eth", 3) == 0)
            lc = COLOR_AMBER;
          else if (strncmp(l->name, "IP", 2) == 0)
            lc = COLOR_ACCENT;
          else if (strncmp(l->name, "TCP", 3) == 0)
            lc = COLOR_CYAN;
          else if (strncmp(l->name, "UDP", 3) == 0)
            lc = COLOR_ACCENT2;
          DrawRectangleRounded((Rectangle){lr.x + 4, lr.y + 3, 16, 16}, 0.3f,
                               4, ui_alpha(lc, 40));
          DrawTextC(g_selected_layer == i ? "-" : "+", lr.x + 8, lr.y + 4, 11,
                    lc);

          char lhead[512], lhfit[512];
          snprintf(lhead, sizeof(lhead), "%s: %s", l->name, l->summary);
          /* Uzun ozetler scroll cubugunun altina girmesin */
          int max_lh = (int)((rx + result_w - 34) - (lr.x + 26));
          if (max_lh < 20)
            max_lh = 20;
          nm_clip_text(lhead, lhfit, sizeof(lhfit), max_lh, 11);
          DrawTextC(lhfit, lr.x + 26, lr.y + 6, 11, lc);

          if (hover && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
            if (g_selected_layer == i)
              g_selected_layer = -1;
            else
              g_selected_layer = i;
          }
          cy2 += 24;

          if (g_selected_layer == i) {
            /* Genisletilmis alan: ayrac cizgisi + alan satirlari */
            DrawRectangle(rx + 8, cy2, result_w - 28, 1,
                          ui_alpha(COLOR_BORDER, 90));
            cy2 += 6;
            char tmpf[1024];
            strncpy(tmpf, l->fields, 1023);
            tmpf[1023] = '\0';
            char *line = strtok(tmpf, "\n");
            while (line != NULL) {
              DrawTextC(line, rx + 30, cy2, 10, COLOR_TEXT_SEC);
              cy2 += 14;
              line = strtok(NULL, "\n");
            }
            cy2 += 4;
          }
        }

        cy2 += 12;
        DrawTextC("Frame Hex Dump", rx + 12, cy2, 11, COLOR_TEXT);
        snprintf(buf, sizeof(buf), "offset 0x0000-0x%04X",
                 sel_p->raw_len > 0 ? (unsigned)(sel_p->raw_len - 1) : 0u);
        DrawTextC(buf, rx + 145, cy2, 9, COLOR_TEXT_DIM);
        cy2 += 18;

        for (int r = 0; r < sel_p->raw_len; r += 16) {
          char hexp[64] = {0};
          char ascp[32] = {0};
          snprintf(hexp, sizeof(hexp), "%04X  ", (unsigned)r);
          for (int c2 = 0; c2 < 16; c2++) {
            if (r + c2 < sel_p->raw_len) {
              char hb[8];
              snprintf(hb, sizeof(hb), "%02X ", sel_p->raw_data[r + c2]);
              strcat(hexp, hb);
              char ch = sel_p->raw_data[r + c2];
              ascp[c2] = (ch >= 32 && ch <= 126) ? ch : '.';
            } else {
              strcat(hexp, "   ");
              ascp[c2] = ' ';
            }
          }
          ascp[16] = '\0';

          DrawTextC(hexp, rx + 12, cy2, 10, COLOR_TEXT_SEC);
          DrawTextC(ascp, rx + 300, cy2, 10, COLOR_TEXT);
          cy2 += 14;
        }

        EndScissorMode();
        draw_custom_scrollbar(rx + result_w - 10, view_y, 10, lh, d_y,
                              &g_scroll_pdu_detail);
      }
    }
  }
}
