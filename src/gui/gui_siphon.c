/*
 * gui_siphon.c — SIPHON paket yakalama/analiz paneli (Wireshark 3-bolmeli)
 *
 * Ashwire arayuz modulu — Sonar/Audit tasarim dili:
 *   Sol  : Hedef IP secimi, yakalama/akis kontrolu, ARP spoof sagligi,
 *          duzenlenebilir PCAP kaydi, protokol dagilimi (FullStats) ve aktivite.
 *   Sag  : Wireshark display filtre cubugu + hizli protokol cipleri +
 *          zaman formati (Saat/Goreli/Delta) + paket listesi (mevcut delta ring,
 *          scrollbar ve auto-scroll mantigi BIREBIR korunur) +
 *          secili paket icin bolunmus PDU Katman Agaci & vurgulu Hex/ASCII dump.
 */
#include "gui_internal.h"

/* ===== SIPHON gorunum tamponu (delta akis — korunur) ===== */
#define NM_DISPLAY_MAX  16384
#define NM_DELTA_MAX    512
#define NM_DELTA_BUDGET 2048

/* ===== Modul durumu ===== */
static float g_scroll_nm_flows   = 0;
int          g_selected_packet_num = -1;
static float g_scroll_pdu_detail = 0;
static float g_scroll_hex_dump   = 0;
static int   g_selected_layer    = -1;
static float g_scroll_nm_devices = 0;
static char  g_nm_target[MAX_IP_LEN] = {0};
static int   g_nm_prev_packet_count  = 0;
static int   g_nm_auto_scroll        = 1;
int          g_nm_flow_paused        = 0;
int          g_nm_flow_dirty         = 1;

static char  g_pkt_filter[256]      = {0};
static char  g_pkt_filter_prev[256] = {0};
static int   g_pkt_filter_active    = 0;
static int   g_nm_hide_own_arp      = 1;
static int   g_pcap_rec_fail        = 0;
static int   g_nm_time_mode         = 0; /* 0=Saat, 1=Goreli, 2=Delta */

static char  g_pcap_path[192] = "/tmp/ashwire.pcap";
static int   g_pcap_path_edit = 0;

static PacketRecord nm_all_packets[NM_DISPLAY_MAX];
static PacketRecord nm_dev_packets[NM_DISPLAY_MAX];
static PacketRecord nm_delta_buf[NM_DELTA_MAX];
static int          nm_dpc            = 0;
static int          nm_dstart         = 0;
static int          nm_cursor         = 0;
static unsigned     nm_fm_gen         = 0;
static double       g_nm_last_refresh = 0.0;

static FullStats    g_nm_stats;
static double       g_nm_stats_ts = -10.0;

/* ===== Gorunum ring yardimcilari (birebir korunur) ===== */
static PacketRecord *nm_disp_get(int i) {
  return &nm_dev_packets[(nm_dstart + i) % NM_DISPLAY_MAX];
}

static void nm_disp_append(const PacketRecord *p) {
  int w = (nm_dstart + nm_dpc) % NM_DISPLAY_MAX;
  nm_dev_packets[w] = *p;
  if (nm_dpc < NM_DISPLAY_MAX)
    nm_dpc++;
  else
    nm_dstart = (nm_dstart + 1) % NM_DISPLAY_MAX;
}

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

static void nm_set_filter(const char *expr) {
  snprintf(g_pkt_filter, sizeof(g_pkt_filter), "%s", expr ? expr : "");
  snprintf(g_pkt_filter_prev, sizeof(g_pkt_filter_prev), "%s", g_pkt_filter);
  g_pkt_filter_active = 0;
  g_scroll_nm_flows = 0;
  g_nm_auto_scroll = 1;
  g_nm_prev_packet_count = 0;
  g_nm_flow_dirty = 1;
}

void gui_siphon_filter_ip(const char *ip) {
  if (!ip || !ip[0]) return;
  char expr[96];
  snprintf(expr, sizeof(expr), "ip.addr == %s", ip);
  nm_set_filter(expr);
  g_active_tab = TAB_SIPHON;
}

static int nm_switch(int label_x, Rectangle r, int on, const char *label) {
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

static Color nm_layer_color(const PduLayer *l) {
  if (!l) return COLOR_TEXT_SEC;
  switch (l->type) {
    case LAYER_ETHERNET: return COLOR_YELLOW;
    case LAYER_ARP:      return COLOR_YELLOW;
    case LAYER_IPV4:
    case LAYER_IPV6:     return COLOR_ACCENT;
    case LAYER_TCP:      return COLOR_SOFT_ORANGE;
    case LAYER_UDP:      return COLOR_ACCENT2;
    case LAYER_ICMP:     return COLOR_RED;
    case LAYER_DNS:
    case LAYER_HTTP:
    case LAYER_TLS:
    case LAYER_DHCP:
    case LAYER_MDNS:     return COLOR_GREEN;
    default:             return COLOR_TEXT_SEC;
  }
}

static const char *nm_domain_kind_lbl(unsigned char kind) {
  switch (kind) {
    case DOMAIN_KIND_DNS:  return "DNS";
    case DOMAIN_KIND_SNI:  return "SNI";
    case DOMAIN_KIND_HTTP: return "HOST";
    case DOMAIN_KIND_QUIC: return "QUIC";
    default:               return "DOM";
  }
}

/* ========== Alt Inspector: PDU Katman Agaci + Vurgulu Hex/ASCII ========== */
static void nm_draw_inspector(int x, int y, int w, int h,
                              const PacketRecord *sel_p) {
  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                   COLOR_SURFACE, ui_alpha(COLOR_ACCENT, 115));

  int cx = x + 10;
  char buf[256];

  /* Sag ust: X kapat + Akisi Takip Et (Follow Stream) */
  Rectangle xbtn = {(float)(x + w - 28), (float)(y + 6), 18.0f, 18.0f};
  if (ui_action_btn(xbtn, "X", COLOR_RED, 1, 8)) {
    g_selected_packet_num = -1;
    g_selected_layer = -1;
    g_scroll_pdu_detail = 0;
    g_scroll_hex_dump = 0;
    return;
  }

  int can_follow = (sel_p->src_ip[0] && sel_p->dst_ip[0] &&
                    sel_p->src_port[0] && sel_p->dst_port[0]);
  int is_udp_pkt = 0;
  for (int li = 0; li < sel_p->layer_count; li++)
    if (sel_p->layers[li].type == LAYER_UDP) is_udp_pkt = 1;

  int fw = ui_text_w("AKIŞI TAKİP ET", 7) + 16;
  Rectangle fbtn = {xbtn.x - 6.0f - (float)fw, (float)(y + 6), (float)fw, 18.0f};
  if (ui_action_btn(fbtn, "AKIŞI TAKİP ET", COLOR_ACCENT2, can_follow, 7)) {
    char expr[256];
    snprintf(expr, sizeof(expr),
             "ip.addr == %s and ip.addr == %s and %s.port == %s and %s.port == %s",
             sel_p->src_ip, sel_p->dst_ip,
             is_udp_pkt ? "udp" : "tcp", sel_p->src_port,
             is_udp_pkt ? "udp" : "tcp", sel_p->dst_port);
    nm_set_filter(expr);
  }

  /* Sol ust: Paket basligi + protokol + boyut + Domain/SNI rozeti */
  int lim = (int)fbtn.x - 8;
  DrawRectangle(cx, y + 10, 3, 9, COLOR_ACCENT);
  snprintf(buf, sizeof(buf), "PAKET #%d", sel_p->packet_number);
  DrawTextC(buf, cx + 9, y + 9, 9, COLOR_TEXT);
  int bx = cx + 9 + ui_text_w(buf, 9) + 8;

  if (bx + ui_text_w(sel_p->protocol, 7) + 12 <= lim)
    bx += ui_pill_badge(bx, y + 7, sel_p->protocol, 7,
                        proto_color(sel_p->protocol)) + 5;

  snprintf(buf, sizeof(buf), "%d B", sel_p->length);
  if (bx + ui_text_w(buf, 7) + 12 <= lim)
    bx += ui_pill_badge(bx, y + 7, buf, 7, COLOR_TEXT_SEC) + 5;

  if (sel_p->flags[0]) {
    if (bx + ui_text_w(sel_p->flags, 7) + 12 <= lim)
      bx += ui_pill_badge(bx, y + 7, sel_p->flags, 7, COLOR_ACCENT2) + 5;
  }

  /* Yapısal domain/SNI rozeti (tikla: domain filtresi uygula) */
  if (sel_p->app_domain[0] && lim - bx > 70) {
    char dbuf[192];
    snprintf(dbuf, sizeof(dbuf), "%s: %s", nm_domain_kind_lbl(sel_p->domain_kind),
             sel_p->app_domain);
    int dw = ui_text_w(dbuf, 7) + 14;
    if (bx + dw > lim) dw = lim - bx;
    Rectangle dr = {(float)bx, (float)(y + 6), (float)dw, 18.0f};
    if (ui_action_btn(dr, dbuf, COLOR_SOFT_ORANGE, 1, 7)) {
      char dexpr[220];
      snprintf(dexpr, sizeof(dexpr), "domain == %s", sel_p->app_domain);
      nm_set_filter(dexpr);
    }
  }

  DrawRectangle(x + 6, y + 29, w - 12, 1, ui_alpha(COLOR_BORDER, 90));

  /* Bolunmus govde: Sol = PDU Katman Agaci, Sag = Hex/ASCII Dump */
  int body_y = y + 34;
  int body_h = h - 42;
  if (body_h < 40) return;

  int split_gap = 8;
  int left_w = (w - 20 - split_gap) * 48 / 100;
  if (left_w < 200) left_w = (w - 20 - split_gap) / 2;
  int right_x = cx + left_w + split_gap;
  int right_w = (x + w - 10) - right_x;

  /* Secili katmanin Hex/ASCII byte araligi */
  int hl_start = -1, hl_end = -1;
  Color hl_col = COLOR_ACCENT2;
  const char *hl_name = NULL;
  if (g_selected_layer >= 0 && g_selected_layer < sel_p->layer_count) {
    const PduLayer *sl = &sel_p->layers[g_selected_layer];
    if (sl->length > 0 && sl->offset >= 0) {
      hl_start = sl->offset;
      hl_end   = sl->offset + sl->length;
      hl_col   = nm_layer_color(sl);
      hl_name  = sl->name;
    }
  }

  /* ---- Sol: PDU Katman Agaci ---- */
  {
    Rectangle pa = {(float)cx, (float)body_y, (float)left_w, (float)body_h};
    DrawRectangleRounded(pa, 0.025f, 4, (Color){18, 18, 20, 255});
    DrawRectangleRoundedLinesEx(pa, 0.025f, 4, 1.0f, ui_alpha(COLOR_BORDER, 100));

    /* Toplam icerik yuksekligi */
    int content_h = 6;
    for (int i = 0; i < sel_p->layer_count; i++) {
      content_h += 24;
      if (g_selected_layer == i) {
        int lines = 1;
        for (int k = 0; sel_p->layers[i].fields[k]; k++)
          if (sel_p->layers[i].fields[k] == '\n') lines++;
        content_h += lines * 13 + 10;
      }
    }
    float max_sc = (float)content_h - (float)body_h;
    if (max_sc < 0) max_sc = 0;
    if (g_scroll_pdu_detail > max_sc) g_scroll_pdu_detail = max_sc;
    if (g_scroll_pdu_detail < 0) g_scroll_pdu_detail = 0;

    if (CheckCollisionPointRec(GetMousePosition(), pa) && max_sc > 0) {
      g_scroll_pdu_detail -= GetMouseWheelMove() * 24.0f;
      if (g_scroll_pdu_detail < 0) g_scroll_pdu_detail = 0;
      if (g_scroll_pdu_detail > max_sc) g_scroll_pdu_detail = max_sc;
    }

    int sc_w = max_sc > 0 ? (left_w - 8) : (left_w - 2);
    BeginScissorModeScaled(cx + 1, body_y + 1, sc_w, body_h - 2);
    int cy2 = body_y + 4 - (int)g_scroll_pdu_detail;
    int row_w = left_w - (max_sc > 0 ? 14 : 8);

    for (int i = 0; i < sel_p->layer_count; i++) {
      const PduLayer *l = &sel_p->layers[i];
      Color lc = nm_layer_color(l);
      int open = (g_selected_layer == i);

      Rectangle lr = {(float)(cx + 4), (float)cy2, (float)row_w, 21.0f};
      int hov = CheckCollisionPointRec(GetMousePosition(), lr);
      DrawRectangleRounded(lr, 0.14f, 4,
                           open ? ui_alpha(lc, 28)
                                : (hov ? (Color){255, 255, 255, 10}
                                       : COLOR_SURFACE));
      DrawRectangleRoundedLinesEx(lr, 0.14f, 4, 1.0f,
                                  open ? ui_alpha(lc, 150)
                                       : ui_alpha(COLOR_BORDER, 90));

      /* [+]/[-] kutusu */
      Rectangle tb = {lr.x + 4, lr.y + 3, 14, 15};
      DrawRectangleRounded(tb, 0.25f, 3, ui_alpha(lc, 40));
      DrawTextC(open ? "-" : "+", (int)tb.x + 4, (int)tb.y + 3, 9, lc);

      /* Sagda byte araligi etiketi */
      char obuf[32];
      int obw = 0;
      if (l->length > 0) {
        snprintf(obuf, sizeof(obuf), "%dB", l->length);
        obw = ui_text_w(obuf, 7) + 8;
        DrawTextC(obuf, (int)(lr.x + lr.width) - obw + 2, (int)lr.y + 7, 7,
                  COLOR_TEXT_DIM);
      }

      char lhead[320];
      snprintf(lhead, sizeof(lhead), "%s: %s", l->name, l->summary);
      int max_lh = row_w - 26 - obw;
      ui_clip_text((int)lr.x + 23, (int)lr.y + 6, 8, open ? COLOR_TEXT : lc,
                   max_lh, lhead);

      if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        g_selected_layer = open ? -1 : i;
      }
      cy2 += 24;

      if (open) {
        int lines = 1;
        for (int k = 0; l->fields[k]; k++)
          if (l->fields[k] == '\n') lines++;
        int fbox_h = lines * 13 + 6;
        Rectangle fb = {(float)(cx + 10), (float)cy2, (float)(row_w - 8),
                        (float)fbox_h};
        DrawRectangleRounded(fb, 0.06f, 4, (Color){14, 14, 16, 255});
        DrawRectangle((int)fb.x, (int)fb.y + 3, 2, fbox_h - 6, ui_alpha(lc, 160));

        int fy = cy2 + 3;
        char tmpf[1024];
        strncpy(tmpf, l->fields, sizeof(tmpf) - 1);
        tmpf[sizeof(tmpf) - 1] = '\0';
        char *line = strtok(tmpf, "\n");
        while (line != NULL) {
          ui_clip_text((int)fb.x + 8, fy, 8, COLOR_TEXT_SEC, (int)fb.width - 12,
                       line);
          fy += 13;
          line = strtok(NULL, "\n");
        }
        cy2 += fbox_h + 4;
      }
    }
    EndScissorMode();

    if (max_sc > 0)
      draw_custom_scrollbar((float)(cx + left_w - 6), (float)(body_y + 2), 5.0f,
                            (float)(body_h - 4), (float)content_h,
                            &g_scroll_pdu_detail);
  }

  /* ---- Sag: Hex & ASCII Dump (Katman Byte Vurgulu) ---- */
  {
    Rectangle ha = {(float)right_x, (float)body_y, (float)right_w, (float)body_h};
    DrawRectangleRounded(ha, 0.025f, 4, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(ha, 0.025f, 4, 1.0f, ui_alpha(COLOR_BORDER, 100));

    /* Ust bilgi seridi */
    int htop_h = 18;
    DrawTextC("HEX / ASCII", right_x + 8, body_y + 5, 7, COLOR_ACCENT2);
    if (hl_name) {
      snprintf(buf, sizeof(buf), "%s  [0x%04X..0x%04X] · %d B", hl_name,
               (unsigned)hl_start, (unsigned)(hl_end - 1), hl_end - hl_start);
      int hx = right_x + 8 + ui_text_w("HEX / ASCII", 7) + 10;
      ui_clip_text(hx, body_y + 5, 7, hl_col, (right_x + right_w - 8) - hx, buf);
    } else {
      snprintf(buf, sizeof(buf), "0x0000-0x%04X · katmana tıkla: byte vurgula",
               sel_p->raw_len > 0 ? (unsigned)(sel_p->raw_len - 1) : 0u);
      int hx = right_x + 8 + ui_text_w("HEX / ASCII", 7) + 10;
      ui_clip_text(hx, body_y + 5, 7, COLOR_TEXT_DIM,
                   (right_x + right_w - 8) - hx, buf);
    }
    DrawRectangle(right_x + 4, body_y + htop_h, right_w - 8, 1,
                  ui_alpha(COLOR_BORDER, 70));

    int hview_y = body_y + htop_h + 2;
    int hview_h = body_h - htop_h - 4;
    int nrows = (sel_p->raw_len + 15) / 16;
    int hrow_h = 13;
    float hcontent = (float)(nrows * hrow_h + 6);
    float hmax = hcontent - (float)hview_h;
    if (hmax < 0) hmax = 0;
    if (g_scroll_hex_dump > hmax) g_scroll_hex_dump = hmax;
    if (g_scroll_hex_dump < 0) g_scroll_hex_dump = 0;

    if (CheckCollisionPointRec(GetMousePosition(), ha) && hmax > 0) {
      g_scroll_hex_dump -= GetMouseWheelMove() * 26.0f;
      if (g_scroll_hex_dump < 0) g_scroll_hex_dump = 0;
      if (g_scroll_hex_dump > hmax) g_scroll_hex_dump = hmax;
    }

    /* Sabit hizali sutun koordinatlari (orantili fontta bile tam hiza) */
    int avail_w = right_w - (hmax > 0 ? 16 : 10);
    int show_ascii = (avail_w >= 372);
    int cell_w = (avail_w >= 384) ? 14 : 13;
    int off_x  = right_x + 8;
    int hex_x  = off_x + 34;
    int asc_x  = hex_x + 16 * cell_w + 14;

    BeginScissorModeScaled(right_x + 2, hview_y,
                           hmax > 0 ? (right_w - 9) : (right_w - 4), hview_h);
    for (int r = 0; r < sel_p->raw_len; r += 16) {
      int ry = hview_y + 3 + (r / 16) * hrow_h - (int)g_scroll_hex_dump;
      if (ry + hrow_h < hview_y || ry > hview_y + hview_h) continue;

      char offb[12];
      snprintf(offb, sizeof(offb), "%04X", (unsigned)r & 0xFFFFu);
      DrawTextC(offb, off_x, ry + 2, 8, COLOR_TEXT_DIM);

      for (int c2 = 0; c2 < 16 && r + c2 < sel_p->raw_len; c2++) {
        int bi = r + c2;
        int bx = hex_x + c2 * cell_w + (c2 >= 8 ? 6 : 0);
        int in_hl = (hl_start >= 0 && bi >= hl_start && bi < hl_end);

        if (in_hl) {
          DrawRectangle(bx - 1, ry + 1, cell_w, hrow_h - 1, ui_alpha(hl_col, 44));
        }
        char hb[4];
        snprintf(hb, sizeof(hb), "%02X", sel_p->raw_data[bi]);
        DrawTextC(hb, bx, ry + 2, 8, in_hl ? hl_col : COLOR_TEXT_SEC);

        if (show_ascii) {
          int ax = asc_x + c2 * 6;
          if (in_hl) {
            DrawRectangle(ax, ry + 1, 6, hrow_h - 1, ui_alpha(hl_col, 44));
          }
          unsigned char ch = sel_p->raw_data[bi];
          char ab[2] = { (char)((ch >= 32 && ch <= 126) ? ch : '.'), '\0' };
          DrawTextC(ab, ax, ry + 2, 8,
                    in_hl ? hl_col : ((ch >= 32 && ch <= 126) ? COLOR_TEXT : COLOR_TEXT_DIM));
        }
      }
    }
    EndScissorMode();

    if (hmax > 0)
      draw_custom_scrollbar((float)(right_x + right_w - 6), (float)hview_y,
                            5.0f, (float)hview_h, hcontent, &g_scroll_hex_dump);
  }
}

/* ========== Ana SIPHON Paneli ========== */
void draw_panel_siphon(int W, int H) {
  int py      = GUI_CONTENT_Y;
  int pad     = 12;
  int gap     = 10;
  int panel_h = H - py - pad;
  if (panel_h < 220) panel_h = 220;
  char buf[256];

  /* Protokol istatistiklerini 0.5 sn'de bir tazele */
  if (GetTime() - g_nm_stats_ts >= 0.5) {
    g_nm_stats_ts = GetTime();
    full_monitor_get_stats(&g_nm_stats);
  }

  int ctrl_w   = (W < 1020) ? 284 : 316;
  int rx       = pad + ctrl_w + gap;
  int result_w = W - rx - pad;
  if (result_w < 320) result_w = 320;

  int capture_for_this =
      (g_capture_all ||
       (g_capture_active_ip[0] && g_nm_target[0] &&
        strcmp(g_capture_active_ip, g_nm_target) == 0));
  int show_packets = (g_capture_all || g_nm_target[0]);

  /* ===== Paket akis senkronizasyonu (DELTA + TAM YENILEME — BIREBIR KORUNUR) ===== */
  char own_mac_buf[MAX_MAC_LEN] = "";
  int have_own_mac =
      (full_monitor_own_mac(own_mac_buf, sizeof(own_mac_buf)) == 0);
  int c0 = full_monitor_packet_count();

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
      if (g_nm_flow_dirty ||
          (!g_nm_flow_paused && (nowt - g_nm_last_refresh) >= 0.1)) {
        nm_do_full = 1;
        g_nm_last_refresh = nowt;
      }
    }
  } else {
    nm_dpc = 0;
    nm_dstart = 0;
    nm_cursor = 0;
    g_nm_flow_dirty = 1;
  }
  if (nm_do_full) {
    g_nm_flow_dirty = 0;
    nm_dpc = 0;
    nm_dstart = 0;
    int c = full_monitor_get_packets(nm_all_packets, NM_DISPLAY_MAX, 0);
    for (int i = 0; i < c; i++) {
      if (nm_filter_match(&nm_all_packets[i], own_mac_buf, have_own_mac))
        nm_disp_append(&nm_all_packets[i]);
    }
    nm_cursor = (c > 0) ? nm_all_packets[c - 1].packet_number : 0;
  }

  /* ==================== SOL PANEL: KONTROLLER ==================== */
  {
    int lx = pad + 12;
    int lw = ctrl_w - 24;
    int cy = py + 10;

    DrawRoundedPanel((Rectangle){(float)pad, (float)py, (float)ctrl_w,
                                 (float)panel_h},
                     COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

    /* Baslik + Yakalama Modu */
    DrawTextC("SIPHON", lx, cy, 12, COLOR_TEXT);
    {
      int mode = full_monitor_get_mode();
      const char *mstr = (mode == 2) ? "PCAP" : (mode == 1) ? "PROCFS" : "KAPALI";
      Color mc = (mode == 2) ? COLOR_GREEN
                             : (mode == 1 ? COLOR_ACCENT2 : COLOR_TEXT_DIM);
      int mw = ui_text_w(mstr, 7);
      int mx = pad + ctrl_w - 12 - mw;
      draw_led((float)(mx - 8), (float)(cy + 7), 2.8f, mc, mode != 0);
      DrawTextC(mstr, mx, cy + 3, 7, mc);
    }
    cy += 22;

    /* --- 1. Hedef IP secimi --- */
    {
      char hhint[64];
      if (g_nm_target[0])
        snprintf(hhint, sizeof(hhint), "%s", g_nm_target);
      else
        snprintf(hhint, sizeof(hhint), "%d izlenen", g_mon_count);
      ui_section_header(lx, cy, lw, "HEDEF IP", COLOR_ACCENT, hhint,
                        g_nm_target[0] ? COLOR_ACCENT2 : COLOR_TEXT_DIM);
    }
    cy += 14;

    int ip_list_h = 96;
    Rectangle ip_area = {(float)lx, (float)cy, (float)lw, (float)ip_list_h};
    DrawRectangleRounded(ip_area, 0.03f, 4, (Color){18, 18, 20, 255});
    DrawRectangleRoundedLinesEx(ip_area, 0.03f, 4, 1.0f,
                                ui_alpha(COLOR_BORDER, 115));

    int item_h = 20;
    float ip_content = (float)(g_mon_count * item_h + 4);
    float ip_max_scroll = ip_content - (float)ip_list_h;
    if (ip_max_scroll < 0) ip_max_scroll = 0;
    if (g_scroll_nm_devices > ip_max_scroll) g_scroll_nm_devices = ip_max_scroll;
    if (g_scroll_nm_devices < 0) g_scroll_nm_devices = 0;
    if (CheckCollisionPointRec(GetMousePosition(), ip_area) && ip_max_scroll > 0) {
      g_scroll_nm_devices -= GetMouseWheelMove() * 22.0f;
      if (g_scroll_nm_devices < 0) g_scroll_nm_devices = 0;
      if (g_scroll_nm_devices > ip_max_scroll) g_scroll_nm_devices = ip_max_scroll;
    }

    BeginScissorModeScaled(lx + 1, cy + 1,
                           ip_max_scroll > 0 ? (lw - 8) : (lw - 2),
                           ip_list_h - 2);
    if (g_mon_count == 0) {
      ui_clip_text(lx + 8, cy + 10, 8, COLOR_TEXT_DIM, lw - 16,
                   "İzleme listesi boş — Dashboard'dan ekleyin.");
    }
    for (int i = 0; i < g_mon_count; i++) {
      int iy = cy + 2 + i * item_h - (int)g_scroll_nm_devices;
      if (iy + item_h < cy || iy > cy + ip_list_h) continue;
      int rw_row = lw - (ip_max_scroll > 0 ? 12 : 6);
      Rectangle db = {(float)(lx + 3), (float)iy, (float)rw_row,
                      (float)(item_h - 2)};
      int sel = (strcmp(g_nm_target, g_mon_ips[i]) == 0);
      int hov = CheckCollisionPointRec(GetMousePosition(), db);
      if (sel) {
        DrawRectangleRounded(db, 0.16f, 4, ui_alpha(COLOR_ACCENT, 28));
        DrawRectangleRoundedLinesEx(db, 0.16f, 4, 1.0f,
                                    ui_alpha(COLOR_ACCENT, 120));
        DrawRectangle((int)db.x + 1, (int)db.y + 3, 2, (int)db.height - 6,
                      COLOR_ACCENT);
      } else if (hov) {
        DrawRectangleRounded(db, 0.16f, 4, (Color){255, 255, 255, 10});
      }
      DrawCircle((int)db.x + 9, (int)db.y + 9, 2.2f,
                 sel ? COLOR_ACCENT : COLOR_GREEN);
      ui_clip_text((int)db.x + 17, (int)db.y + 5, 8,
                   sel ? COLOR_TEXT : COLOR_TEXT_SEC, rw_row - 22, g_mon_ips[i]);
      if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        strncpy(g_nm_target, g_mon_ips[i], MAX_IP_LEN - 1);
        g_nm_target[MAX_IP_LEN - 1] = '\0';
        g_selected_packet_num = -1;
        g_selected_layer = -1;
        g_nm_prev_packet_count = 0;
        g_nm_auto_scroll = 1;
        g_scroll_nm_flows = 0;
        g_nm_flow_dirty = 1;
      }
    }
    EndScissorMode();
    if (ip_max_scroll > 0)
      draw_custom_scrollbar((float)(lx + lw - 5), (float)cy, 5.0f,
                            (float)ip_list_h, ip_content, &g_scroll_nm_devices);
    cy += ip_list_h + 10;

    /* --- 2. Akis Kontrolu & MITM Sagligi --- */
    {
      const char *ahint = (g_capture_all || g_capture_active_ip[0])
                              ? (g_nm_flow_paused ? "duraklatıldı" : "canlı")
                              : "pasif";
      Color ahc = (g_capture_all || g_capture_active_ip[0])
                      ? (g_nm_flow_paused ? COLOR_ACCENT2 : COLOR_GREEN)
                      : COLOR_TEXT_DIM;
      ui_section_header(lx, cy, lw, "AKIŞ KONTROLÜ", COLOR_GREEN, ahint, ahc);
    }
    cy += 15;

    {
      int monitoring = (g_capture_all || g_capture_active_ip[0]);
      int bw = (lw - 6) / 2;
      const char *flbl = g_nm_flow_paused ? "DEVAM ET" : "AKIŞI DURAKLAT";
      if (ui_action_btn((Rectangle){(float)lx, (float)cy, (float)bw, 22.0f},
                        flbl, g_nm_flow_paused ? COLOR_GREEN : COLOR_ACCENT2,
                        monitoring, 8)) {
        g_nm_flow_paused = !g_nm_flow_paused;
        g_nm_flow_dirty = 1;
      }
      if (ui_action_btn((Rectangle){(float)(lx + bw + 6), (float)cy, (float)bw, 22.0f},
                        "BUFFER TEMİZLE", COLOR_RED, c0 > 0 || nm_dpc > 0, 8)) {
        full_monitor_clear();
        g_scroll_nm_flows = 0;
        g_nm_auto_scroll = 1;
        g_nm_prev_packet_count = 0;
        g_selected_packet_num = -1;
        g_selected_layer = -1;
        g_scroll_pdu_detail = 0;
        g_scroll_hex_dump = 0;
        g_nm_flow_dirty = 1;
      }
    }
    cy += 28;

    /* Kendi ARP trafigini gizle anahtari */
    {
      int prev = g_nm_hide_own_arp;
      g_nm_hide_own_arp = nm_switch(
          lx, (Rectangle){(float)(lx + lw - 30), (float)cy, 30.0f, 14.0f},
          g_nm_hide_own_arp, "Kendi ARP trafiğini gizle");
      if (g_nm_hide_own_arp != prev) g_nm_flow_dirty = 1;
    }
    cy += 20;

    /* MITM / ARP spoof durum kutusu */
    if (capture_for_this || g_capture_all) {
      int spoof_on = arp_spoof_is_running();
      int mitm     = arp_spoof_get_full_mitm();
      int pcount   = arp_spoof_get_partner_count();
      int fwd4     = arp_spoof_ip_forward_status();
      int fwd6     = arp_spoof_ipv6_forward_status();
      int wlan     = (g_scan.local_iface[0] == 'w' && g_scan.local_iface[1] == 'l');

      int box_h = 40 + (!spoof_on ? 12 : 0) + (wlan ? 12 : 0);
      Rectangle mb = {(float)lx, (float)cy, (float)lw, (float)box_h};
      DrawRectangleRounded(mb, 0.04f, 4, (Color){18, 18, 20, 255});
      DrawRectangleRoundedLinesEx(mb, 0.04f, 4, 1.0f,
                                  spoof_on ? ui_alpha(COLOR_GREEN, 100)
                                           : ui_alpha(COLOR_RED, 120));

      int my = cy + 6;
      draw_led((float)(lx + 9), (float)(my + 4), 2.5f,
               spoof_on ? COLOR_GREEN : COLOR_RED, spoof_on);
      DrawTextC(spoof_on ? "ARP SPOOF: AKTİF" : "ARP SPOOF: KAPALI",
                lx + 17, my, 8, spoof_on ? COLOR_GREEN : COLOR_RED);
      snprintf(buf, sizeof(buf), "v4:%s v6:%s",
               fwd4 == 1 ? "ON" : (fwd4 == 0 ? "OFF" : "?"),
               fwd6 == 1 ? "ON" : (fwd6 == 0 ? "OFF" : "?"));
      DrawTextC(buf, lx + lw - ui_text_w(buf, 7) - 6, my + 1, 7,
                fwd4 == 1 ? COLOR_TEXT_SEC : COLOR_ACCENT2);
      my += 14;

      if (mitm)
        snprintf(buf, sizeof(buf), "TAM MITM: hedef ↔ %d cihaz", pcount);
      else if (g_capture_all)
        snprintf(buf, sizeof(buf), "%d cihaz gateway üzerinden izleniyor",
                 arp_spoof_get_target_count());
      else
        snprintf(buf, sizeof(buf), "Hedef pasif yakalama");
      ui_clip_text(lx + 8, my, 7, mitm ? COLOR_SOFT_ORANGE : COLOR_TEXT_SEC,
                   lw - 16, buf);
      my += 12;

      if (!spoof_on) {
        ui_clip_text(lx + 8, my, 7, COLOR_RED, lw - 16,
                     "Root / cap_net_raw gerekli.");
        my += 12;
      }
      if (wlan) {
        ui_clip_text(lx + 8, my, 7, COLOR_ACCENT2, lw - 16,
                     "Wi-Fi uyarısı: Ethernet / SPAN önerilir.");
      }
      cy += box_h + 10;
    } else {
      cy += 4;
    }

    /* --- 3. PCAP Disk Kaydi (duzenlenebilir yol + zaman damgali ad) --- */
    {
      int rec = full_monitor_pcap_record_is_active();
      char rhint[48];
      if (rec)
        snprintf(rhint, sizeof(rhint), "%.1f KB",
                 full_monitor_pcap_record_bytes() / 1024.0);
      else
        snprintf(rhint, sizeof(rhint), "hazır");
      ui_section_header(lx, cy, lw, "PCAP KAYDI", COLOR_ACCENT2, rhint,
                        rec ? COLOR_GREEN : COLOR_TEXT_DIM);
    }
    cy += 14;

    {
      int rec = full_monitor_pcap_record_is_active();
      int ts_w = ui_text_w("ZAMAN", 7) + 12;
      Rectangle pbox = {(float)lx, (float)cy, (float)(lw - ts_w - 4), 20.0f};
      Rectangle tbtn = {pbox.x + pbox.width + 4.0f, (float)cy, (float)ts_w, 20.0f};
      if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        if (!rec && CheckCollisionPointRec(GetMousePosition(), pbox)) {
          g_pcap_path_edit = 1;
          g_pkt_filter_active = 0;
        } else {
          g_pcap_path_edit = 0;
        }
      }
      if (rec) {
        char active_path[192];
        full_monitor_pcap_record_path(active_path, sizeof(active_path));
        DrawRectangleRounded(pbox, 0.12f, 4, (Color){18, 18, 20, 255});
        DrawRectangleRoundedLinesEx(pbox, 0.12f, 4, 1.0f,
                                    ui_alpha(COLOR_GREEN, 130));
        ui_clip_text((int)pbox.x + 6, (int)pbox.y + 6, 7, COLOR_TEXT_SEC,
                     (int)pbox.width - 12,
                     active_path[0] ? active_path : g_pcap_path);
      } else {
        GuiTextBox(pbox, g_pcap_path, (int)sizeof(g_pcap_path),
                   g_pcap_path_edit != 0);
        if (IsKeyPressed(KEY_ENTER) || IsKeyPressed(KEY_ESCAPE))
          g_pcap_path_edit = 0;
      }
      if (ui_action_btn(tbtn, "ZAMAN", COLOR_ACCENT2, !rec, 7)) {
        time_t now = time(NULL);
        struct tm tmv;
        localtime_r(&now, &tmv);
        snprintf(g_pcap_path, sizeof(g_pcap_path),
                 "/tmp/ashwire_%04d%02d%02d_%02d%02d%02d.pcap",
                 tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
                 tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
      }
      cy += 24;

      int can_rec = (g_capture_all || g_capture_active_ip[0] != '\0');
      Rectangle rbtn = {(float)lx, (float)cy, (float)lw, 22.0f};
      if (rec) {
        if (ui_action_btn(rbtn, "KAYDI DURDUR", COLOR_RED, 1, 8)) {
          full_monitor_pcap_record_stop();
          g_pcap_rec_fail = 0;
        }
        draw_led(rbtn.x + 12.0f, rbtn.y + 11.0f, 3.0f, COLOR_RED, 1);
      } else {
        if (ui_action_btn(rbtn, "PCAP KAYDET", COLOR_GREEN, can_rec, 8)) {
          const char *path = g_pcap_path[0] ? g_pcap_path : "/tmp/ashwire.pcap";
          g_pcap_rec_fail = (full_monitor_pcap_record_start(path) != 0);
        }
      }
      cy += 26;
      if (g_pcap_rec_fail) {
        ui_clip_text(lx, cy, 7, COLOR_RED, lw,
                     "Kayıt başlatılamadı (izleme aktif ve yol yazılabilir olmalı).");
        cy += 12;
      }
    }
    cy += 6;

    /* --- 4. Protokol Dagilimi (FullStats — yeni Wireshark ozeti) --- */
    {
      int footer_need = 54;
      int rem = (py + panel_h - footer_need) - cy;
      if (rem >= 76) {
        char thint[32];
        snprintf(thint, sizeof(thint), "%d toplam", g_nm_stats.total);
        ui_section_header(lx, cy, lw, "PROTOKOL DAĞILIMI", COLOR_SOFT_ORANGE,
                          thint, COLOR_TEXT_DIM);
        cy += 14;

        Rectangle sb = {(float)lx, (float)cy, (float)lw, 68.0f};
        DrawRectangleRounded(sb, 0.04f, 4, (Color){18, 18, 20, 255});
        DrawRectangleRoundedLinesEx(sb, 0.04f, 4, 1.0f,
                                    ui_alpha(COLOR_BORDER, 110));

        int colw = (lw - 20) / 2;
        int c1x = lx + 8;
        int c2x = lx + 12 + colw;
        struct {
          const char *n1; int v1; Color c1;
          const char *n2; int v2; Color c2;
        } pstats[4] = {
          { "TCP",  g_nm_stats.tcp,  COLOR_SOFT_ORANGE, "UDP",  g_nm_stats.udp,  COLOR_ACCENT2 },
          { "DNS",  g_nm_stats.dns,  COLOR_GREEN,       "TLS",  g_nm_stats.tls,  COLOR_GREEN },
          { "HTTP", g_nm_stats.http, COLOR_GREEN,       "ARP",  g_nm_stats.arp,  COLOR_YELLOW },
          { "ICMP", g_nm_stats.icmp, COLOR_RED,         "DHCP", g_nm_stats.dhcp + g_nm_stats.mdns, COLOR_TEXT_SEC },
        };
        for (int i = 0; i < 4; i++) {
          int ry = cy + 6 + i * 15;
          char nb[16];
          DrawCircle(c1x + 3, ry + 4, 2.3f, pstats[i].c1);
          DrawTextC(pstats[i].n1, c1x + 10, ry, 7, COLOR_TEXT_SEC);
          snprintf(nb, sizeof(nb), "%d", pstats[i].v1);
          DrawTextC(nb, c1x + colw - ui_text_w(nb, 7) - 4, ry, 7,
                    pstats[i].v1 > 0 ? pstats[i].c1 : COLOR_TEXT_DIM);

          DrawCircle(c2x + 3, ry + 4, 2.3f, pstats[i].c2);
          DrawTextC(pstats[i].n2, c2x + 10, ry, 7, COLOR_TEXT_SEC);
          snprintf(nb, sizeof(nb), "%d", pstats[i].v2);
          DrawTextC(nb, c2x + colw - ui_text_w(nb, 7) - 2, ry, 7,
                    pstats[i].v2 > 0 ? pstats[i].c2 : COLOR_TEXT_DIM);
        }
        cy += 76;
      }
    }

    /* --- Alt: Aktivite Dilimleri (son 12) + Kendi MAC --- */
    {
      int ly = py + panel_h - 46;
      DrawRectangle(lx, ly, lw, 1, ui_alpha(COLOR_BORDER, 90));
      DrawTextC("AKTİVİTE (son 12)", lx, ly + 7, 7, COLOR_TEXT_DIM);
      if (have_own_mac) {
        DrawTextC(own_mac_buf, lx + lw - ui_text_w(own_mac_buf, 7), ly + 7, 7,
                  COLOR_TEXT_DIM);
      }

      char slots[512];
      int nslots = full_monitor_activity_slots(slots, sizeof(slots));
      const char *atoks[12];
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
      for (int i = 0; i < 12; i++) {
        int idx = nt - 1 - i;
        int sx = lx + i * 14 + 3;
        Color sc = (Color){54, 52, 50, 255};
        if (idx >= 0) {
          const char *pr = atoks[idx] ? strrchr(atoks[idx], '|') : NULL;
          pr = pr ? pr + 1 : "";
          sc = (idx < nslots) ? proto_color(pr) : (Color){54, 52, 50, 255};
        }
        DrawCircle(sx, ly + 23, 3.0f, sc);
      }
      if (nt > 0 && atoks[0]) {
        char ipx[128];
        size_t plen = strcspn(atoks[0], "|");
        if (plen >= sizeof(ipx)) plen = sizeof(ipx) - 1;
        memcpy(ipx, atoks[0], plen);
        ipx[plen] = '\0';
        snprintf(buf, sizeof(buf), "son: %s (aktif %d)", ipx, nslots);
        ui_clip_text(lx, ly + 32, 7, COLOR_TEXT_DIM, lw, buf);
      } else {
        ui_clip_text(lx, ly + 32, 7, COLOR_TEXT_DIM, lw,
                     "Aktif trafik bekleniyor...");
      }
    }
  }

  /* ==================== SAG WORKSPACE (WIRESHARK 3-BOLME) ==================== */
  /* Secili paketi bul */
  PacketRecord *sel_p = NULL;
  int sel_disp_idx = -1;
  if (g_selected_packet_num != -1) {
    for (int i = 0; i < nm_dpc; i++) {
      if (nm_disp_get(i)->packet_number == g_selected_packet_num) {
        sel_p = nm_disp_get(i);
        sel_disp_idx = i;
        break;
      }
    }
    if (!sel_p) {
      g_selected_packet_num = -1;
      g_selected_layer = -1;
    }
  }

  /* Klavye gezintisi (metin kutulari odakta degilken: Yukari/Asagi/Esc) */
  if (!g_pkt_filter_active && !g_pcap_path_edit && nm_dpc > 0) {
    if (IsKeyPressed(KEY_ESCAPE) && g_selected_packet_num != -1) {
      g_selected_packet_num = -1;
      g_selected_layer = -1;
      sel_p = NULL;
      sel_disp_idx = -1;
    } else if (IsKeyPressed(KEY_DOWN)) {
      int nxt = (sel_disp_idx < 0) ? 0 : (sel_disp_idx + 1 < nm_dpc ? sel_disp_idx + 1 : sel_disp_idx);
      sel_p = nm_disp_get(nxt);
      sel_disp_idx = nxt;
      g_selected_packet_num = sel_p->packet_number;
      g_selected_layer = -1;
      g_scroll_pdu_detail = 0;
      g_scroll_hex_dump = 0;
    } else if (IsKeyPressed(KEY_UP) && sel_disp_idx > 0) {
      int prv = sel_disp_idx - 1;
      sel_p = nm_disp_get(prv);
      sel_disp_idx = prv;
      g_selected_packet_num = sel_p->packet_number;
      g_selected_layer = -1;
      g_scroll_pdu_detail = 0;
      g_scroll_hex_dump = 0;
    }
  }

  int insp_h = (sel_p && panel_h >= 340) ? (panel_h * 45 / 100) : 0;
  if (insp_h > 0 && insp_h < 180) insp_h = 180;
  if (insp_h > 310) insp_h = 310;
  int list_panel_h = insp_h > 0 ? (panel_h - insp_h - gap) : panel_h;

  /* --- Ust Bolme: Paket Listesi --- */
  DrawRoundedPanel((Rectangle){(float)rx, (float)py, (float)result_w,
                               (float)list_panel_h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  /* Baslik + paket sayaci + zaman formati cipleri */
  {
    /* Sag: Zaman formati secici (SAAT / GORELI / DELTA) */
    const char *tmodes[3] = { "SAAT", "GÖRELİ", "DELTA" };
    int tws[3];
    int total_tw = 0;
    for (int i = 0; i < 3; i++) {
      tws[i] = ui_text_w(tmodes[i], 7) + 12;
      total_tw += tws[i] + (i > 0 ? 3 : 0);
    }
    int tx = rx + result_w - 10 - total_tw;
    int tlim = tx - 10;
    for (int i = 0; i < 3; i++) {
      if (ui_toggle_chip((Rectangle){(float)tx, (float)(py + 6), (float)tws[i], 18.0f},
                         tmodes[i], g_nm_time_mode == i, COLOR_ACCENT2, 1, 7))
        g_nm_time_mode = i;
      tx += tws[i] + 3;
    }

    int hx = rx + 10;
    DrawRectangle(hx, py + 10, 3, 9, COLOR_ACCENT);
    if (g_nm_target[0])
      snprintf(buf, sizeof(buf), "TRAFİK  ·  %s", g_nm_target);
    else
      snprintf(buf, sizeof(buf), "PAKET LİSTESİ");
    DrawTextC(buf, hx + 9, py + 9, 9, COLOR_TEXT);
    int bx = hx + 9 + ui_text_w(buf, 9) + 8;

    char pcnt[48];
    snprintf(pcnt, sizeof(pcnt), "%d paket", nm_dpc);
    if (bx + ui_text_w(pcnt, 7) + 12 <= tlim)
      bx += ui_pill_badge(bx, py + 7, pcnt, 7,
                          nm_dpc > 0 ? COLOR_GREEN : COLOR_TEXT_DIM) + 5;

    if (g_nm_flow_paused && bx + ui_text_w("DURAKLATILDI", 7) + 12 <= tlim)
      bx += ui_pill_badge(bx, py + 7, "DURAKLATILDI", 7, COLOR_ACCENT2) + 5;
    else if (show_packets && !capture_for_this && c0 > 0 &&
             bx + ui_text_w("TAMAMLANDI", 7) + 12 <= tlim)
      bx += ui_pill_badge(bx, py + 7, "DURDURULDU", 7, COLOR_ACCENT2) + 5;

    if (capture_for_this && full_monitor_mirror_suspected()) {
      char mbuf[64];
      snprintf(mbuf, sizeof(mbuf), "MIRROR? %d",
               full_monitor_get_foreign_frame_count());
      if (bx + ui_text_w(mbuf, 7) + 12 <= tlim)
        ui_pill_badge(bx, py + 7, mbuf, 7, COLOR_ORANGE);
    }
  }

  int hdr_y = py + 29;
  DrawRectangle(rx + 6, hdr_y, result_w - 12, 1, ui_alpha(COLOR_BORDER, 90));

  /* --- Wireshark Display Filtre Cubugu --- */
  int fb_y = hdr_y + 6;
  int fv = (g_pkt_filter[0] == '\0') || filter_engine_expr_valid(g_pkt_filter);
  int has_flt = (g_pkt_filter[0] != '\0');
  {
    DrawTextC("Filtre:", rx + 10, fb_y + 6, 9, COLOR_TEXT_SEC);
    int fx = rx + 48;
    int clr_w = has_flt ? 22 : 0;
    int bad_w = (!fv) ? (ui_text_w("GEÇERSİZ", 7) + 16) : 0;
    int fbw = (rx + result_w - 10) - fx - clr_w - bad_w - (has_flt ? 4 : 0) - (bad_w ? 4 : 0);
    if (fbw < 80) fbw = 80;

    Rectangle fbb = {(float)fx, (float)fb_y, (float)fbw, 22.0f};
    if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
      if (CheckCollisionPointRec(GetMousePosition(), fbb)) {
        g_pkt_filter_active = 1;
        g_pcap_path_edit = 0;
      } else {
        g_pkt_filter_active = 0;
      }
    }
    GuiTextBox(fbb, g_pkt_filter, (int)sizeof(g_pkt_filter),
               g_pkt_filter_active != 0);
    if (IsKeyPressed(KEY_ENTER) || IsKeyPressed(KEY_TAB) ||
        IsKeyPressed(KEY_ESCAPE))
      g_pkt_filter_active = 0;

    /* Wireshark gecerlilik cercevesi: gecerli=yesil, gecersiz=kirmizi */
    if (!fv) {
      DrawRectangleLinesEx(fbb, 1.3f, COLOR_RED);
      ui_pill_badge(fx + fbw + 4, fb_y + 5, "GEÇERSİZ", 7, COLOR_RED);
    } else if (has_flt) {
      DrawRectangleLinesEx(fbb, 1.2f, ui_alpha(COLOR_GREEN, 190));
    }

    if (!has_flt && !g_pkt_filter_active) {
      ui_clip_text(fx + 7, fb_y + 7, 7, ui_alpha(COLOR_TEXT_DIM, 155),
                   fbw - 14,
                   "ör. !arp and tcp.port == 443 · domain contains google · frame.len > 100 · tcp.flags.syn");
    }

    /* Yalnizca filtreyi temizle (buffer korunur!) */
    if (has_flt) {
      Rectangle fcbtn = {(float)(rx + result_w - 10 - 22), (float)fb_y,
                         22.0f, 22.0f};
      if (ui_action_btn(fcbtn, "X", COLOR_RED, 1, 8)) {
        nm_set_filter("");
      }
    }

    if (strcmp(g_pkt_filter, g_pkt_filter_prev) != 0) {
      strncpy(g_pkt_filter_prev, g_pkt_filter, sizeof(g_pkt_filter_prev) - 1);
      g_pkt_filter_prev[sizeof(g_pkt_filter_prev) - 1] = '\0';
      g_scroll_nm_flows = 0;
      g_nm_auto_scroll = 1;
      g_nm_prev_packet_count = 0;
      g_nm_flow_dirty = 1;
    }
  }

  /* --- Hizli Protokol Filtre Cipleri --- */
  int chip_y = fb_y + 27;
  {
    static const struct { const char *lbl; const char *expr; Color col; } qf[] = {
      { "TÜMÜ", "",     COLOR_ACCENT2 },
      { "TCP",  "tcp",  COLOR_SOFT_ORANGE },
      { "UDP",  "udp",  COLOR_ACCENT2 },
      { "DNS",  "dns",  COLOR_GREEN },
      { "HTTP", "http", COLOR_GREEN },
      { "TLS",  "tls",  COLOR_GREEN },
      { "QUIC", "quic", COLOR_GREEN },
      { "ARP",  "arp",  COLOR_YELLOW },
      { "ICMP", "icmp", COLOR_RED },
      { "!ARP", "!arp", COLOR_ACCENT2 },
    };
    int qx = rx + 10;
    int qlim = rx + result_w - 10;
    for (unsigned i = 0; i < sizeof(qf) / sizeof(qf[0]); i++) {
      int qw = ui_text_w(qf[i].lbl, 7) + 14;
      if (qx + qw > qlim) break;
      int act = (strcasecmp(g_pkt_filter, qf[i].expr) == 0);
      if (ui_toggle_chip((Rectangle){(float)qx, (float)chip_y, (float)qw, 17.0f},
                         qf[i].lbl, act, qf[i].col, 1, 7)) {
        nm_set_filter(act && i > 0 ? "" : qf[i].expr);
      }
      qx += qw + 4;
    }
  }

  /* --- Tablo Sutun Basliklari --- */
  int tbl_y = chip_y + 23;
  int c_no   = rx + 10;
  int c_time = rx + 54;
  int c_src  = rx + 114;
  int c_dst  = rx + 216;
  int c_pro  = rx + 318;
  int c_len  = rx + 372;
  int c_info = rx + 412;

  DrawTextC("NO", c_no, tbl_y, 7, COLOR_TEXT_DIM);
  DrawTextC(g_nm_time_mode == 0 ? "ZAMAN"
                                : (g_nm_time_mode == 1 ? "GÖRELİ" : "DELTA"),
            c_time, tbl_y, 7, COLOR_TEXT_DIM);
  DrawTextC("KAYNAK", c_src, tbl_y, 7, COLOR_TEXT_DIM);
  DrawTextC("HEDEF", c_dst, tbl_y, 7, COLOR_TEXT_DIM);
  DrawTextC("PROTO", c_pro, tbl_y, 7, COLOR_ACCENT2);
  DrawTextC("LEN", c_len, tbl_y, 7, COLOR_TEXT_DIM);
  DrawTextC("BİLGİ", c_info, tbl_y, 7, COLOR_TEXT_DIM);
  DrawRectangle(rx + 6, tbl_y + 11, result_w - 12, 1, ui_alpha(COLOR_BORDER, 70));
  tbl_y += 14;

  /* --- Paket Listesi (SCROLLBAR VE AUTO-SCROLL MANTIGI BIREBIR KORUNUR) --- */
  if (nm_dpc == 0) {
    const char *msg;
    if (!g_nm_target[0])
      msg = "Soldan bir hedef IP seçin.";
    else if (!capture_for_this)
      msg = "İzleme başlatılmadı — üst panelden AĞI İZLE ile başlatın.";
    else if (g_pkt_filter[0])
      msg = "Filtreye uyan paket yok.";
    else
      msg = "Henüz paket yakalanmadı.";
    int max_ew = result_w - 24;
    int mw = ui_text_w(msg, 10);
    int mx = (mw < max_ew) ? (rx + result_w / 2 - mw / 2) : (rx + 12);
    ui_clip_text(mx, tbl_y + (py + list_panel_h - tbl_y) / 2 - 6, 10,
                 COLOR_TEXT_DIM, max_ew, msg);
  } else {
    int lh = list_panel_h - (tbl_y - py) - 4;
    if (lh < 18) lh = 18;
    float ms = nm_dpc * 18 - lh;
    if (ms < 0)
      ms = 0;
    if (g_scroll_nm_flows > ms)
      g_scroll_nm_flows = ms;

    float scroll_threshold = 4.0f; /* px tolerans */

    Rectangle fa = {(float)rx, (float)tbl_y, (float)result_w, (float)lh};
    float wheel = GetMouseWheelMove();
    if (CheckCollisionPointRec(GetMousePosition(), fa) && wheel != 0.0f) {
      g_scroll_nm_flows -= wheel * 25;
      if (g_scroll_nm_flows < 0)
        g_scroll_nm_flows = 0;
      if (g_scroll_nm_flows > ms)
        g_scroll_nm_flows = ms;
      g_nm_auto_scroll = (g_scroll_nm_flows >= ms - scroll_threshold);
    }

    if (nm_dpc > g_nm_prev_packet_count && g_nm_auto_scroll && ms > 0) {
      g_scroll_nm_flows = ms;
    }
    if (g_scroll_nm_flows >= ms - scroll_threshold) {
      g_nm_auto_scroll = 1;
    }
    g_nm_prev_packet_count = nm_dpc;

    double t0 = nm_disp_get(0)->timestamp;
    BeginScissorModeScaled(rx + 2, tbl_y, result_w - 14, lh);
    for (int i = 0; i < nm_dpc; i++) {
      int iy = tbl_y + i * 18 - (int)g_scroll_nm_flows;
      if (iy + 18 < tbl_y || iy > tbl_y + lh)
        continue;
      PacketRecord *p = nm_disp_get(i);
      int is_sel = (p->packet_number == g_selected_packet_num);

      Rectangle pr = {(float)(rx + 4), (float)iy, (float)(result_w - 18), 17.0f};
      int hover = CheckCollisionPointRec(GetMousePosition(), pr);
      if (is_sel) {
        DrawRectangleRec(pr, ui_alpha(COLOR_ACCENT, 30));
        DrawRectangle((int)pr.x, iy + 1, 2, 15, COLOR_ACCENT);
      } else if (hover) {
        DrawRectangleRec(pr, (Color){255, 255, 255, 10});
      } else {
        DrawRectangleRec(pr, (i % 2 == 0) ? (Color){18, 18, 20, 255}
                                          : COLOR_SURFACE);
      }

      Color pc = proto_color(p->protocol);
      char sbuf[32];
      snprintf(sbuf, sizeof(sbuf), "%d", p->packet_number);
      ui_clip_text(c_no, iy + 4, 8, COLOR_TEXT_DIM, 40, sbuf);

      if (g_nm_time_mode == 0) {
        time_t ts = (time_t)p->timestamp;
        struct tm tmv;
        if (localtime_r(&ts, &tmv))
          snprintf(sbuf, sizeof(sbuf), "%02d:%02d:%02d",
                   tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
        else
          sbuf[0] = '\0';
      } else if (g_nm_time_mode == 1) {
        double dt = p->timestamp - t0;
        if (dt < 0.0) dt = 0.0;
        snprintf(sbuf, sizeof(sbuf), "+%.2fs", dt);
      } else {
        double dt = (i > 0) ? (p->timestamp - nm_disp_get(i - 1)->timestamp) : 0.0;
        if (dt < 0.0) dt = 0.0;
        if (dt < 1.0) snprintf(sbuf, sizeof(sbuf), "+%.0fms", dt * 1000.0);
        else          snprintf(sbuf, sizeof(sbuf), "+%.2fs", dt);
      }
      ui_clip_text(c_time, iy + 4, 8, COLOR_TEXT_SEC, 56, sbuf);

      ui_clip_text(c_src, iy + 4, 8, COLOR_TEXT, 98,
                   p->src_ip[0] ? p->src_ip : p->src_mac);
      ui_clip_text(c_dst, iy + 4, 8, COLOR_TEXT, 98,
                   p->dst_ip[0] ? p->dst_ip : p->dst_mac);
      ui_clip_text(c_pro, iy + 4, 8, pc, 50, p->protocol);

      snprintf(sbuf, sizeof(sbuf), "%d", p->length);
      ui_clip_text(c_len, iy + 4, 8, COLOR_TEXT_SEC, 36, sbuf);

      char infoshort[160];
      strncpy(infoshort, p->info, sizeof(infoshort) - 1);
      infoshort[sizeof(infoshort) - 1] = '\0';
      for (int c = 0; c < (int)sizeof(infoshort) - 1 && infoshort[c]; c++)
        if (infoshort[c] == '\n' || infoshort[c] == '\r') infoshort[c] = ' ';
      int max_info_px = (rx + result_w - 20) - c_info;
      if (max_info_px > 20)
        ui_clip_text(c_info, iy + 4, 8, COLOR_TEXT_DIM, max_info_px, infoshort);

      if (hover && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
        if (is_sel) {
          g_selected_packet_num = -1;
          g_selected_layer = -1;
        } else {
          g_selected_packet_num = p->packet_number;
          g_scroll_pdu_detail = 0;
          g_scroll_hex_dump = 0;
          g_selected_layer = -1;
        }
      }
    }
    EndScissorMode();
    draw_custom_scrollbar((float)(rx + result_w - 10), (float)tbl_y, 10.0f,
                          (float)lh, (float)(nm_dpc * 18), &g_scroll_nm_flows);
  }

  /* --- Alt Bolme: Wireshark PDU + Vurgulu Hex/ASCII Inspector --- */
  if (insp_h > 0 && sel_p) {
    nm_draw_inspector(rx, py + list_panel_h + gap, result_w, insp_h, sel_p);
  }
}
