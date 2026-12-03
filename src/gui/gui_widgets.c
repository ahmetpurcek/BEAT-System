#define RAYGUI_IMPLEMENTATION
/*
 * gui_widgets.c — ortak cizim yardimcilari (scissor, metin, panel, LED, rozet, scrollbar)
 *
 * Ashwire arayuz modulu.
 * Fonksiyon govipleri ve davranis DEGISTIRILMEDI; yalnizca dosya siniri,
 * include'lar ve paylasim icin extern/prototip bildirimleri duzenlendi.
 */
#include "gui_internal.h"

/* ===== Modul durumu ===== */
Font g_custom_font = {0};
float g_ui_scale = 1.0f;

/* ========== Temel cizim yardimcilari ========== */
void BeginScissorModeScaled(int x, int y, int width, int height) {
  BeginScissorMode((int)(x * g_ui_scale), (int)(y * g_ui_scale),
                   (int)(width * g_ui_scale), (int)(height * g_ui_scale));
}

void DrawTextC(const char *text, int x, int y, int size, Color color) {
  if (g_custom_font.texture.id > 0) {
    DrawTextEx(g_custom_font, text, (Vector2){(float)x, (float)y}, (float)size,
               1.0f, color);
  } else {
    DrawText(text, x, y, size, color);
  }
}

void DrawTextBold(const char *text, int x, int y, int size, float spacing,
                  Color color) {
  if (g_custom_font.texture.id > 0) {
    DrawTextEx(g_custom_font, text, (Vector2){(float)x, (float)y}, (float)size,
               spacing, color);
    DrawTextEx(g_custom_font, text, (Vector2){(float)x + 0.65f, (float)y},
               (float)size, spacing, color);
  } else {
    DrawText(text, x, y, size, color);
    DrawText(text, x + 1, y, size, color);
  }
}

int ui_text_w(const char *text, int size) {
  if (g_custom_font.texture.id > 0) {
    Vector2 m = MeasureTextEx(g_custom_font, text, (float)size, 1.0f);
    return (int)m.x;
  }
  return MeasureText(text, size);
}

int ui_text_w_sp(const char *text, int size, float spacing) {
  if (g_custom_font.texture.id > 0) {
    Vector2 m = MeasureTextEx(g_custom_font, text, (float)size, spacing);
    return (int)m.x;
  }
  return MeasureText(text, size);
}

void DrawRoundedPanel(Rectangle r, Color bg, Color border) {
  DrawRectangleRounded(r, 0.035f, 8, bg);
  DrawRectangleRoundedLinesEx(r, 0.035f, 8, 1.0f, border);
}

/* Renk alpha'sini degistir */
Color ui_alpha(Color c, int a) {
  return (Color){c.r, c.g, c.b, (unsigned char)a};
}

/* Renkleri birlestir (vurgu icin) */
Color ui_mix(Color a, Color b, float t) {
  if (t < 0) t = 0;
  if (t > 1) t = 1;
  return (Color){(unsigned char)(a.r * (1 - t) + b.r * t),
                 (unsigned char)(a.g * (1 - t) + b.g * t),
                 (unsigned char)(a.b * (1 - t) + b.b * t), 255};
}

/* Ashwire Kor Dugum (AW) vektor logosu — 108x80 koordinat uzayi.
 * SVG linearGradient (14,66)->(91,14) ekseniyle birebir ayni renk gecisi. */
static Color aw_grad_color(float gx, float gy) {
  const float dx = 91.0f - 14.0f;
  const float dy = 14.0f - 66.0f;
  const float len2 = dx * dx + dy * dy;
  float t = ((gx - 14.0f) * dx + (gy - 66.0f) * dy) / len2;
  if (t < 0.0f) t = 0.0f;
  if (t > 1.0f) t = 1.0f;
  if (t < 0.48f) return ui_mix(COLOR_TEXT, COLOR_ACCENT, t / 0.48f);
  return ui_mix(COLOR_ACCENT, COLOR_ACCENT2, (t - 0.48f) / 0.52f);
}

void draw_ashwire_logo(float x, float y, float w, float h) {
  static const Vector2 pts[6] = {
      {14.0f, 66.0f}, /* P0: A sol taban */
      {31.0f, 14.0f}, /* P1: A tepe */
      {48.0f, 66.0f}, /* P2: A->W ortak vadi */
      {61.0f, 28.0f}, /* P3: W orta tepe */
      {74.0f, 66.0f}, /* P4: W sag vadi */
      {91.0f, 14.0f}, /* P5: W sag uc */
  };
  float sx = w / 108.0f;
  float sy = h / 80.0f;
  float sc = sx < sy ? sx : sy;
  float ox = x + (w - 108.0f * sc) * 0.5f;
  float oy = y + (h - 80.0f * sc) * 0.5f;
  float thick = 7.5f * sc;
  if (thick < 1.8f) thick = 1.8f;

  Vector2 p[6];
  for (int i = 0; i < 6; i++) {
    p[i].x = ox + pts[i].x * sc;
    p[i].y = oy + pts[i].y * sc;
  }

  const int steps = 10;
  for (int seg = 0; seg < 5; seg++) {
    for (int k = 0; k < steps; k++) {
      float f0 = (float)k / (float)steps;
      float f1 = (float)(k + 1) / (float)steps;
      float g0x = pts[seg].x + (pts[seg + 1].x - pts[seg].x) * f0;
      float g0y = pts[seg].y + (pts[seg + 1].y - pts[seg].y) * f0;
      float g1x = pts[seg].x + (pts[seg + 1].x - pts[seg].x) * f1;
      float g1y = pts[seg].y + (pts[seg + 1].y - pts[seg].y) * f1;
      Vector2 a = {ox + g0x * sc, oy + g0y * sc};
      Vector2 b = {ox + g1x * sc, oy + g1y * sc};
      Color col = aw_grad_color((g0x + g1x) * 0.5f, (g0y + g1y) * 0.5f);
      DrawLineEx(a, b, thick, col);
    }
  }

  /* Yuvarlatilmis kose birlesimleri */
  float jr = thick * 0.5f;
  for (int i = 0; i < 6; i++) {
    DrawCircleV(p[i], jr, aw_grad_color(pts[i].x, pts[i].y));
  }

  /* A icinde parlayan kor dugumu (31, 51) */
  Vector2 ember = {ox + 31.0f * sc, oy + 51.0f * sc};
  DrawCircleV(ember, 6.2f * sc, ui_alpha(COLOR_ACCENT, 42));
  DrawCircleV(ember, 4.6f * sc, COLOR_ACCENT);
  DrawCircleV(ember, 2.1f * sc, COLOR_ACCENT2);

  /* Baslangic ve bitis sinyal dugumleri */
  DrawCircleV(p[0], 3.2f * sc, COLOR_TEXT);
  DrawCircleV(p[5], 3.5f * sc, COLOR_ACCENT2);
}

/* Kalkan ikonu — bos-durum gorselleri icin */
void draw_shield_icon(float cx, float cy, float s, Color fill,
                             Color outline) {
  Vector2 v[6] = {
      {cx, cy - 0.52f * s},
      {cx - 0.56f * s, cy - 0.30f * s},
      {cx - 0.38f * s, cy + 0.26f * s},
      {cx, cy + 0.55f * s},
      {cx + 0.38f * s, cy + 0.26f * s},
      {cx + 0.56f * s, cy - 0.30f * s},
  };
  DrawTriangleFan(v, 6, fill);
  DrawLineStrip(v, 6, outline);
  DrawLineV(v[5], v[0], outline);
}

/* Nabizli LED: pulse=1 ise dis halka nefes alir */
void draw_led(float x, float y, float r, Color c, int pulse) {
  if (pulse) {
    float t = (float)(GetTime() * 2.0);
    float ring = 0.5f + 0.5f * sinf(t);
    DrawCircleLines((int)x, (int)y, r + 2 + ring * 4.0f, ui_alpha(c, 60));
  }
  DrawCircle((int)x, (int)y, r, c);
}

/* Renkli nokta + yaninda kisa etiket */
void draw_dot_label(int x, int y, Color dot, const char *label,
                           int size, Color text) {
  DrawCircle(x + 3, y + size / 2, 3, dot);
  DrawTextC(label, x + 12, y, size, text);
}

/* IDS backend ASCII onem belirteci -> ekranda Turkce gosterim */
const char *sev_tr(const char *sev) {
  if (!sev) return "";
  if (strcmp(sev, "KRITIK") == 0) return "KRİTİK";
  if (strcmp(sev, "YUKSEK") == 0) return "YÜKSEK";
  if (strcmp(sev, "DUSUK") == 0)  return "DÜŞÜK";
  return sev; /* ORTA zaten dogru */
}

/* Secilen onem derecesi -> renk (IDS alarmlari) */
Color severity_color(const char *sev) {
  if (sev && strcmp(sev, "KRITIK") == 0) return COLOR_RED;
  if (sev && strcmp(sev, "YUKSEK") == 0) return COLOR_ORANGE;
  if (sev && strcmp(sev, "ORTA") == 0) return COLOR_YELLOW;
  return COLOR_GREEN; /* DUSUK / bilinmeyen */
}

/* CVE onem derecesi -> renk (port tarayici) */
Color cve_severity_color(const char *sev) {
  if (sev && strcmp(sev, "CRITICAL") == 0) return COLOR_RED;
  if (sev && strcmp(sev, "HIGH") == 0) return COLOR_ORANGE;
  if (sev && strcmp(sev, "MEDIUM") == 0) return COLOR_YELLOW;
  return COLOR_GREEN;
}

/* Protokol -> satir rengi (paket listesi — Ashwire paleti, cyan yok) */
Color proto_color(const char *proto) {
  if (!proto) return COLOR_TEXT;
  if (strcmp(proto, "TCP") == 0) return COLOR_SOFT_ORANGE;
  if (strcmp(proto, "UDP") == 0) return COLOR_ACCENT2;
  if (strcmp(proto, "DNS") == 0 || strcmp(proto, "HTTP") == 0 ||
      strcmp(proto, "TLS") == 0 || strcmp(proto, "DHCP") == 0 ||
      strcmp(proto, "QUIC") == 0)
    return COLOR_GREEN;
  if (strcmp(proto, "ARP") == 0) return COLOR_YELLOW;
  if (strcmp(proto, "ICMP") == 0) return COLOR_RED;
  return COLOR_TEXT_SEC;
}

void draw_custom_scrollbar(float x, float y, float w, float view_h,
                                  float content_h, float *scroll) {
  if (content_h <= view_h)
    return;
  float max_scroll = content_h - view_h;
  float thumb = view_h * (view_h / content_h);
  if (thumb < 20)
    thumb = 20;

  Rectangle track = {x, y, w, view_h};
  if (CheckCollisionPointRec(GetMousePosition(), track)) {
    if (IsMouseButtonDown(MOUSE_BUTTON_LEFT)) {
      float my = GetMousePosition().y - y;
      float percent = (my - thumb / 2) / (view_h - thumb);
      if (percent < 0)
        percent = 0;
      if (percent > 1.0f)
        percent = 1.0f;
      *scroll = percent * max_scroll;
    }
  }

  float thumb_y = y + (*scroll / max_scroll) * (view_h - thumb);
  DrawRectangleRounded(track, 0.5f, 4, (Color){16, 16, 18, 90});
  DrawRectangleRounded((Rectangle){x, thumb_y, w, thumb}, 0.5f, 4,
                       COLOR_SCROLLBAR);
}

/* Panel basligi: vurgu cizgisi + baslik (tutarlı gorunum) */
void draw_panel_title(int x, int y, const char *title, int size,
                             Color color) {
  DrawRectangle(x, y + 2, 3, size - 1, color);
  DrawTextC(title, x + 10, y, size, color);
}

/* Saydam dolgulu rozet (yazi genisligine gore) */
void draw_badge(int x, int y, const char *text, int size, Color color) {
  int w = ui_text_w(text, size) + 12;
  DrawRectangleRounded((Rectangle){(float)x, (float)y, (float)w, size + 6},
                       0.5f, 4, ui_alpha(color, 26));
  DrawRectangleRoundedLinesEx(
      (Rectangle){(float)x, (float)y, (float)w, (float)(size + 6)}, 0.5f, 4,
      1.0f, ui_alpha(color, 70));
  DrawTextC(text, x + 6, y + 3, size, color);
}

/* UTF-8 guvenli piksel genisligine gore kirpma ("..." ile) */
void ui_clip_text(int x, int y, int size, Color col, int maxw, const char *s) {
  if (!s || !*s || maxw <= 0) return;
  char buf[320];
  size_t n = strlen(s);
  if (n >= sizeof(buf)) n = sizeof(buf) - 1;
  memcpy(buf, s, n);
  buf[n] = '\0';

  if (ui_text_w(buf, size) <= maxw) {
    DrawTextC(buf, x, y, size, col);
    return;
  }
  int dots = ui_text_w("...", size);
  while (n > 0 && ui_text_w(buf, size) > maxw - dots) {
    n--;
    while (n > 0 && (((unsigned char)buf[n]) & 0xC0) == 0x80) n--;
    buf[n] = '\0';
  }
  if (n > 0) snprintf(buf + n, sizeof(buf) - n, "...");
  else       snprintf(buf, sizeof(buf), "...");
  DrawTextC(buf, x, y, size, col);
}

/* Sonar/Audit uyumlu bolum basligi: 3px sol cizgi + 9px baslik + sagda ipucu */
void ui_section_header(int x, int y, int w, const char *title, Color bar_col,
                       const char *hint, Color hint_col) {
  DrawRectangle(x, y + 1, 3, 9, bar_col);
  DrawTextC(title, x + 9, y, 9, COLOR_TEXT);
  if (hint && hint[0]) {
    int hw = ui_text_w(hint, 7);
    int max_x = x + 9 + ui_text_w(title, 9) + 8;
    int hx = x + w - hw;
    if (hx >= max_x) DrawTextC(hint, hx, y + 1, 7, hint_col);
  }
}

/* Sonar/Audit uyumlu aksiyon butonu (dusuk dolgulu, keskin kenarlikli) */
int ui_action_btn(Rectangle r, const char *label, Color accent, int enabled,
                  int font_sz) {
  int hov = enabled && CheckCollisionPointRec(GetMousePosition(), r);
  DrawRectangleRounded(r, 0.28f, 5,
                       enabled ? ui_alpha(accent, hov ? 66 : 28)
                               : (Color){22, 22, 24, 180});
  DrawRectangleRoundedLinesEx(r, 0.28f, 5, 1.0f,
                              enabled ? ui_alpha(accent, hov ? 225 : 155)
                                      : (Color){72, 66, 62, 110});
  Color tc = enabled ? (hov ? COLOR_TEXT : COLOR_TEXT_SEC)
                     : ui_alpha(COLOR_TEXT_DIM, 130);
  int maxw = (int)r.width - 6;
  int tw = ui_text_w(label, font_sz);
  int ty = (int)(r.y + (r.height - font_sz) * 0.5f);
  if (maxw > 0 && tw > maxw) {
    ui_clip_text((int)r.x + 3, ty, font_sz, tc, maxw, label);
  } else {
    DrawTextC(label, (int)(r.x + (r.width - tw) * 0.5f), ty, font_sz, tc);
  }
  return enabled && hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
}

/* Sonar/Audit uyumlu ac/kapa secim cipi (aktifken renkli, pasifken notr) */
int ui_toggle_chip(Rectangle r, const char *label, int active, Color col,
                   int enabled, int font_sz) {
  int hov = enabled && CheckCollisionPointRec(GetMousePosition(), r);
  Color bg = active ? ui_alpha(col, hov ? 78 : 56)
                    : (hov ? COLOR_PANEL_HOVER : COLOR_SURFACE2);
  Color bd = active ? ui_alpha(col, 220) : ui_alpha(COLOR_BORDER, 150);
  Color tx = active ? col
                    : (enabled ? (hov ? COLOR_TEXT : COLOR_TEXT_SEC)
                               : ui_alpha(COLOR_TEXT_DIM, 120));
  DrawRectangleRounded(r, 0.28f, 5, bg);
  DrawRectangleRoundedLinesEx(r, 0.28f, 5, 1.0f, bd);
  int maxw = (int)r.width - 6;
  int tw = ui_text_w(label, font_sz);
  int ty = (int)(r.y + (r.height - font_sz) * 0.5f);
  if (maxw > 0 && tw > maxw) {
    ui_clip_text((int)r.x + 3, ty, font_sz, tx, maxw, label);
  } else {
    DrawTextC(label, (int)(r.x + (r.width - tw) * 0.5f), ty, font_sz, tx);
  }
  return enabled && hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
}

/* Kompakt Sonar rozeti: cizilen genisligi doner (yan yana dizilim icin) */
int ui_pill_badge(int x, int y, const char *text, int size, Color c) {
  int w = ui_text_w(text, size) + 10;
  int h = size + 5;
  DrawRectangleRounded((Rectangle){(float)x, (float)y, (float)w, (float)h},
                       0.5f, 4, ui_alpha(c, 30));
  DrawRectangleRoundedLinesEx(
      (Rectangle){(float)x, (float)y, (float)w, (float)h}, 0.5f, 4, 1.0f,
      ui_alpha(c, 130));
  DrawTextC(text, x + 5, y + 2, size, c);
  return w;
}

/* Ortak alt-sekme cubugu — ust HUD paneliyle birebir ayni tasarim:
 * ust barin altindaki 1px ayirici cizgiden sonra koyu serit, ortalanmis
 * kutusuz sekmeler ve aktif sekmede yazinin altinda net renkli cizgi.
 * Doner: bu karede tiklanan sekme indeksi, tiklanmadiysa -1. */
int subtab_bar(int W, int x, int y, const char *const *labels,
               const Color *colors, int count, int active) {
  (void)colors;
  const int H = GUI_SUBBAR_H;
  /* Ust barin 1px alt cizgisinin hemen altinda devam eden koyu serit + alt sinir */
  DrawRectangle(0, y, W, H, COLOR_HEADER_BG);
  DrawRectangle(0, y + H - 1, W, 1, ui_alpha(COLOR_BORDER, 140));

  const int font_sz = 10;
  const float sp = 1.0f;
  const int gap = 24;
  int total_w = 0;
  int tws[8];
  int n = count > 8 ? 8 : count;
  for (int i = 0; i < n; i++) {
    tws[i] = ui_text_w_sp(labels[i], font_sz, sp);
    total_w += tws[i];
    if (i + 1 < n) total_w += gap;
  }

  int tx = (W - total_w) / 2;
  if (tx < x) tx = x;
  int ty = y + (H - font_sz) / 2;

  for (int i = 0; i < n; i++) {
    int tw = tws[i];
    Rectangle hit = {(float)(tx - 8), (float)(y + 2), (float)(tw + 16),
                     (float)(H - 4)};
    int hov = CheckCollisionPointRec(GetMousePosition(), hit);
    Color tc = (i == active || hov) ? COLOR_TEXT : COLOR_TEXT_DIM;

    if (g_custom_font.texture.id > 0) {
      DrawTextEx(g_custom_font, labels[i], (Vector2){(float)tx, (float)ty},
                 (float)font_sz, sp, tc);
    } else {
      DrawText(labels[i], tx, ty, font_sz, tc);
    }

    if (i == active) {
      DrawRectangle(tx, ty + font_sz + 3, tw, 2, COLOR_ACCENT);
    }

    if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) return i;
    tx += tw + gap;
  }
  return -1;
}
