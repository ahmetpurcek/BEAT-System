#define RAYGUI_IMPLEMENTATION
/*
 * gui_widgets.c — ortak cizim yardimcilari (scissor, metin, panel, LED, rozet, scrollbar)
 *
 * src/gui.c'den bolunen BEAT System arayuz modulu.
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

int ui_text_w(const char *text, int size) {
  if (g_custom_font.texture.id > 0) {
    Vector2 m = MeasureTextEx(g_custom_font, text, (float)size, 1.0f);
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

/* Kalkan ikonu — brand ve bos-durum gorselleri icin */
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

/* Protokol -> satir rengi (paket listesi) */
Color proto_color(const char *proto) {
  if (!proto) return COLOR_TEXT;
  if (strcmp(proto, "TCP") == 0) return COLOR_CYAN;
  if (strcmp(proto, "UDP") == 0) return COLOR_ACCENT2;
  if (strcmp(proto, "DNS") == 0 || strcmp(proto, "HTTP") == 0 ||
      strcmp(proto, "TLS") == 0 || strcmp(proto, "DHCP") == 0)
    return COLOR_GREEN;
  if (strcmp(proto, "ARP") == 0) return COLOR_AMBER;
  if (strcmp(proto, "ICMP") == 0) return COLOR_RED;
  return COLOR_TEXT;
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

/* Ortak alt-sekme cubugu — metne gore kompakt genislik, sola yasli.
 * Aktif sekme yalnizca dolgu + kenarlik ile belirtilir (alt cizgi yok).
 * Decider ve SENTINEL ayni sabitleri kullanir: boyutlar birebir aynidir.
 * Doner: bu karede tiklanan sekme indeksi, tiklanmadiysa -1. */
#define SUBTAB_H      26
#define SUBTAB_PAD_X  15   /* her yanda; toplam 30px */
#define SUBTAB_MIN_W  116  /* Decider ve SENTINEL alt sekmeleri birebir esit genislikte */

int subtab_bar(int x, int y, const char *const *labels, const Color *colors,
               int count, int active) {
  int sw = SUBTAB_MIN_W;
  for (int i = 0; i < count; i++) {
    int w = ui_text_w(labels[i], 12) + SUBTAB_PAD_X * 2;
    if (w > sw) sw = w;
  }
  int stx = x;
  for (int i = 0; i < count; i++) {
    Rectangle sb = {(float)stx, (float)y, (float)sw, (float)SUBTAB_H};
    int hov = CheckCollisionPointRec(GetMousePosition(), sb);
    int tw = ui_text_w(labels[i], 12);
    int tx = (int)sb.x + (sw - tw) / 2;
    int ty = (int)sb.y + (SUBTAB_H - 12) / 2;
    if (i == active) {
      DrawRectangleRounded(sb, 0.45f, 4, COLOR_SELECTED);
      DrawRectangleRoundedLinesEx(sb, 0.45f, 4, 1.0f,
                                  ui_alpha(colors[i], 170));
      DrawTextC(labels[i], tx, ty, 12, COLOR_TEXT);
    } else {
      if (hov) DrawRectangleRounded(sb, 0.45f, 4, (Color){255, 255, 255, 8});
      DrawTextC(labels[i], tx, ty, 12,
                hov ? COLOR_TEXT_SEC : COLOR_TEXT_DIM);
    }
    if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) return i;
    stx += sw + 6;
  }
  return -1;
}
