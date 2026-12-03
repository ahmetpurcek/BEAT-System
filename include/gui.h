/*
 * gui.h — raylib GUI Modülü (Ashwire)
 *
 * Ashwire arayuzu:
 *  - Koyu gri zemin, siyah paneller, kirmizi ve koyu sari aksan
 *  - Sekmeler: DASHBOARD / WARDEN / SIPHON / SONAR / ARBITER / SENTINEL
 *  - Tum backend yuzeyi cizilir: ag taramasi, WARDEN IDS alarmlari,
 *    SIPHON paket yakalama (Wireshark-tarzi PDU + hex), SONAR port taramasi + CVE.
 */
#ifndef GUI_H
#define GUI_H
#include "raylib.h"

/* ============================================================
 * Ashwire Paleti
 * Agirlik: koyu gri > siyah > kirmizi > koyu sari
 * Kucuk durum isaretlerinde (acik/kapali, onem) ek renkler kalir.
 * ============================================================ */

/* Zeminler — cogunluk koyu gri, derin alanlar siyah */
#define COLOR_BG            (Color){ 46,  46,  50, 255 }  /* koyu gri */
#define COLOR_PANEL         (Color){ 34,  34,  38, 255 }  /* koyu gri panel */
#define COLOR_PANEL_HOVER   (Color){ 62,  58,  56, 255 }
#define COLOR_SURFACE       (Color){ 24,  24,  26, 255 }  /* siyaha yakin */
#define COLOR_SURFACE2      (Color){ 54,  52,  50, 255 }
#define COLOR_BORDER        (Color){ 82,  76,  72, 210 }
#define COLOR_HEADER_BG     (Color){ 10,  10,  12, 255 }  /* siyah */
#define COLOR_TERMINAL_BG   (Color){  6,   6,   8, 255 }  /* siyah */

/* Aksanlar — canli/doygun tonlar (koyu zemin uzerinde parlak okunur) */
#define COLOR_ACCENT        (Color){ 240,  52,  58, 255 }  /* canli kirmizi */
#define COLOR_ACCENT2       (Color){ 250, 176,  36, 255 }  /* canli amber */
#define COLOR_GREEN         (Color){  38, 214, 126, 255 }  /* canli yesil */
#define COLOR_AMBER         (Color){ 250, 170,  34, 255 }
#define COLOR_RED           (Color){ 245,  72,  68, 255 }
#define COLOR_RED_MON       (Color){ 255,  90, 120, 255 }  /* izleme: pembemsi, onemli kirmizi */


/* Onem derecesi (kucuk rozetler, ayirt edilebilir):
 * KRITIK=kirmizi, YUKSEK=turuncu, ORTA=koyu sari, DUSUK=yesil. */
#define COLOR_ORANGE        (Color){ 255, 132,  44, 255 }
#define COLOR_SOFT_ORANGE   (Color){ 248, 150,  74, 255 }  /* yumusak turuncu (TLS, ikincil vurgu) */
#define COLOR_YELLOW        (Color){ 252, 216,  58, 255 }
#define COLOR_CYAN          (Color){  62, 214, 242, 255 }  /* canli cyan (TCP) */

/* Metin */
#define COLOR_TEXT          (Color){ 236, 232, 226, 255 }
#define COLOR_TEXT_SEC      (Color){ 188, 182, 174, 255 }
#define COLOR_TEXT_DIM      (Color){ 138, 132, 126, 255 }

/* Etkilesim */
#define COLOR_SELECTED      (Color){ 240,  52,  58,  60 }
#define COLOR_SCROLLBAR     (Color){ 122,  78,  72, 190 }

/* ========== Tabs ========== */
typedef enum {
    TAB_DASHBOARD = 0,
    TAB_WARDEN,     /* WARDEN — IDS alarm merkezi */
    TAB_SIPHON,     /* SIPHON — paket yakalama ve analiz */
    TAB_SONAR,      /* SONAR — port ve servis tarayici */
    TAB_ARBITER,    /* ARBITER — kural, bloklama ve hiz sinirlama */
    TAB_SENTINEL,   /* SENTINEL — otonom kamera kesif ve denetim hatti */
    TAB_COUNT
} GuiTab;

/* ========== Paylasilan cizim baglami (gui_camera vb. moduller icin) ========== */
Font  gui_font(void);   /* aktif TTF (yoksa texture.id==0) */
float gui_scale(void);  /* mantiksal->fiziksel olcek (Camera2D zoom) */

/* ========== Genel API (degismedi) ========== */
void gui_init(int width, int height);
void gui_cleanup(void);
void gui_draw(void);
int  gui_should_close(void);
void gui_select_device(const char *ip);

#endif /* GUI_H */

