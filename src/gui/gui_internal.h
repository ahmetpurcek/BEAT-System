/*
 * gui_internal.h — GUI modulleri arasi paylasim basligi
 *
 * src/gui.c'nin 9 parcaya bolunmesiyle olusan dosyalar arasinda
 * paylasilan tipler/prototipler/extern bildirimleri burada toplanir.
 * Her gui_*.c dosyasi ilk olarak bu basligi include eder.
 */
#ifndef GUI_INTERNAL_H
#define GUI_INTERNAL_H

#include "gui.h"
#include "arp_scanner.h"
#include "filter_engine.h"
#include "siphon.h"
#include "warden.h"
#include "arp_block.h"
#include "platform.h"
#include "sonar.h"
#include "cve_db.h"
#include "arbiter.h"
#include "atlas.h"
#include "aegis.h"
#include "utils.h"
#include "sentinel_discovery.h"
#include "sentinel_access.h"
#include "sentinel_vuln.h"
#include "sentinel_video.h"
#include "sentinel.h"
#include "raygui.h"
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <stdlib.h>
#include <stdarg.h>
#include <pthread.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <sys/stat.h>
#include <sys/types.h>

/* Izleme listesi kapasitesi (extern bildirimlerinde gerekli) */
#define MON_LIST_MAX 128

/* Birlesik HUD ust cubuk + alt sekme seridi yukseklikleri */
#define GUI_HEADER_H  42
#define GUI_SUBBAR_H  30
#define GUI_CONTENT_Y 50

/* ===== Moduller arasi paylasilan durum ===== */
extern GuiTab g_active_tab;
extern char g_capture_active_ip[MAX_IP_LEN];
extern int g_capture_all;
extern char g_capture_iface[MAX_IFACE_LEN];
extern Font g_custom_font;
extern int g_ids_alert_count;
extern int g_ids_alert_map[IDS_MAX_GUI_ALERTS];
extern int g_ids_alert_view_count;
extern IdsGuiAlert g_ids_alerts_snapshot[IDS_MAX_GUI_ALERTS];
extern int g_ids_sev_filter;
extern double g_last_refresh;
extern int g_mon_count;
extern char g_mon_ips[MON_LIST_MAX][MAX_IP_LEN];
extern char g_mon_notice[128];
extern double g_mon_notice_ts;
extern int g_nm_flow_dirty;
extern int g_nm_flow_paused;
extern ScanResults g_scan;
extern ScanLog g_scanlog;
extern float g_scroll_device_detail;
extern char g_selected_device_ip[MAX_IP_LEN];
extern int g_selected_packet_num;
extern float g_ui_scale;

/* ===== Moduller arasi fonksiyonlar ===== */
void mon_notice_set(const char *msg);
int mon_list_has(const char *ip);
int mon_list_active(void);
int mon_list_toggle(const char *ip);
int mon_list_remove_at(int idx);
void ids_rebuild_alert_view(void);
void mon_list_sync_scope(void);
void BeginScissorModeScaled(int x, int y, int width, int height);
void ui_end_scissor(void);
int ui_textbox(Rectangle bounds, char *text, int textSize, bool editMode);
void ui_textsel_begin_frame(int W, int H);
void ui_textsel_end_frame(int W, int H);
void ui_textsel_cancel_drag(void);
void DrawTextC(const char *text, int x, int y, int size, Color color);
void DrawTextBold(const char *text, int x, int y, int size, float spacing, Color color);
int ui_text_w(const char *text, int size);
int ui_text_w_sp(const char *text, int size, float spacing);
void DrawRoundedPanel(Rectangle r, Color bg, Color border);
Color ui_alpha(Color c, int a);
Color ui_mix(Color a, Color b, float t);
void draw_ashwire_logo(float x, float y, float w, float h);
void draw_shield_icon(float cx, float cy, float s, Color fill, Color outline);
void draw_led(float x, float y, float r, Color c, int pulse);
void draw_dot_label(int x, int y, Color dot, const char *label, int size, Color text);
const char *sev_tr(const char *sev);
Color severity_color(const char *sev);
Color cve_severity_color(const char *sev);
Color proto_color(const char *proto);
void draw_custom_scrollbar(float x, float y, float w, float view_h, float content_h, float *scroll);
void draw_panel_title(int x, int y, const char *title, int size, Color color);
void draw_badge(int x, int y, const char *text, int size, Color color);
void ui_clip_text(int x, int y, int size, Color col, int maxw, const char *s);
void ui_section_header(int x, int y, int w, const char *title, Color bar_col,
                       const char *hint, Color hint_col);
int ui_action_btn(Rectangle r, const char *label, Color accent, int enabled,
                  int font_sz);
int ui_toggle_chip(Rectangle r, const char *label, int active, Color col,
                   int enabled, int font_sz);
int ui_pill_badge(int x, int y, const char *text, int size, Color c);
int subtab_bar(int W, int x, int y, const char *const *labels,
               const Color *colors, int count, int active);
void gui_camera_init(void);
void gui_camera_cleanup(void);
void gui_camera_tick(void);
void draw_header(int W);
void draw_stat_card(Rectangle r, const char *label, const char *value, Color valColor, const char *sub);
void blocklist_refresh(void);
void draw_panel_dashboard(int W, int H);
void draw_panel_atlas(int W, int H);
void gui_atlas_cleanup(void);
void gui_siphon_filter_ip(const char *ip);
void gui_sonar_focus_ip(const char *ip);
void gui_arbiter_focus_ip(const char *ip);
void capture_stop_all(void);
void capture_start_all(void);
void capture_start_for(const char *ip);
void draw_panel_warden(int W, int H);
void dui_job_shutdown(void);
void draw_panel_arbiter(int W, int H);
void draw_panel_aegis(int W, int H);
void draw_panel_siphon(int W, int H);
void draw_panel_sonar(int W, int H);
void gui_sonar_cleanup(void);
void gui_init(int width, int height);
void gui_cleanup(void);
int gui_should_close(void);
Font gui_font(void);
float gui_scale(void);
void gui_draw(void);
void gui_select_device(const char *ip);
void draw_panel_sentinel(int W, int H);

/* Tum sekmelerde scissor takibi + gelismis GuiTextBox (Ctrl+A/C/X/V + sag tik) */
#ifndef GUI_WIDGETS_IMPL
#define EndScissorMode() ui_end_scissor()
#define GuiTextBox(bounds, text, textSize, editMode) \
  ui_textbox((bounds), (text), (textSize), (editMode))
#endif

#endif /* GUI_INTERNAL_H */
