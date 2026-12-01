/*
 * gui_sentinel.c — SENTINEL v2 sekmesi + kamera listesi/izleme hatlari
 *
 * src/gui.c'den bolunen BEAT System arayuz modulu.
 * Fonksiyon govipleri ve davranis DEGISTIRILMEDI; yalnizca dosya siniri,
 * include'lar ve paylasim icin extern/prototip bildirimleri duzenlendi.
 */
#include "gui_internal.h"

/* ========== Kamera modülü (gui_camera.c'den entegre) ========== */
#define GC_MAX        128
#define GC_ROW_H      26
#define GC_SNAP_DIR   "snapshots"

typedef enum {
  GC_DISCOVERED = 0,
  GC_TRYING,
  GC_OPEN,
  GC_CREDS,
  GC_ACCESSED,
  GC_STREAMING,
  GC_FAILED
} GcState;

typedef struct {
  char     ip[MAX_IP_LEN];
  char     mac[MAX_MAC_LEN];
  char     vendor[64];
  char     model[64];
  int      rtsp_port;
  int      http_port;
  int      auth_required;
  char     realm[CAM_REALM_LEN];
  char     base_url[CAM_URL_LEN];
  GcState  state;
  int      stream_slot;
  int      recording;
  char     found_url[CAM_URL_LEN];
  char     found_user[64];
  char     found_pass[64];
  int      onvif_used;
  int      unidentified;   /* dusuk guvenli, tanimlanamayan aday */
  int      tried, total;
  unsigned vuln_mask;
  char     note[CA_ERR_LEN];
  char     info[192];
} GcEntry;

typedef enum { SN_SUB_CAM = 0, SN_SUB_WATCH, SN_SUB_ENGINE, SN_SUB_COUNT } SnSubTab;

/* ===== Modul durumu ===== */
static GcEntry g_cam[GC_MAX];
static int     g_cam_n = 0;
static char    g_cam_sel[MAX_IP_LEN] = {0};
static float   g_cam_scroll_list   = 0.0f;
static float   g_cam_scroll_detail = 0.0f;
static char    g_cam_msg[192]   = {0};
static char    g_cam_muser[64]  = {0};
static char    g_cam_mpass[64]  = {0};
static int     g_cam_muser_edit = 0;
static int     g_cam_mpass_edit = 0;
static double  g_cam_last_sync  = 0.0;
static int     g_cam_ready      = 0;
static int     g_cam_scan_running = 0;
static char    g_cam_target[64] = {0};
static int     g_cam_target_edit = 0;
static SnSubTab g_sn_sub = SN_SUB_CAM;
static float    g_sn_watch_scroll = 0.0f;
/* Motor alt sekmesi */
static int   g_sn_aggr = 2;
static int   g_sn_pivot = 0;
static int   g_sn_fuzz = 1;
static int   g_sn_cloud = 1;
static char  g_sn_fw_path[SN_PATH_LEN] = {0};
static char  g_sn_window[32] = {0};
static int   g_sn_fw_edit = 0;
static int   g_sn_window_edit = 0;
static int   g_sn_find_desc = 1;
static float g_sn_log_scroll = 0.0f;
static float g_sn_find_scroll = 0.0f;
static char  g_sn_engine_msg[160] = {0};

/* ===== Dosya ici prototipler ===== */
static const char *gc_state_text(GcState s);
static Color gc_state_color(GcState s);
static int gc_text_w(const char *t, int size);
static int draw_cam_btn(Rectangle r, const char *label, Color accent, int enabled);
static int gc_find(const char *ip);
static void gc_close_stream(GcEntry *e);
static int gc_add(const char *ip);
static void gc_remove(int idx);
static void gc_clear_all(void);
static void gc_merge_discovery(void);
static void gc_do_scan(void);
static void gc_do_access(GcEntry *e);
static void gc_do_manual(GcEntry *e);
static void gc_do_watch(GcEntry *e);
static void gc_do_snapshot(GcEntry *e);
static void gc_do_record(GcEntry *e);
static void gc_do_fingerprint(GcEntry *e);
static void gc_do_vuln(GcEntry *e);
static void gc_update_from_jobs(void);
static void gc_poll_streams(void);
static void gui_camera_draw_list_panel(int rx, int ry, int rw, int rh);
static void sn_clip(const char *in, char *out, int olen, int maxw, int size);
static void sn_subtab_bar(int y0);
static int sn_draw_vulns(int x, int y, const GcEntry *e, int maxw, int ylimit);
static void sn_draw_cam_detail(int rx, int ry, int rw, int rh);
static void sn_draw_watch(int W, int py, int panel_h);
static void sn_draw_engine(int W, int py, int panel_h);
static void sn_engine_apply_settings(void);

static const char *gc_state_text(GcState s) {
  switch (s) {
  case GC_DISCOVERED: return "keşfedildi";
  case GC_TRYING:     return "deneniyor";
  case GC_OPEN:       return "açık akış";
  case GC_CREDS:      return "parola bulundu";
  case GC_ACCESSED:   return "erişildi";
  case GC_STREAMING:  return "izleniyor";
  case GC_FAILED:     return "erişilemedi";
  default:            return "?";
  }
}

static Color gc_state_color(GcState s) {
  switch (s) {
  case GC_DISCOVERED: return COLOR_TEXT_DIM;
  case GC_TRYING:     return COLOR_AMBER;
  case GC_OPEN:       return COLOR_RED;
  case GC_CREDS:      return COLOR_YELLOW;
  case GC_ACCESSED:   return COLOR_ACCENT;
  case GC_STREAMING:  return COLOR_GREEN;
  case GC_FAILED:     return COLOR_RED;
  default:            return COLOR_TEXT_SEC;
  }
}

/* Kamera modülü için metin genişliği (özel font ile) */
static int gc_text_w(const char *t, int size) {
  if (!t || !t[0]) return 0;
  if (g_custom_font.texture.id > 0)
    return (int)MeasureTextEx(g_custom_font, t, (float)size, 1.0f).x;
  return MeasureText(t, size);
}

/* Kamera buton yardımcısı: cam_btn eşdeğeri, gui.c stili */
static int draw_cam_btn(Rectangle r, const char *label, Color accent, int enabled) {
  Vector2 mp = GetMousePosition();
  int hov = enabled && CheckCollisionPointRec(mp, r);
  DrawRectangleRounded(r, 0.28f, 4,
                       enabled ? ui_alpha(accent, hov ? 64 : 26)
                               : (Color){22, 22, 24, 180});
  DrawRectangleRoundedLinesEx(r, 0.28f, 4, 1.0f,
                              enabled ? ui_alpha(accent, hov ? 220 : 150)
                                      : (Color){72, 66, 62, 120});
  int tw = gc_text_w(label, 10);
  int inner = (int)r.width - 8;
  /* Etiket sığmıyorsa kıs */
  if (tw > inner) tw = inner;
  Color tc = enabled ? (hov ? COLOR_TEXT : COLOR_TEXT_SEC) : COLOR_TEXT_DIM;
  DrawTextC(label, (int)(r.x + (r.width - gc_text_w(label, 10)) * 0.5f),
            (int)(r.y + r.height * 0.5f - 6), 10, tc);
  return enabled && hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
}

/* Kamera liste yönetim yardımcıları */
static int  gc_find(const char *ip) {
  for (int i = 0; i < g_cam_n; i++)
    if (strcmp(g_cam[i].ip, ip) == 0) return i;
  return -1;
}

static void gc_close_stream(GcEntry *e) {
  if (e->stream_slot >= 0) {
    if (sentinel_video_recording(e->stream_slot))
      sentinel_video_record_stop(e->stream_slot);
    sentinel_video_close(e->stream_slot);
    e->stream_slot = -1;
    e->recording = 0;
  }
}

static int gc_add(const char *ip) {
  if (g_cam_n >= GC_MAX) return -1;
  if (gc_find(ip) >= 0) return gc_find(ip);
  GcEntry *e = &g_cam[g_cam_n];
  memset(e, 0, sizeof(*e));
  snprintf(e->ip, sizeof(e->ip), "%s", ip);
  e->state = GC_DISCOVERED;
  e->stream_slot = -1;
  snprintf(e->base_url, sizeof(e->base_url), "rtsp://%s:554/", ip);
  return g_cam_n++;
}

static void gc_remove(int idx) {
  if (idx < 0 || idx >= g_cam_n) return;
  gc_close_stream(&g_cam[idx]);
  for (int i = idx; i < g_cam_n - 1; i++) g_cam[i] = g_cam[i + 1];
  g_cam_n--;
}

static void gc_clear_all(void) {
  for (int i = 0; i < g_cam_n; i++) gc_close_stream(&g_cam[i]);
  g_cam_n = 0;
  g_cam_sel[0] = '\0';
  g_cam_scroll_list = 0;
}

static void gc_merge_discovery(void) {
  CameraScanResults res;
  memset(&res, 0, sizeof(res));
  sentinel_discovery_get_results(&res);
  g_cam_scan_running = res.is_scanning;
  if (res.count <= 0) return;
  for (int i = 0; i < res.count; i++) {
    CameraDevice *c = &res.cameras[i];
    if (!c->ip[0]) continue;
    int idx = gc_find(c->ip);
    if (idx < 0) idx = gc_add(c->ip);
    if (idx < 0) continue;
    GcEntry *e = &g_cam[idx];
    if (c->mac[0] && !e->mac[0]) snprintf(e->mac, sizeof(e->mac), "%s", c->mac);
    if (c->vendor[0]) snprintf(e->vendor, sizeof(e->vendor), "%s", c->vendor);
    if (c->manufacturer[0] && !e->model[0])
      snprintf(e->model, sizeof(e->model), "%.63s", c->manufacturer);
    else if (c->model[0])
      snprintf(e->model, sizeof(e->model), "%.63s", c->model);
    e->rtsp_port = c->rtsp_port > 0 ? c->rtsp_port : (c->ports[0] ? 554 : 0);
    if (e->rtsp_port == 0) e->rtsp_port = 554;
    e->http_port = c->http_port;
    e->auth_required = c->rtsp_auth_required;
    if (c->rtsp_realm[0]) snprintf(e->realm, sizeof(e->realm), "%s", c->rtsp_realm);
    e->onvif_used = c->has_onvif;
    e->unidentified = (c->confidence < 20 &&
                       strcmp(c->manufacturer, "Bilinmiyor") == 0);
    if (e->state == GC_DISCOVERED && c->mac[0] && !e->note[0])
      snprintf(e->note, sizeof(e->note), "güven: %d%%", c->confidence);
    char base[CAM_URL_LEN];
    sentinel_discovery_rtsp_url(c, base, sizeof(base));
    if (base[0]) snprintf(e->base_url, sizeof(e->base_url), "%s", base);
  }
}

/* Kamera aksiyon fonksiyonları */
static void gc_do_scan(void) {
  if (sentinel_discovery_is_scanning()) { sentinel_discovery_cancel(); return; }
  if (g_cam_target[0])
    snprintf(g_cam_msg, sizeof(g_cam_msg), "Kamera keşfi başlatıldı: %s", g_cam_target);
  else
    snprintf(g_cam_msg, sizeof(g_cam_msg), "Kamera keşfi başlatıldı (yerel ağ)...");
  sentinel_discovery_start_async(g_cam_target[0] ? g_cam_target : NULL);
  g_cam_scan_running = 1;
}

static void gc_do_access(GcEntry *e) {
  sentinel_access_set_context(e->ip, e->http_port, e->vendor);
  int port = e->rtsp_port > 0 ? e->rtsp_port : 554;
  if (sentinel_access_start(e->ip, port, e->base_url, e->auth_required, e->realm) == 0) {
    e->state = GC_TRYING;
    snprintf(e->note, sizeof(e->note), "otonom erişim başlatıldı...");
    snprintf(g_cam_msg, sizeof(g_cam_msg), "%s için erişim denemesi başlatıldı.", e->ip);
  } else {
    snprintf(e->note, sizeof(e->note), "erişim kuyruğa alınamadı");
  }
}

static void gc_do_manual(GcEntry *e) {
  if (!g_cam_muser[0] && !g_cam_mpass[0]) {
    snprintf(g_cam_msg, sizeof(g_cam_msg), "Kullanıcı/parola boş.");
    return;
  }
  sentinel_access_set_context(e->ip, e->http_port, e->vendor);
  snprintf(e->note, sizeof(e->note), "elle: %s/%.16s", g_cam_muser, g_cam_mpass);
  if (sentinel_access_try_credentials(e->ip, g_cam_muser, g_cam_mpass) == 0) {
    e->state = GC_TRYING;
    snprintf(g_cam_msg, sizeof(g_cam_msg), "%s için elle kimlik denemesi.", e->ip);
  } else {
    snprintf(e->note, sizeof(e->note), "elle deneme başlatılamadı (meşgul?)");
  }
}

static void gc_do_watch(GcEntry *e) {
  if (e->stream_slot >= 0) return;
  if (!sentinel_video_ffmpeg_available()) {
    snprintf(e->note, sizeof(e->note), "ffmpeg yok - izleme devre dışı");
    snprintf(g_cam_msg, sizeof(g_cam_msg), "ffmpeg bulunamadı; izleme yapılamaz.");
    return;
  }
  if (!e->found_url[0]) {
    snprintf(g_cam_msg, sizeof(g_cam_msg), "Önce erişin (found_url yok).");
    return;
  }
  int slot = sentinel_video_open(e->found_url, 0, 0, VS_DECODE_SOFT, 1);
  if (slot < 0) { snprintf(e->note, sizeof(e->note), "akış açılamadı"); return; }
  sentinel_video_set_reconnect(slot, 1);
  e->stream_slot = slot;
  e->state = GC_STREAMING;
  snprintf(g_cam_msg, sizeof(g_cam_msg), "%s izleniyor: %s", e->ip, e->found_url);
}

static void gc_do_snapshot(GcEntry *e) {
  char path[300];
  snprintf(path, sizeof(path), GC_SNAP_DIR "/cam_%s.png", e->ip);
  mkdir(GC_SNAP_DIR, 0755);
  int rc = -1;
  if (e->stream_slot >= 0) rc = sentinel_video_snapshot(e->stream_slot, path);
  if (rc != 0) rc = sentinel_access_snapshot(e->ip, path);
  if (rc == 0)
    snprintf(g_cam_msg, sizeof(g_cam_msg), "Anlık görüntü kaydedildi: %.150s", path);
  else
    snprintf(g_cam_msg, sizeof(g_cam_msg), "Snapshot alınamadı (%s).", e->ip);
}

static void gc_do_record(GcEntry *e) {
  if (e->stream_slot < 0) {
    snprintf(g_cam_msg, sizeof(g_cam_msg), "Kayıt için önce izleyin.");
    return;
  }
  if (sentinel_video_recording(e->stream_slot)) {
    sentinel_video_record_stop(e->stream_slot);
    e->recording = 0;
    snprintf(g_cam_msg, sizeof(g_cam_msg), "Kayıt durduruldu.");
  } else {
    char pat[300];
    mkdir(GC_SNAP_DIR, 0755);
    snprintf(pat, sizeof(pat), GC_SNAP_DIR "/rec_%s_%%03d.mp4", e->ip);
    if (sentinel_video_record_start(e->stream_slot, pat, 60) == 0) {
      e->recording = 1;
      snprintf(g_cam_msg, sizeof(g_cam_msg), "Kayıt başladı (%.150s).", pat);
    } else {
      snprintf(g_cam_msg, sizeof(g_cam_msg), "Kayıt başlatılamadı.");
    }
  }
}

static void gc_do_fingerprint(GcEntry *e) {
  int hp = e->http_port > 0 ? e->http_port : 80;
  char vendor[64]={0}, model[64]={0}, fw[64]={0}, serial[64]={0};
  snprintf(g_cam_msg, sizeof(g_cam_msg), "Parmak izi sorgulanıyor (%s)...", e->ip);
  int n = sentinel_vuln_fingerprint_http(e->ip, hp, 0, vendor, sizeof(vendor),
                                       model, sizeof(model), fw, sizeof(fw),
                                       serial, sizeof(serial));
  if (vendor[0] && !e->vendor[0]) snprintf(e->vendor, sizeof(e->vendor), "%s", vendor);
  if (model[0]) snprintf(e->model, sizeof(e->model), "%s", model);
  OnvifDeviceInfo di; memset(&di, 0, sizeof(di));
  static const CamCred onvif_seed[] = {
    {"admin","admin"},{"admin","12345"},{"admin",""},
    {"admin","password"},{"root","root"},{NULL,NULL}};
  int got_onvif = 0;
  for (int i = 0; onvif_seed[i].user; i++)
    if (onvif_probe_device(e->ip, hp, 0, onvif_seed[i].user,
                           onvif_seed[i].pass, &di) == 0) { got_onvif=1; break; }
  char vb[80]={0},mb[80]={0},fb[80]={0},sb[80]={0};
  if (vendor[0]) snprintf(vb,sizeof(vb)," vendor=%.40s",vendor);
  if (model[0])  snprintf(mb,sizeof(mb)," model=%.40s",model);
  if (fw[0])     snprintf(fb,sizeof(fb)," fw=%.40s",fw);
  if (serial[0]) snprintf(sb,sizeof(sb)," s/n=%.40s",serial);
  snprintf(e->info,sizeof(e->info),"HTTP:%s%s%s%s%s | ONVIF:%s",
           n>0?" bulundu":"-",vb,mb,fb,sb,got_onvif?" bulundu":"-");
  if (got_onvif) {
    e->onvif_used = 1;
    if (di.manufacturer[0]) snprintf(e->vendor,sizeof(e->vendor),"%.63s",di.manufacturer);
    if (di.model[0])         snprintf(e->model,sizeof(e->model),"%.63s",di.model);
    if (di.stream_uri[0] && !e->found_url[0])
      snprintf(e->found_url,sizeof(e->found_url),"%s",di.stream_uri);
  }
  snprintf(g_cam_msg, sizeof(g_cam_msg), "Parmak izi tamam (%s).", e->ip);
}

static void gc_do_vuln(GcEntry *e) {
  int hp = e->http_port > 0 ? e->http_port : 80;
  char detail[CA_ERR_LEN] = {0};
  snprintf(g_cam_msg, sizeof(g_cam_msg), "Zafiyet sondaları (%s)...", e->ip);
  unsigned m = sentinel_vuln_probe_authbypass(e->ip, hp, 0,
                                            e->vendor[0] ? e->vendor : NULL,
                                            detail, sizeof(detail));
  e->vuln_mask = m;
  if (m) {
    snprintf(e->note, sizeof(e->note), "ZAFİYET: %s", detail[0]?detail:"bulundu");
    snprintf(g_cam_msg, sizeof(g_cam_msg), "%s: bilinen zafiyet bulgusu!", e->ip);
  } else {
    snprintf(e->note, sizeof(e->note), "bilinen zafiyet sondası temiz");
    snprintf(g_cam_msg, sizeof(g_cam_msg), "%s: zafiyet sondası sonuç yok.", e->ip);
  }
}

/* Kamera durum senkronizasyonu */
static void gc_update_from_jobs(void) {
  for (int i = 0; i < g_cam_n; i++) {
    GcEntry *e = &g_cam[i];
    CameraAccessJob job; memset(&job, 0, sizeof(job));
    if (!sentinel_access_get(e->ip, &job)) continue;
    e->tried = job.tried; e->total = job.total;
    e->vuln_mask = job.vuln_mask;
    if (job.vuln_detail[0]) snprintf(e->note,sizeof(e->note),"%s",job.vuln_detail);
    else if (job.last_error[0]) snprintf(e->note,sizeof(e->note),"%s",job.last_error);
    if (job.found_url[0])  snprintf(e->found_url,sizeof(e->found_url),"%s",job.found_url);
    if (job.found_user[0]) snprintf(e->found_user,sizeof(e->found_user),"%s",job.found_user);
    if (job.found_pass[0]) snprintf(e->found_pass,sizeof(e->found_pass),"%s",job.found_pass);
    if (job.onvif_used) e->onvif_used = 1;
    if (e->stream_slot >= 0) { e->state = GC_STREAMING; continue; }
    switch (job.state) {
    case CA_QUEUED:
    case CA_RUNNING: e->state = GC_TRYING; break;
    case CA_FOUND:
      if (job.open_stream) e->state = GC_OPEN;
      else if (job.onvif_used) e->state = GC_ACCESSED;
      else e->state = GC_CREDS;
      break;
    case CA_FAILED:
    case CA_CANCELLED: e->state = GC_FAILED; break;
    default: break;
    }
  }
}

static void gc_poll_streams(void) {
  for (int i = 0; i < g_cam_n; i++) {
    GcEntry *e = &g_cam[i];
    if (e->stream_slot < 0) continue;
    sentinel_video_poll(e->stream_slot);
    int st = sentinel_video_state(e->stream_slot);
    if (st == VS_ST_ERROR) {
      snprintf(e->note, sizeof(e->note), "akış hata/kesildi");
      e->state = GC_ACCESSED;
    } else if (st == VS_ST_PLAYING) {
      e->state = GC_STREAMING;
    }
    if (e->recording && !sentinel_video_recording(e->stream_slot))
      e->recording = 0;
  }
}

/* Kamera modülü public yaşam döngüsü (gui_init/cleanup/draw'dan çağrılır) */
void gui_camera_init(void) {
  if (g_cam_ready) return;
  /* Motoru GUI acilisinda bir kez hazirla; sentinel.yaml aranmaz. */
  sn_init(NULL);
  sentinel_discovery_init();
  sentinel_access_init();
  sentinel_video_system_init();
  mkdir(GC_SNAP_DIR, 0755);
  g_cam_last_sync = GetTime();
  g_cam_ready = 1;
  snprintf(g_cam_msg, sizeof(g_cam_msg), "Kamera modülü hazır.");
}

void gui_camera_cleanup(void) {
  if (!g_cam_ready) return;
  sn_stop_run();
  sn_shutdown();
  for (int i = 0; i < g_cam_n; i++) gc_close_stream(&g_cam[i]);
  sentinel_video_system_shutdown();
  sentinel_access_shutdown();
  sentinel_discovery_cleanup();
  g_cam_ready = 0;
}

void gui_camera_tick(void) {
  if (!g_cam_ready) return;
  double now = GetTime();
  gc_update_from_jobs();
  gc_poll_streams();
  if (now - g_cam_last_sync > 1.0) {
    gc_merge_discovery();
    g_cam_last_sync = now;
  }
}

/* Dashboard kamera listesi paneli */
void gui_camera_draw_list_panel(int rx, int ry, int rw, int rh) {
  DrawRoundedPanel((Rectangle){rx, ry, rw, rh},
                   COLOR_PANEL, ui_alpha(COLOR_BORDER, 140));
  draw_panel_title(rx + 10, ry + 10, "KAMERA LİSTESİ", 12, COLOR_ACCENT);
  {
    char cnt[40]; snprintf(cnt, sizeof(cnt), "%d", g_cam_n);
    int cw = gc_text_w(cnt, 9) + 10;
    draw_badge(rx + rw - 10 - cw, ry + 7, cnt, 9, COLOR_ACCENT);
  }
  int bw = (rw - 24) / 2;
  Rectangle b_scan  = {(float)(rx+10), (float)(ry+30), (float)bw, 20};
  Rectangle b_clear = {(float)(rx+10+bw+4), (float)(ry+30), (float)bw, 20};
  if (draw_cam_btn(b_scan, sentinel_discovery_is_scanning() ? "İPTAL" : "KAMERA BUL",
                   COLOR_GREEN, 1))
    gc_do_scan();
  if (draw_cam_btn(b_clear, "BOŞALT", COLOR_RED, g_cam_n > 0)) gc_clear_all();
  Rectangle tb = {(float)(rx+10), (float)(ry+54), (float)(rw-20), 20};
  if (GuiTextBox(tb, g_cam_target, sizeof(g_cam_target), g_cam_target_edit))
    g_cam_target_edit = !g_cam_target_edit;
  int top = ry + 104;
  int list_h = rh - (top - ry) - 22;
  {
    CameraScanResults res; memset(&res, 0, sizeof(res));
    sentinel_discovery_get_results(&res);
    char line[200];
    if (res.is_scanning)
      snprintf(line,sizeof(line),"%s  %d%%",res.phase[0]?res.phase:"taranıyor",res.progress);
    else if (g_cam_n > 0)
      snprintf(line,sizeof(line),"son tarama: %d kamera",g_cam_n);
    else
      snprintf(line,sizeof(line),"kamera yok - tara");
    DrawTextC(g_cam_target[0] ? "Hedef: elle girildi" : "Hedef: boş = yerel ağ",
              rx+10, ry+78, 7, COLOR_TEXT_SEC);
    DrawTextC(line, rx+10, ry+88, 8, COLOR_TEXT_DIM);
    if (res.is_scanning) {
      Rectangle pb = {(float)(rx+10),(float)(ry+99),(float)(rw-20),4};
      DrawRectangleRounded(pb,0.5f,4,(Color){18, 18, 20, 210});
      Rectangle pf = pb; pf.width = (rw-20)*(res.progress/100.0f);
      DrawRectangleRounded(pf,0.5f,4,COLOR_ACCENT);
    }
  }
  BeginScissorModeScaled(rx+6, top, rw-12, list_h);
  float fy = (float)top - g_cam_scroll_list;
  for (int i = 0; i < g_cam_n; i++) {
    GcEntry *e = &g_cam[i];
    if (fy + GC_ROW_H >= top && fy <= top + list_h) {
      Rectangle row = {(float)(rx+6), fy, (float)(rw-12), (float)(GC_ROW_H-2)};
      Vector2 mp = GetMousePosition();
      int hov = CheckCollisionPointRec(mp, row);
      int sel = (strcmp(e->ip, g_cam_sel) == 0);
      if (sel) DrawRectangleRounded(row,0.25f,4,COLOR_SELECTED);
      else if (hov) DrawRectangleRounded(row,0.25f,4,(Color){255,255,255,8});
      int dim = e->unidentified;
      Color sc = dim ? COLOR_TEXT_DIM : gc_state_color(e->state);
      draw_led(row.x+8, fy+9, 3.5f, sc,
               !dim && (e->state==GC_TRYING||e->state==GC_STREAMING));
      const char *st = dim ? "?" : gc_state_text(e->state);
      int st_w = gc_text_w(st,8);
      int xbtn_x = (int)(row.x+row.width)-14;
      DrawTextC(e->ip, (int)row.x+18, (int)fy+4, 10,
                dim ? COLOR_TEXT_DIM : COLOR_TEXT);
      const char *sub = dim ? "Olası cihaz, tanımlanamadı" :
                              (e->vendor[0]?e->vendor:(e->mac[0]?e->mac:""));
      if (sub[0]) DrawTextC(sub, (int)row.x+18, (int)fy+15, 7, COLOR_TEXT_DIM);
      DrawTextC(st, xbtn_x-st_w-6, (int)fy+6, 8, sc);
      Rectangle xr = {row.x+row.width-14, fy+2, 12, 12};
      if (CheckCollisionPointRec(mp,xr)) {
        DrawRectangleRounded(xr,0.3f,4,ui_alpha(COLOR_RED,90));
        if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) { gc_remove(i); break; }
      }
      DrawTextC("x",(int)xr.x+3,(int)xr.y,9,COLOR_TEXT_DIM);
      if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT) &&
          !CheckCollisionPointRec(mp,xr))
        snprintf(g_cam_sel,sizeof(g_cam_sel),"%.45s",e->ip);
    }
    fy += GC_ROW_H;
  }
  EndScissorMode();
  draw_custom_scrollbar(rx+rw-8, top, 6, list_h,
                        g_cam_n*GC_ROW_H, &g_cam_scroll_list);
  if (g_cam_msg[0])
    DrawTextC(g_cam_msg, rx+10, ry+rh-14, 8, COLOR_TEXT_DIM);
}

/* Uzun metni panel genisligine sigdirir (font olcumu ile, UTF-8 guvenli). */
static void sn_clip(const char *in, char *out, int olen, int maxw, int size) {
  snprintf(out, olen, "%s", in ? in : "");
  if (maxw <= 0) return;
  int guard = 0;
  while (out[0] && gc_text_w(out, size) > maxw && guard++ < 400) {
    int n = (int)strlen(out);
    if (n <= 1) break;
    out[n - 1] = '\0';
    while (n > 1 && (((unsigned char)out[n - 2]) & 0xC0) == 0x80)
      out[--n - 1] = '\0';
  }
}

/* Alt sekme cubugu — SENTINEL Kameralar / Izleme. */
static void sn_subtab_bar(int y0) {
  const char *lbl[] = { "Kameralar", "İzleme", "Motor" };
  Color clr[] = { COLOR_GREEN, COLOR_ACCENT, COLOR_RED };
  int stx = 16;
  for (int i = 0; i < SN_SUB_COUNT; i++) {
    int sw = MeasureText(lbl[i], 12) + 30;
    Rectangle sb = {(float)stx, (float)y0, (float)sw, 24};
    int hov = CheckCollisionPointRec(GetMousePosition(), sb);
    if (i == (int)g_sn_sub) {
      DrawRectangleRounded(sb, 0.45f, 4, COLOR_SELECTED);
      DrawRectangleRoundedLinesEx(sb, 0.45f, 4, 1.0f, ui_alpha(clr[i], 150));
      DrawTextC(lbl[i], sb.x + 14, sb.y + 6, 12, COLOR_TEXT);
      DrawRectangle((int)sb.x + 8, (int)sb.y + 22, sw - 16, 2, clr[i]);
    } else {
      if (hov) DrawRectangleRounded(sb, 0.45f, 4, (Color){255, 255, 255, 8});
      DrawTextC(lbl[i], sb.x + 14, sb.y + 6, 12,
                hov ? COLOR_TEXT_SEC : COLOR_TEXT_DIM);
    }
    if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) g_sn_sub = (SnSubTab)i;
    stx += sw + 6;
  }
}

/* Kamera icin bulunan bilinen zafiyetleri satir satir cizer.
 * Doner: son y konumu. ylimit asilirsa cizim durur. */
static int sn_draw_vulns(int x, int y, const GcEntry *e, int maxw, int ylimit) {
  static const struct { unsigned bit; const char *name; } tbl[] = {
    { CAM_VULN_HIK_ISAPI_TOKEN,   "Hikvision ISAPI auth-token sizintisi (CVE-2017-7921 ailesi)" },
    { CAM_VULN_HIK_USERS,         "Hikvision kullanici listesi sizintisi" },
    { CAM_VULN_DAHUA_LOGIN,       "Dahua RPC2 kimlik atlatma (CVE-2021-33044 ailesi)" },
    { CAM_VULN_XIONGMAI_BACKDOOR, "Xiongmai varsayilan arka kapi hesabi" },
    { CAM_VULN_ANON_INFO,         "Kimliksiz device-info acigi (bilgi sizintisi)" },
  };
  if (y >= ylimit) return y;
  if (!e->vuln_mask) {
    DrawTextC("bilinen zafiyet tespit edilmedi", x, y, 9, COLOR_TEXT_DIM);
    return y + 14;
  }
  for (unsigned i = 0; i < sizeof(tbl) / sizeof(tbl[0]); i++) {
    if (!(e->vuln_mask & tbl[i].bit)) continue;
    if (y >= ylimit) break;
    char fit[220];
    DrawRectangle(x, y + 3, 3, 8, COLOR_RED);
    sn_clip(tbl[i].name, fit, sizeof(fit), maxw - 12, 9);
    DrawTextC(fit, x + 8, y, 9, COLOR_RED);
    y += 14;
  }
  return y;
}

/* Sag panel — secili kamera detayi + zafiyetler + istismar butonlari. */
static void sn_draw_cam_detail(int rx, int ry, int rw, int rh) {
  DrawRoundedPanel((Rectangle){(float)rx, (float)ry, (float)rw, (float)rh},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 150));

  int sel = gc_find(g_cam_sel);
  if (sel < 0) {
    draw_panel_title(rx + 12, ry + 10, "SEÇİLİ KAMERA", 12, COLOR_ACCENT);
    DrawTextC("Soldan bir kamera seçin veya KAMERA BUL ile tarama başlatın.",
              rx + 12, ry + 44, 11, COLOR_TEXT_DIM);
    if (g_cam_msg[0]) {
      char fit[240];
      sn_clip(g_cam_msg, fit, sizeof(fit), rw - 24, 9);
      DrawTextC(fit, rx + 12, ry + rh - 18, 9, COLOR_TEXT_DIM);
    }
    return;
  }

  GcEntry *e = &g_cam[sel];

  char title[180];
  snprintf(title, sizeof(title), "SEÇİLİ KAMERA  ·  %s", e->ip);
  draw_panel_title(rx + 12, ry + 10, title, 12, COLOR_ACCENT);
  {
    const char *st = gc_state_text(e->state);
    int sw = gc_text_w(st, 9) + 10;
    draw_badge(rx + rw - sw - 12, ry + 9, st, 9, gc_state_color(e->state));
  }

  int x = rx + 12, maxw = rw - 24;
  int gap = 6, bh = 24;
  int btnw = (maxw - gap * 2) / 3;
  int by = ry + rh - 118;
  if (by < ry + 150) by = ry + 150;
  int y = ry + 36;
  int ylim = by - 14;

#define SN_ROW(...) do { if (y < ylim) { \
      char _b[256], _f[256]; snprintf(_b, sizeof(_b), __VA_ARGS__); \
      sn_clip(_b, _f, sizeof(_f), maxw, 9); \
      DrawTextC(_f, x, y, 9, COLOR_TEXT_SEC); } y += 14; } while (0)

  SN_ROW("MAC: %s    Vendor: %s", e->mac[0] ? e->mac : "-",
         e->vendor[0] ? e->vendor : "-");
  SN_ROW("Model: %s", e->model[0] ? e->model : "-");
  SN_ROW("RTSP: %s:%d    HTTP: %d    ONVIF: %s", e->ip,
         e->rtsp_port > 0 ? e->rtsp_port : 554, e->http_port,
         e->onvif_used ? "var" : "-");
  SN_ROW("Akış URL: %s", e->found_url[0] ? e->found_url : "(yok)");
  SN_ROW("Kimlik: %s", e->found_user[0] ? e->found_user : "(yok / açık)");
  if (e->total > 0) SN_ROW("Deneme: %d / %d", e->tried, e->total);
  if (e->note[0])   SN_ROW("Durum: %s", e->note);
  if (e->info[0])   SN_ROW("%s", e->info);
#undef SN_ROW

  /* --- Bulunan zafiyetler --- */
  y += 6;
  if (y < ylim) {
    DrawTextC("BULUNAN ZAFİYETLER", x, y, 10, COLOR_RED);
    y += 16;
    y = sn_draw_vulns(x, y, e, maxw, ylim);
  }

  /* --- Istismar butonlari --- */
  DrawTextC("İSTİSMAR", x, by - 15, 10, COLOR_ACCENT2);
  Rectangle r1 = {(float)x, (float)by, (float)btnw, (float)bh};
  Rectangle r2 = {(float)(x + btnw + gap), (float)by, (float)btnw, (float)bh};
  Rectangle r3 = {(float)(x + (btnw + gap) * 2), (float)by, (float)btnw, (float)bh};
  if (draw_cam_btn(r1, "OTONOM ERİŞ", COLOR_AMBER, !sentinel_access_busy(e->ip)))
    gc_do_access(e);
  if (draw_cam_btn(r2, "ZAFİYET SONDASI", COLOR_RED, 1))
    gc_do_vuln(e);
  if (draw_cam_btn(r3, "PARMAK İZİ+ONVIF", COLOR_ACCENT2, 1))
    gc_do_fingerprint(e);

  /* Elle kimlik satiri */
  int by2 = by + bh + 20;
  int ubw = (maxw - gap * 2 - 92) / 2;
  Rectangle ub = {(float)x, (float)by2, (float)ubw, 22};
  Rectangle pb = {(float)(x + ubw + gap), (float)by2, (float)ubw, 22};
  Rectangle db = {(float)(x + (ubw + gap) * 2), (float)by2,
                  (float)(maxw - (ubw + gap) * 2), 22};
  if (GuiTextBox(ub, g_cam_muser, sizeof(g_cam_muser), g_cam_muser_edit))
    g_cam_muser_edit = !g_cam_muser_edit;
  if (GuiTextBox(pb, g_cam_mpass, sizeof(g_cam_mpass), g_cam_mpass_edit))
    g_cam_mpass_edit = !g_cam_mpass_edit;
  DrawTextC("Kullanıcı", (int)ub.x, (int)ub.y - 11, 8, COLOR_TEXT_SEC);
  DrawTextC("Parola", (int)pb.x, (int)pb.y - 11, 8, COLOR_TEXT_SEC);
  if (draw_cam_btn(db, "ELLE DENE", COLOR_GREEN, 1)) gc_do_manual(e);

  /* Listeden cikar */
  Rectangle cb = {(float)x, (float)(ry + rh - 24), 150, 20};
  if (draw_cam_btn(cb, "LİSTEDEN ÇIKAR", COLOR_RED, 1)) {
    gc_remove(sel);
    g_cam_sel[0] = '\0';
  }
}

/* Alt sekme 2 — ele gecirilen kameralarin canli izlemesi + anlik goruntu. */
static void sn_draw_watch(int W, int py, int panel_h) {
  int x = 16;
  int w = W - 32;
  int top = py + 20;
  int h = panel_h - 20;

  int n_stream = 0, n_ready = 0;
  for (int i = 0; i < g_cam_n; i++) {
    if (g_cam[i].stream_slot >= 0) n_stream++;
    if (g_cam[i].found_url[0])     n_ready++;
  }
  {
    char info[220], fit[220];
    snprintf(info, sizeof(info),
             "%d kamera izleniyor · %d kamera erişime hazır · kayıt yok (yalnızca canlı)",
             n_stream, n_ready);
    sn_clip(info, fit, sizeof(fit), w, 9);
    DrawTextC(fit, x, py, 9, COLOR_TEXT_SEC);
  }

  int idx[GC_MAX], n = 0;
  for (int i = 0; i < g_cam_n; i++)
    if (g_cam[i].stream_slot >= 0 || g_cam[i].found_url[0]) idx[n++] = i;

  DrawRoundedPanel((Rectangle){(float)x, (float)top, (float)w, (float)h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 150));

  if (n == 0) {
    DrawTextC("İzlenebilir kamera yok.", x + 16, top + 24, 13, COLOR_TEXT_DIM);
    DrawTextC("\"Kameralar\" sekmesinden bir kameraya OTONOM ERİŞ yapın;",
              x + 16, top + 48, 10, COLOR_TEXT_SEC);
    DrawTextC("erişim sağlanınca kamera burada izlemeye hazır görünür.",
              x + 16, top + 64, 10, COLOR_TEXT_SEC);
    return;
  }

  int cols = 2, gap = 10;
  int cell_w = (w - gap * (cols - 1)) / cols;
  int vid_h = (int)((cell_w - 24) * 9.0f / 16.0f);
  if (vid_h > 320) vid_h = 320;
  int cell_h = vid_h + 68;
  int rows = (n + cols - 1) / cols;
  float content_h = (float)(rows * (cell_h + gap));
  float view = (float)h;
  float maxs = content_h > view ? content_h - view : 0;

  if (CheckCollisionPointRec(GetMousePosition(),
                             (Rectangle){(float)x, (float)top, (float)w, (float)h})) {
    g_sn_watch_scroll -= GetMouseWheelMove() * 40.0f;
    if (g_sn_watch_scroll < 0) g_sn_watch_scroll = 0;
    if (g_sn_watch_scroll > maxs) g_sn_watch_scroll = maxs;
  }

  BeginScissorModeScaled(x, top, w, h);
  for (int k = 0; k < n; k++) {
    GcEntry *e = &g_cam[idx[k]];
    int col = k % cols, row = k / cols;
    int cx = x + col * (cell_w + gap);
    int cy = top + row * (cell_h + gap) - (int)g_sn_watch_scroll;

    Rectangle cell = {(float)cx, (float)cy, (float)cell_w, (float)cell_h};
    DrawRoundedPanel(cell, COLOR_TERMINAL_BG, ui_alpha(COLOR_BORDER, 150));

    Rectangle vid = {(float)(cx + 12), (float)(cy + 12),
                     (float)(cell_w - 24), (float)vid_h};
    DrawRectangleRounded(vid, 0.04f, 4, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(vid, 0.04f, 4, 1.0f, ui_alpha(COLOR_BORDER, 160));

    if (e->stream_slot >= 0) {
      Texture2D tex = sentinel_video_texture(e->stream_slot);
      if (tex.id > 0) {
        Rectangle src = {0, 0, (float)tex.width, (float)tex.height};
        DrawTexturePro(tex, src, vid, (Vector2){0, 0}, 0.0f, WHITE);
      } else {
        DrawTextC("BAĞLANIYOR...",
                  (int)(vid.x + (vid.width - gc_text_w("BAĞLANIYOR...", 12)) / 2),
                  (int)(vid.y + vid.height / 2 - 7), 12, COLOR_TEXT_SEC);
      }
      DrawTextC("CANLI", (int)(vid.x + 6), (int)(vid.y + 6), 9, COLOR_GREEN);
    } else {
      DrawTextC("İZLEME KAPALI",
                (int)(vid.x + (vid.width - gc_text_w("İZLEME KAPALI", 12)) / 2),
                (int)(vid.y + vid.height / 2 - 7), 12, COLOR_TEXT_DIM);
      DrawTextC("İZLE ile akışı başlatın",
                (int)(vid.x + (vid.width - gc_text_w("İZLE ile akışı başlatın", 9)) / 2),
                (int)(vid.y + vid.height / 2 + 10), 9, COLOR_TEXT_DIM);
    }

    int ty = cy + 12 + vid_h + 4;
    char lbl[200], fit[200];
    snprintf(lbl, sizeof(lbl), "%s  ·  %s", e->ip,
             e->vendor[0] ? e->vendor : "kamera");
    sn_clip(lbl, fit, sizeof(fit), cell_w - 24, 10);
    DrawTextC(fit, cx + 12, ty, 10, COLOR_TEXT);
    DrawTextC(gc_state_text(e->state), cx + 12, ty + 14, 8,
              gc_state_color(e->state));

    int bgap = 6;
    int bw = (cell_w - 24 - bgap) / 2;
    Rectangle b1 = {(float)(cx + 12), (float)(ty + 26), (float)bw, 22};
    Rectangle b2 = {(float)(cx + 12 + bw + bgap), (float)(ty + 26), (float)bw, 22};
    int watching = (e->stream_slot >= 0);
    if (draw_cam_btn(b1, watching ? "DURDUR" : "İZLE", COLOR_GREEN,
                     watching || e->found_url[0])) {
      if (watching) {
        gc_close_stream(e);
        e->state = e->found_url[0] ? GC_ACCESSED : GC_FAILED;
        snprintf(g_cam_msg, sizeof(g_cam_msg), "İzleme durduruldu (%s).", e->ip);
      } else {
        gc_do_watch(e);
      }
    }
    if (draw_cam_btn(b2, "ANLIK GÖRÜNTÜ", COLOR_ACCENT,
                     watching || e->found_url[0]))
      gc_do_snapshot(e);
  }
  EndScissorMode();
  draw_custom_scrollbar((float)(x + w - 8), (float)top, 5.0f, (float)h,
                        content_h, &g_sn_watch_scroll);
}

/* ========== Motor alt sekmesi ========== */

static Color sn_phase_color(SnPhaseState s) {
  switch (s) {
    case SPS_RUNNING: return COLOR_ACCENT;
    case SPS_OK:      return COLOR_GREEN;
    case SPS_SKIPPED: return COLOR_AMBER;
    case SPS_FAILED:  return COLOR_RED;
    default:          return COLOR_TEXT_DIM;
  }
}

static const char *sn_phase_state_text(SnPhaseState s) {
  switch (s) {
    case SPS_RUNNING: return "CALISIYOR";
    case SPS_OK:      return "TAMAM";
    case SPS_SKIPPED: return "ATLANDI";
    case SPS_FAILED:  return "HATA";
    default:          return "BEKLIYOR";
  }
}

static Color sn_sev_color(const SnFinding *f) {
  if (!strcmp(f->severity, "kritik")) return COLOR_RED;
  if (!strcmp(f->severity, "yuksek")) return (Color){255, 110, 70, 255};
  if (!strcmp(f->severity, "orta"))   return COLOR_AMBER;
  if (!strcmp(f->severity, "dusuk"))  return COLOR_ACCENT;
  return COLOR_TEXT_DIM;
}

static int sn_find_cmp(const void *a, const void *b) {
  double ca = ((const SnFinding *)a)->cvss;
  double cb = ((const SnFinding *)b)->cvss;
  int r = (ca < cb) ? 1 : (ca > cb) ? -1 : 0;
  return g_sn_find_desc ? r : -r;
}

/* GUI alanlarini cekirdek konfigurasyonuna uygular. */
static void sn_engine_apply_settings(void) {
  sn_set_aggressiveness(g_sn_aggr);
  sn_set_pivot_enabled(g_sn_pivot);
  sn_set_fuzz_enabled(g_sn_fuzz);
  sn_set_cloud_enabled(g_sn_cloud);
  sn_set_firmware_image(g_sn_fw_path);
  if (sn_set_window(g_sn_window) != 0)
    snprintf(g_sn_engine_msg, sizeof(g_sn_engine_msg),
             "Zaman penceresi gecersiz (ornek: 22:00-06:00).");
  else
    snprintf(g_sn_engine_msg, sizeof(g_sn_engine_msg), "Ayarlar uygulandi.");
}

static void sn_draw_engine(int W, int py, int panel_h) {
  SnStatus st;
  sn_get_status(&st);

  int lx = 16, lw = (W < 1100) ? 272 : 300;
  DrawRoundedPanel((Rectangle){(float)lx, (float)py, (float)lw, (float)panel_h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 150));

  int x = lx + 14, cw = lw - 28;
  int y = py + 12;
  DrawTextC("SENTINEL MOTORU", x, y, 12, COLOR_RED);
  DrawTextC("v" SN_VERSION, x + cw - 30, y + 1, 9, COLOR_TEXT_DIM);
  y += 22;

  const char *run_txt = st.run_active ? "CALISIYOR" : (st.run_done ? "TAMAMLANDI" : "HAZIR");
  Color run_clr = st.run_active ? COLOR_ACCENT : (st.run_done ? COLOR_GREEN : COLOR_TEXT_SEC);
  DrawCircle(x + 4, y + 6, 4, run_clr);
  DrawTextC(run_txt, x + 14, y, 10, run_clr);
  char pct[32];
  snprintf(pct, sizeof(pct), "%%%d", st.progress);
  DrawTextC(pct, x + cw - MeasureText(pct, 9), y + 1, 9, COLOR_TEXT_SEC);
  y += 16;

  DrawRectangleRounded((Rectangle){(float)x, (float)y, (float)cw, 6.0f}, 0.5f, 4,
                       (Color){18, 18, 22, 255});
  int fw = (int)(cw * (st.progress < 0 ? 0 : st.progress > 100 ? 100 : st.progress) / 100.0f);
  if (fw > 0)
    DrawRectangleRounded((Rectangle){(float)x, (float)y, (float)fw, 6.0f}, 0.5f, 4, run_clr);
  y += 12;

  if (st.msg[0]) {
    char fit[200];
    sn_clip(st.msg, fit, sizeof(fit), cw, 9);
    DrawTextC(fit, x, y, 9, COLOR_TEXT_SEC);
  }
  y += 18;

  int bw = (cw - 8) / 2;
  Rectangle b_start = {(float)x, (float)y, (float)bw, 26};
  Rectangle b_stop = {(float)(x + bw + 8), (float)y, (float)bw, 26};
  if (draw_cam_btn(b_start, "BAŞLAT", COLOR_GREEN, !st.run_active)) {
    sn_engine_apply_settings();
    sn_clear_findings();
    if (sn_start_run() == 0)
      snprintf(g_sn_engine_msg, sizeof(g_sn_engine_msg), "Motor baslatildi.");
    else
      snprintf(g_sn_engine_msg, sizeof(g_sn_engine_msg), "Motor zaten calisiyor.");
  }
  if (draw_cam_btn(b_stop, "DURDUR", COLOR_RED, st.run_active)) {
    sn_stop_run();
    snprintf(g_sn_engine_msg, sizeof(g_sn_engine_msg), "Durdurma istendi.");
  }
  y += 36;

  DrawTextC("AYARLAR", x, y, 10, COLOR_ACCENT2);
  y += 18;
  DrawTextC("Agresiflik", x, y, 9, COLOR_TEXT_SEC);
  int aw = (cw - 12) / 3;
  const char *albl[] = { "1 SESSIZ", "2 NORMAL", "3 AGRESIF" };
  for (int i = 0; i < 3; i++) {
    Rectangle ab = {(float)(x + i * (aw + 6)), (float)(y + 12), (float)aw, 22};
    if (draw_cam_btn(ab, albl[i], COLOR_ACCENT2, g_sn_aggr != i + 1))
      g_sn_aggr = i + 1;
    if (g_sn_aggr == i + 1)
      DrawRectangleRoundedLinesEx(ab, 0.28f, 4, 1.5f, ui_alpha(COLOR_ACCENT2, 230));
  }
  y += 42;

  DrawTextC("Pivot / yatay hareket", x, y, 9, COLOR_TEXT_SEC);
  Rectangle pb = {(float)(x + cw - 84), (float)(y - 3), 84, 20};
  if (draw_cam_btn(pb, g_sn_pivot ? "AÇIK" : "KAPALI",
                   g_sn_pivot ? COLOR_RED : COLOR_TEXT_DIM, 1))
    g_sn_pivot = !g_sn_pivot;
  y += 20;
  DrawTextC("Pivot etkilesimlidir - yalnizca yetkili testte acin.", x, y, 8, COLOR_RED);
  y += 18;

  /* Fuzz / cloud (faz5-6): yalnizca yetkili testte, varsayilan acik. */
  int half = (cw - 8) / 2;
  DrawTextC("Fuzz (faz5)", x, y, 9, COLOR_TEXT_SEC);
  Rectangle zb = {(float)(x + half - 44), (float)(y - 3), 44, 18};
  if (draw_cam_btn(zb, g_sn_fuzz ? "AÇIK" : "KAPALI",
                   g_sn_fuzz ? COLOR_GREEN : COLOR_TEXT_DIM, 1))
    g_sn_fuzz = !g_sn_fuzz;
  DrawTextC("Cloud (faz6)", x + half + 8, y, 9, COLOR_TEXT_SEC);
  Rectangle cb = {(float)(x + cw - 44), (float)(y - 3), 44, 18};
  if (draw_cam_btn(cb, g_sn_cloud ? "AÇIK" : "KAPALI",
                   g_sn_cloud ? COLOR_GREEN : COLOR_TEXT_DIM, 1))
    g_sn_cloud = !g_sn_cloud;
  y += 24;

  DrawTextC("Firmware imaji (yerel yol)", x, y, 9, COLOR_TEXT_SEC);
  y += 12;
  Rectangle fb = {(float)x, (float)y, (float)cw, 22};
  if (GuiTextBox(fb, g_sn_fw_path, sizeof(g_sn_fw_path), g_sn_fw_edit))
    g_sn_fw_edit = !g_sn_fw_edit;
  y += 30;

  DrawTextC("Zaman penceresi (HH:MM-HH:MM)", x, y, 9, COLOR_TEXT_SEC);
  y += 12;
  Rectangle wb = {(float)x, (float)y, (float)cw, 22};
  if (GuiTextBox(wb, g_sn_window, sizeof(g_sn_window), g_sn_window_edit))
    g_sn_window_edit = !g_sn_window_edit;
  y += 30;

  Rectangle ab2 = {(float)x, (float)y, (float)cw, 24};
  if (draw_cam_btn(ab2, "AYARLARI UYGULA", COLOR_ACCENT, 1))
    sn_engine_apply_settings();
  y += 32;

  if (g_sn_engine_msg[0]) {
    char fit[220];
    sn_clip(g_sn_engine_msg, fit, sizeof(fit), cw, 8);
    DrawTextC(fit, x, y, 8, COLOR_TEXT_SEC);
    y += 14;
  }
  if (st.report_path[0]) {
    char fit[220];
    sn_clip(st.report_path, fit, sizeof(fit), cw, 8);
    DrawTextC("Rapor: ", x, y, 8, COLOR_TEXT_DIM);
    DrawTextC(fit, x + MeasureText("Rapor: ", 8), y, 8, COLOR_GREEN);
  }

  /* --- Sag taraf: fazlar + log + bulgular --- */
  int rx = lx + lw + 8, rw = W - rx - 16;
  int top_h = 128;
  int log_h = (panel_h - top_h - 16) * 34 / 100;
  if (log_h < 110) log_h = 110;
  if (log_h > 220) log_h = 220;
  int find_y = py + top_h + 8 + log_h + 8;
  int find_h = py + panel_h - find_y;

  DrawRoundedPanel((Rectangle){(float)rx, (float)py, (float)rw, (float)top_h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 150));
  DrawTextC("FAZLAR", rx + 12, py + 8, 10, COLOR_ACCENT2);
  int cols = 2;
  int pcw = (rw - 24 - 8) / cols;
  for (int p = SN_PH_SURFACE; p <= SN_PH_REPORT; p++) {
    int k = p - SN_PH_SURFACE;
    int col = k % cols, row = k / cols;
    int px = rx + 12 + col * (pcw + 8);
    int pyy = py + 26 + row * 20;
    SnPhaseState ps = st.pstate[p];
    Color pc = sn_phase_color(ps);
    DrawCircle(px + 4, pyy + 6, 3, pc);
    char nm[96], fit[96];
    snprintf(nm, sizeof(nm), "%s", sn_phase_name((SnPhase)p));
    sn_clip(nm, fit, sizeof(fit), pcw - 62, 9);
    DrawTextC(fit, px + 12, pyy, 9, ps == SPS_PENDING ? COLOR_TEXT_DIM : COLOR_TEXT);
    DrawTextC(sn_phase_state_text(ps), px + pcw - MeasureText(sn_phase_state_text(ps), 8),
              pyy + 1, 8, pc);
  }

  /* Canli log */
  int ly = py + top_h + 8;
  DrawRoundedPanel((Rectangle){(float)rx, (float)ly, (float)rw, (float)log_h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 150));
  DrawTextC("CANLI LOG", rx + 12, ly + 8, 10, COLOR_ACCENT2);
  DrawTextC("sn_get_log()  ·  en yeni ustte", rx + 92, ly + 9, 8, COLOR_TEXT_DIM);

  Rectangle lr = {(float)(rx + 10), (float)(ly + 24), (float)(rw - 20), (float)(log_h - 32)};
  DrawRectangleRounded(lr, 0.03f, 4, COLOR_TERMINAL_BG);
  static char logl[SN_MAX_LOG][256];
  int ln = sn_get_log(logl, SN_MAX_LOG);
  int lh = 12, lrows = (int)(lr.height - 8) / lh;
  if (lrows < 1) lrows = 1;
  float lmax = (ln > lrows) ? (float)(ln - lrows) : 0.0f;
  if (CheckCollisionPointRec(GetMousePosition(), lr)) {
    g_sn_log_scroll -= GetMouseWheelMove() * 3.0f;
    if (g_sn_log_scroll < 0) g_sn_log_scroll = 0;
    if (g_sn_log_scroll > lmax) g_sn_log_scroll = lmax;
  }
  int l0 = (int)g_sn_log_scroll;
  BeginScissorModeScaled((int)lr.x, (int)lr.y, (int)lr.width, (int)lr.height);
  for (int i = 0; i < lrows && l0 + i < ln; i++) {
    const char *s = logl[l0 + i];
    Color lc = COLOR_TEXT_SEC;
    if (strstr(s, "basarisiz") || strstr(s, "HATA") || strstr(s, "hata")) lc = COLOR_RED;
    else if (strstr(s, ">>>") || strstr(s, "baslatildi")) lc = COLOR_ACCENT;
    else if (strstr(s, "tamam") || strstr(s, "yazildi")) lc = COLOR_GREEN;
    char fit[300];
    sn_clip(s, fit, sizeof(fit), (int)lr.width - 12, 9);
    DrawTextC(fit, (int)lr.x + 6, (int)lr.y + 4 + i * lh, 9, lc);
  }
  EndScissorMode();

  /* Bulgular */
  DrawRoundedPanel((Rectangle){(float)rx, (float)find_y, (float)rw, (float)find_h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 150));
  char fh[64];
  snprintf(fh, sizeof(fh), "BULGULAR (%d)", st.finding_count);
  DrawTextC(fh, rx + 12, find_y + 8, 10, COLOR_ACCENT2);
  Rectangle sb = {(float)(rx + rw - 96), (float)(find_y + 4), 84, 18};
  if (draw_cam_btn(sb, g_sn_find_desc ? "CVSS ↓" : "CVSS ↑", COLOR_ACCENT, 1))
    g_sn_find_desc = !g_sn_find_desc;

  static SnFinding fnd[SN_MAX_FINDINGS];
  int fn = sn_get_findings(fnd, SN_MAX_FINDINGS);
  if (fn > 1) qsort(fnd, (size_t)fn, sizeof(fnd[0]), sn_find_cmp);

  Rectangle fr = {(float)(rx + 8), (float)(find_y + 26), (float)(rw - 16), (float)(find_h - 32)};
  if (fn <= 0) {
    DrawTextC("Henüz bulgu yok. BAŞLAT ile motoru calistirin.",
              (int)fr.x + 6, (int)fr.y + 6, 9, COLOR_TEXT_DIM);
  } else {
    int rh = 18, rows = (int)fr.height / rh;
    if (rows < 1) rows = 1;
    float fmax = (fn > rows) ? (float)(fn - rows) : 0.0f;
    if (CheckCollisionPointRec(GetMousePosition(), fr)) {
      g_sn_find_scroll -= GetMouseWheelMove() * 3.0f;
      if (g_sn_find_scroll < 0) g_sn_find_scroll = 0;
      if (g_sn_find_scroll > fmax) g_sn_find_scroll = fmax;
    }
    int f0 = (int)g_sn_find_scroll;
    BeginScissorModeScaled((int)fr.x, (int)fr.y, (int)fr.width, (int)fr.height);
    for (int i = 0; i < rows && f0 + i < fn; i++) {
      SnFinding *f = &fnd[f0 + i];
      int ry2 = (int)fr.y + i * rh;
      Color sc = sn_sev_color(f);
      DrawRectangle((int)fr.x + 2, ry2 + 3, 3, rh - 7, sc);
      char lbl[260], fit[260];
      snprintf(lbl, sizeof(lbl), "%s  %s", f->target[0] ? f->target : "offline", f->title);
      sn_clip(lbl, fit, sizeof(fit), (int)fr.width - 118, 9);
      DrawTextC(fit, (int)fr.x + 10, ry2 + 2, 9, COLOR_TEXT);
      char cv[48];
      snprintf(cv, sizeof(cv), "%.1f  %s", f->cvss, f->severity[0] ? f->severity : "-");
      DrawTextC(cv, (int)(fr.x + fr.width - MeasureText(cv, 8) - 6), ry2 + 3, 8, sc);
    }
    EndScissorMode();
  }
}

/* ========== SENTINEL sekmesi ========== */
void draw_panel_sentinel(int W, int H) {
  int y0 = 86;
  sn_subtab_bar(y0);

  int py = y0 + 34;
  int panel_h = H - py - 12;

  if (g_sn_sub == SN_SUB_CAM) {
    int list_w = W / 4;
    if (list_w < 240) list_w = 240;
    if (list_w > 300) list_w = 300;
    gui_camera_draw_list_panel(16, py, list_w, panel_h);
    sn_draw_cam_detail(16 + list_w + 8, py,
                       W - (16 + list_w + 8) - 16, panel_h);
  } else if (g_sn_sub == SN_SUB_WATCH) {
    sn_draw_watch(W, py, panel_h);
  } else {
    sn_draw_engine(W, py, panel_h);
  }

  /* Kisa durum bildirimi (alt sag) — yalnizca mesaj degistiginde 6 sn gorunur */
  static char   sn_toast_last[192] = {0};
  static double sn_toast_t = 0;
  if (g_active_tab == TAB_SENTINEL && g_cam_msg[0] &&
      strcmp(g_cam_msg, sn_toast_last) != 0) {
    strncpy(sn_toast_last, g_cam_msg, sizeof(sn_toast_last) - 1);
    sn_toast_last[sizeof(sn_toast_last) - 1] = '\0';
    sn_toast_t = GetTime();
  }
  if (g_active_tab == TAB_SENTINEL && sn_toast_last[0] &&
      GetTime() - sn_toast_t < 6.0) {
    int tw = MeasureText(sn_toast_last, 9) + 20;
    if (tw > W - 48) tw = W - 48;
    DrawRectangleRounded((Rectangle){(float)(W - tw - 24), (float)(py + panel_h - 26),
                                     (float)tw, 22.0f}, 0.5f, 4,
                         (Color){14, 14, 16, 235});
    DrawRectangleRoundedLinesEx(
        (Rectangle){(float)(W - tw - 24), (float)(py + panel_h - 26), (float)tw, 22.0f},
        0.5f, 4, 1.0f, ui_alpha(COLOR_ACCENT, 140));
    char fit[240];
    sn_clip(sn_toast_last, fit, sizeof(fit), tw - 16, 9);
    DrawTextC(fit, W - tw - 14, py + panel_h - 20, 9, COLOR_TEXT);
  }
}
