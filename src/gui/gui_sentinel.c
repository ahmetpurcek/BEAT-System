/*
 * gui_sentinel.c — SENTINEL v2 sekmesi + kamera listesi/izleme hatlari
 *
 * Ashwire arayuz modulu.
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
  unsigned evidence;       /* CAM_EV_* kesif kanit bitleri */
  int      confidence;     /* 0-100 kesif guven skoru */
  int      ports[CAM_MAX_PORTS];
  int      port_count;
  char     server_header[CAM_SERVER_LEN];
  char     note[CA_ERR_LEN];
  char     info[192];
} GcEntry;

typedef enum { SN_SUB_CAM = 0, SN_SUB_WATCH, SN_SUB_ENGINE, SN_SUB_COUNT } SnSubTab;

/* ===== Modul durumu ===== */
static GcEntry g_cam[GC_MAX];
static int     g_cam_n = 0;
static char    g_cam_sel[MAX_IP_LEN] = {0};
static float   g_cam_scroll_list   = 0.0f;
static float   g_cam_log_scroll    = 0.0f;
static int     g_cam_filter_mode   = 0; /* 0=Tumu, 1=Erisildi, 2=Acik/Parola, 3=Tanimsiz */
static char    g_cam_msg[192]      = {0};
static char    g_cam_muser[64]     = {0};
static char    g_cam_mpass[64]     = {0};
static int     g_cam_muser_edit    = 0;
static int     g_cam_mpass_edit    = 0;
static char    g_cam_wl_path[256]  = {0};
static int     g_cam_wl_edit       = 0;
static double  g_cam_last_sync     = 0.0;
static int     g_cam_ready         = 0;
static int     g_cam_scan_running  = 0;
static char    g_cam_target[64]    = {0};
static int     g_cam_target_edit   = 0;
static SnSubTab g_sn_sub           = SN_SUB_CAM;
static float    g_sn_watch_scroll  = 0.0f;
static int      g_sn_live_cols     = 2; /* 1, 2, 3 */
static char     g_sn_live_focus[MAX_IP_LEN] = {0};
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
static void sn_subtab_bar(int W, int y0);
static int sn_draw_vulns(int x, int y, const GcEntry *e, int maxw, int ylimit);
static void sn_draw_discovery_log(int x, int y, int w, int h, int full_hint);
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
    e->evidence   = c->evidence;
    e->confidence = c->confidence;
    e->port_count = (c->port_count < CAM_MAX_PORTS) ? c->port_count : CAM_MAX_PORTS;
    for (int pi = 0; pi < e->port_count; pi++) e->ports[pi] = c->ports[pi];
    if (c->server_header[0])
      snprintf(e->server_header, sizeof(e->server_header), "%s", c->server_header);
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

/* Kamera listesi filtre kontrolu */
static int gc_matches_filter(const GcEntry *e) {
  if (g_cam_filter_mode == 1)
    return (e->found_url[0] != '\0' || e->stream_slot >= 0 ||
            e->state == GC_ACCESSED || e->state == GC_STREAMING);
  if (g_cam_filter_mode == 2)
    return (e->state == GC_OPEN || e->state == GC_CREDS);
  if (g_cam_filter_mode == 3)
    return e->unidentified != 0;
  return 1;
}

/* ========== Sol Panel: Kamera Kesfi & Listesi (Sonar/Audit stili) ========== */
static void gui_camera_draw_list_panel(int x, int y, int w, int h) {
  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  int cx = x + 12;
  int cw = w - 24;
  int cy = y + 10;
  int mclick = IsMouseButtonPressed(MOUSE_BUTTON_LEFT);

  CameraScanResults res;
  memset(&res, 0, sizeof(res));
  sentinel_discovery_get_results(&res);
  int scanning = sentinel_discovery_is_scanning() || res.is_scanning;

  /* Baslik + canli tarama LED */
  DrawTextC("KAMERA KEŞFİ", cx, cy, 12, COLOR_TEXT);
  {
    const char *st = scanning ? "TARANIYOR" : "HAZIR";
    Color sc = scanning ? COLOR_ACCENT2 : COLOR_GREEN;
    int stw = ui_text_w(st, 7);
    int stx = x + w - 12 - stw;
    draw_led((float)(stx - 8), (float)(cy + 7), 2.8f, sc, scanning);
    DrawTextC(st, stx, cy + 3, 7, sc);
  }
  cy += 22;

  /* --- 1. Hedef & Tarama Kontrolleri --- */
  {
    char khint[48];
    snprintf(khint, sizeof(khint), "%d kamera", g_cam_n);
    ui_section_header(cx, cy, cw, "HEDEF / TARAMA", COLOR_ACCENT, khint,
                      g_cam_n > 0 ? COLOR_ACCENT2 : COLOR_TEXT_DIM);
  }
  cy += 14;

  /* CIDR / IP hedef kutusu */
  {
    int has_t = (g_cam_target[0] != '\0');
    Rectangle cl = {(float)(cx + cw - 20), (float)cy, 20.0f, 22.0f};
    Rectangle tb = {(float)cx, (float)cy, (float)(has_t ? cw - 24 : cw), 22.0f};
    if (mclick) {
      if (CheckCollisionPointRec(GetMousePosition(), tb)) {
        g_cam_target_edit = 1;
        g_cam_muser_edit = 0;
        g_cam_mpass_edit = 0;
        g_cam_wl_edit = 0;
      } else {
        g_cam_target_edit = 0;
      }
    }
    GuiTextBox(tb, g_cam_target, (int)sizeof(g_cam_target),
               g_cam_target_edit != 0);
    if (IsKeyPressed(KEY_ENTER) || IsKeyPressed(KEY_ESCAPE))
      g_cam_target_edit = 0;
    if (!has_t && !g_cam_target_edit)
      ui_clip_text(cx + 7, cy + 7, 7, ui_alpha(COLOR_TEXT_DIM, 160), cw - 14,
                   "Boş = yerel ağ · ör. 192.168.0.0/24");
    if (has_t && ui_action_btn(cl, "X", COLOR_RED, 1, 8)) {
      g_cam_target[0] = '\0';
      g_cam_target_edit = 0;
    }
  }
  cy += 27;

  /* KAMERA BUL / IPTAL + BOSALT */
  {
    int bw = (cw - 6) / 2;
    Rectangle b_scan  = {(float)cx, (float)cy, (float)bw, 22.0f};
    Rectangle b_clear = {(float)(cx + bw + 6), (float)cy, (float)bw, 22.0f};
    if (ui_action_btn(b_scan, scanning ? "İPTAL ET" : "KAMERA BUL",
                      scanning ? COLOR_RED : COLOR_GREEN, 1, 8))
      gc_do_scan();
    if (ui_action_btn(b_clear, "BOŞALT", COLOR_RED, g_cam_n > 0, 8))
      gc_clear_all();
  }
  cy += 28;

  /* Aktif tarama ilerleme cubugu (AUDIT ile ayni dil) */
  if (scanning) {
    char pline[128];
    snprintf(pline, sizeof(pline), "%s  ·  %d/%d host",
             res.phase[0] ? res.phase : "taranıyor",
             res.scanned_hosts, res.total_hosts);
    char pct[16];
    snprintf(pct, sizeof(pct), "%%%d", res.progress);
    int pw = ui_text_w(pct, 7);
    ui_clip_text(cx, cy, 7, COLOR_TEXT_SEC, cw - pw - 6, pline);
    DrawTextC(pct, cx + cw - pw, cy, 7, COLOR_ACCENT2);
    cy += 11;
    Rectangle pb = {(float)cx, (float)cy, (float)cw, 4.0f};
    DrawRectangleRounded(pb, 0.5f, 4, (Color){18, 18, 22, 255});
    int prog = res.progress < 0 ? 0 : (res.progress > 100 ? 100 : res.progress);
    if (prog > 0)
      DrawRectangleRounded((Rectangle){pb.x, pb.y, pb.width * (prog / 100.0f), 4.0f},
                           0.5f, 4, COLOR_ACCENT2);
    cy += 10;
  }

  /* --- 2. Kesfedilen Kameralar + Durum Filtresi --- */
  int match_idx[GC_MAX];
  int match_n = 0;
  int n_acc = 0, n_str = 0;
  for (int i = 0; i < g_cam_n; i++) {
    if (g_cam[i].found_url[0]) n_acc++;
    if (g_cam[i].stream_slot >= 0) n_str++;
    if (gc_matches_filter(&g_cam[i])) match_idx[match_n++] = i;
  }

  {
    char mhint[48];
    snprintf(mhint, sizeof(mhint), "%d / %d", match_n, g_cam_n);
    ui_section_header(cx, cy, cw, "KEŞFEDİLENLER", COLOR_ACCENT2, mhint,
                      COLOR_TEXT_DIM);
  }
  cy += 14;

  /* 4 durum filtre cipi */
  {
    const char *fl[4] = { "TÜMÜ", "ERİŞİLDİ", "AÇIK", "TANIMSIZ" };
    Color fc[4] = { COLOR_ACCENT2, COLOR_GREEN, COLOR_SOFT_ORANGE, COLOR_TEXT_DIM };
    int fg = 3;
    int fw = (cw - fg * 3) / 4;
    for (int i = 0; i < 4; i++) {
      if (ui_toggle_chip((Rectangle){(float)(cx + i * (fw + fg)), (float)cy,
                                     (float)fw, 18.0f},
                         fl[i], g_cam_filter_mode == i, fc[i], 1, 7)) {
        g_cam_filter_mode = i;
        g_cam_scroll_list = 0;
      }
    }
  }
  cy += 24;

  /* Ic liste kutusu */
  int foot_h = 18;
  int list_h = (y + h - foot_h) - cy;
  if (list_h < 48) list_h = 48;
  Rectangle lb = {(float)cx, (float)cy, (float)cw, (float)list_h};
  DrawRectangleRounded(lb, 0.025f, 4, (Color){18, 18, 20, 255});
  DrawRectangleRoundedLinesEx(lb, 0.025f, 4, 1.0f, ui_alpha(COLOR_BORDER, 115));

  int row_h = 36;
  float content_h = (float)(match_n * row_h + 4);
  float max_sc = content_h - (float)list_h;
  if (max_sc < 0) max_sc = 0;
  if (g_cam_scroll_list > max_sc) g_cam_scroll_list = max_sc;
  if (g_cam_scroll_list < 0) g_cam_scroll_list = 0;
  if (CheckCollisionPointRec(GetMousePosition(), lb) && max_sc > 0) {
    g_cam_scroll_list -= GetMouseWheelMove() * 28.0f;
    if (g_cam_scroll_list < 0) g_cam_scroll_list = 0;
    if (g_cam_scroll_list > max_sc) g_cam_scroll_list = max_sc;
  }

  BeginScissorModeScaled(cx + 1, cy + 1, max_sc > 0 ? (cw - 8) : (cw - 2),
                         list_h - 2);
  if (match_n == 0) {
    ui_clip_text(cx + 8, cy + 10, 8, COLOR_TEXT_DIM, cw - 16,
                 g_cam_n == 0 ? "Kamera yok — KAMERA BUL ile tarayın."
                              : "Bu filtrede kamera yok.");
  }
  Vector2 mp = GetMousePosition();
  for (int vi = 0; vi < match_n; vi++) {
    int idx = match_idx[vi];
    GcEntry *e = &g_cam[idx];
    int ry = cy + 2 + vi * row_h - (int)g_cam_scroll_list;
    if (ry + row_h < cy || ry > cy + list_h) continue;

    int rw_row = cw - (max_sc > 0 ? 12 : 6);
    Rectangle row = {(float)(cx + 3), (float)ry, (float)rw_row,
                     (float)(row_h - 3)};
    int hov = CheckCollisionPointRec(mp, row);
    int sel = (strcmp(e->ip, g_cam_sel) == 0);
    int dim = e->unidentified;
    Color sc = dim ? COLOR_TEXT_DIM : gc_state_color(e->state);

    if (sel) {
      DrawRectangleRounded(row, 0.14f, 4, ui_alpha(COLOR_ACCENT, 28));
      DrawRectangleRoundedLinesEx(row, 0.14f, 4, 1.0f, ui_alpha(COLOR_ACCENT, 120));
      DrawRectangle((int)row.x + 1, ry + 4, 2, row_h - 11, COLOR_ACCENT);
    } else if (hov) {
      DrawRectangleRounded(row, 0.14f, 4, (Color){255, 255, 255, 10});
    } else if (vi & 1) {
      DrawRectangleRounded(row, 0.14f, 4, (Color){255, 255, 255, 3});
    }

    draw_led(row.x + 10.0f, (float)(ry + 11), 2.5f, sc,
             !dim && (e->state == GC_TRYING || e->state == GC_STREAMING));

    /* Sag: X silme + durum rozeti */
    Rectangle xr = {row.x + row.width - 19.0f, (float)(ry + 8), 16.0f, 16.0f};
    int over_x = CheckCollisionPointRec(mp, xr);
    if (ui_action_btn(xr, "X", COLOR_RED, 1, 7)) {
      if (strcmp(e->ip, g_cam_sel) == 0) g_cam_sel[0] = '\0';
      if (strcmp(e->ip, g_sn_live_focus) == 0) g_sn_live_focus[0] = '\0';
      gc_remove(idx);
      break;
    }

    const char *st = dim ? "?" : gc_state_text(e->state);
    int st_w = ui_text_w(st, 7) + 10;
    int rlim = (int)xr.x - 4;
    if (rlim - st_w > (int)row.x + 70) {
      rlim -= st_w;
      ui_pill_badge(rlim, ry + 4, st, 7, sc);
      rlim -= 4;
    }

    ui_clip_text((int)row.x + 18, ry + 5, 9, dim ? COLOR_TEXT_DIM : COLOR_TEXT,
                 rlim - ((int)row.x + 18), e->ip);

    /* Satir 2: Uretici/MAC + guven % */
    char sub[128];
    const char *lbl = dim ? "Olası cihaz (tanımlanamadı)"
                          : (e->vendor[0] ? e->vendor
                                          : (e->mac[0] ? e->mac : "IP kamera"));
    if (e->confidence > 0)
      snprintf(sub, sizeof(sub), "%s  ·  güven %%%d", lbl, e->confidence);
    else
      snprintf(sub, sizeof(sub), "%s", lbl);
    ui_clip_text((int)row.x + 18, ry + 20, 7, COLOR_TEXT_DIM,
                 (int)xr.x - 6 - ((int)row.x + 18), sub);

    if (hov && !over_x && mclick) {
      snprintf(g_cam_sel, sizeof(g_cam_sel), "%.45s", e->ip);
    }
  }
  EndScissorMode();

  if (max_sc > 0)
    draw_custom_scrollbar((float)(cx + cw - 5), (float)cy, 5.0f, (float)list_h,
                          content_h, &g_cam_scroll_list);

  char fbuf[64];
  snprintf(fbuf, sizeof(fbuf), "%d erişildi · %d canlı izleniyor", n_acc, n_str);
  ui_clip_text(cx, y + h - 14, 7, COLOR_TEXT_DIM, cw, fbuf);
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

/* Alt sekme cubugu — SENTINEL CAMERAS / LIVE / AUDIT. */
static void sn_subtab_bar(int W, int y0) {
  const char *lbl[] = { "CAMERAS", "LIVE", "AUDIT" };
  Color clr[] = { COLOR_GREEN, COLOR_ACCENT, COLOR_AMBER };
  int hit = subtab_bar(W, 18, y0, lbl, clr, SN_SUB_COUNT, (int)g_sn_sub);
  if (hit >= 0) g_sn_sub = (SnSubTab)hit;
}

/* Kamera icin bulunan bilinen zafiyetleri satir satir cizer. */
static int sn_draw_vulns(int x, int y, const GcEntry *e, int maxw, int ylimit) {
  static const struct { unsigned bit; const char *name; } tbl[] = {
    { CAM_VULN_HIK_ISAPI_TOKEN,   "Hikvision ISAPI auth-token sızıntısı (CVE-2017-7921)" },
    { CAM_VULN_HIK_USERS,         "Hikvision kullanıcı listesi sızıntısı" },
    { CAM_VULN_DAHUA_LOGIN,       "Dahua RPC2 kimlik atlatma (CVE-2021-33044)" },
    { CAM_VULN_XIONGMAI_BACKDOOR, "Xiongmai varsayılan arka kapı hesabı" },
    { CAM_VULN_ANON_INFO,         "Kimliksiz device-info açığı (bilgi sızıntısı)" },
  };
  if (y >= ylimit) return y;
  if (!e->vuln_mask) {
    ui_clip_text(x, y, 8, COLOR_TEXT_DIM, maxw, "Bilinen zafiyet tespit edilmedi.");
    return y + 13;
  }
  for (unsigned i = 0; i < sizeof(tbl) / sizeof(tbl[0]); i++) {
    if (!(e->vuln_mask & tbl[i].bit)) continue;
    if (y + 12 > ylimit) break;
    DrawRectangle(x, y + 2, 3, 8, COLOR_RED);
    ui_clip_text(x + 8, y, 8, COLOR_RED, maxw - 10, tbl[i].name);
    y += 13;
  }
  return y;
}

/* ========== Sag Alt Panel: Canli Kesif Logu (AUDIT CANLI LOG dili) ========== */
static void sn_draw_discovery_log(int x, int y, int w, int h, int full_hint) {
  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  int cx = x + 10;
  DrawRectangle(cx, y + 10, 3, 9, COLOR_ACCENT2);
  DrawTextC("KEŞİF LOGU", cx + 9, y + 9, 9, COLOR_TEXT);

  const char *sub = full_hint
                        ? "Soldan kamera seçin veya KAMERA BUL ile tarama başlatın"
                        : "sentinel_discovery  ·  en yeni üstte";
  int sub_x = cx + 9 + ui_text_w("KEŞİF LOGU", 9) + 12;
  int sub_max = (x + w - 12) - sub_x;
  if (sub_max > 50)
    ui_clip_text(sub_x, y + 10, 7, COLOR_TEXT_DIM, sub_max, sub);

  Rectangle lr = {(float)(x + 10), (float)(y + 26), (float)(w - 20),
                  (float)(h - 34)};
  if (lr.height < 24.0f) return;

  DrawRectangleRounded(lr, 0.025f, 4, COLOR_TERMINAL_BG);
  DrawRectangleRoundedLinesEx(lr, 0.025f, 4, 1.0f, ui_alpha(COLOR_BORDER, 90));

  static char dlogs[CAM_MAX_LOG_LINES][256];
  int ln = sentinel_discovery_get_log(dlogs, CAM_MAX_LOG_LINES);

  int line_h = 13;
  float content_h = (float)(ln * line_h + 8);
  float max_sc = content_h - lr.height;
  if (max_sc < 0) max_sc = 0;
  if (g_cam_log_scroll > max_sc) g_cam_log_scroll = max_sc;
  if (g_cam_log_scroll < 0) g_cam_log_scroll = 0;
  if (CheckCollisionPointRec(GetMousePosition(), lr) && max_sc > 0) {
    g_cam_log_scroll -= GetMouseWheelMove() * 32.0f;
    if (g_cam_log_scroll < 0) g_cam_log_scroll = 0;
    if (g_cam_log_scroll > max_sc) g_cam_log_scroll = max_sc;
  }

  BeginScissorModeScaled((int)lr.x + 2, (int)lr.y + 2,
                         (int)lr.width - (max_sc > 0 ? 10 : 4),
                         (int)lr.height - 4);
  if (ln == 0) {
    DrawTextC("Henüz keşif kaydı yok. KAMERA BUL ile yerel ağı veya CIDR aralığını tarayın.",
              (int)lr.x + 8, (int)lr.y + 8, 8, COLOR_TEXT_DIM);
  } else {
    int maxw = (int)lr.width - 18;
    for (int i = 0; i < ln; i++) {
      int ly = (int)lr.y + 5 + i * line_h - (int)g_cam_log_scroll;
      if (ly + line_h < (int)lr.y || ly > (int)(lr.y + lr.height)) continue;
      const char *s = dlogs[ln - 1 - i]; /* en yeni ustte */
      Color lc = COLOR_TEXT_SEC;
      if (strstr(s, "hata") || strstr(s, "HATA") || strstr(s, "basarisiz"))
        lc = COLOR_RED;
      else if (strstr(s, "bulundu") || strstr(s, "tamam") || strstr(s, "ONVIF"))
        lc = COLOR_GREEN;
      else if (strstr(s, "tarama") || strstr(s, "basla") || strstr(s, "sonda"))
        lc = COLOR_ACCENT2;
      ui_clip_text((int)lr.x + 8, ly, 8, lc, maxw, s);
    }
  }
  EndScissorMode();

  if (max_sc > 0)
    draw_custom_scrollbar(lr.x + lr.width - 6, lr.y + 2, 5.0f, lr.height - 4,
                          content_h, &g_cam_log_scroll);
}

/* ========== Sag Ust Panel: Secili Kamera Detayi + Kanitlar + Istismar ========== */
static void sn_draw_cam_detail(int rx, int ry, int rw, int rh) {
  int sel = gc_find(g_cam_sel);
  if (sel < 0) return;
  GcEntry *e = &g_cam[sel];
  int mclick = IsMouseButtonPressed(MOUSE_BUTTON_LEFT);

  DrawRoundedPanel((Rectangle){(float)rx, (float)ry, (float)rw, (float)rh},
                   COLOR_SURFACE, ui_alpha(COLOR_ACCENT, 115));

  int cx = rx + 12;
  int cw = rw - 24;

  /* --- Ust Baslik + Aksiyonlar (CANLI IZLE, CIKAR, X) --- */
  Rectangle xbtn = {(float)(rx + rw - 28), (float)(ry + 6), 18.0f, 18.0f};
  if (ui_action_btn(xbtn, "X", COLOR_RED, 1, 8)) {
    g_cam_sel[0] = '\0';
    return;
  }

  int rem_w = ui_text_w("ÇIKAR", 7) + 14;
  Rectangle remb = {xbtn.x - 4.0f - (float)rem_w, (float)(ry + 6),
                    (float)rem_w, 18.0f};
  if (ui_action_btn(remb, "ÇIKAR", COLOR_RED, 1, 7)) {
    if (strcmp(e->ip, g_sn_live_focus) == 0) g_sn_live_focus[0] = '\0';
    gc_remove(sel);
    g_cam_sel[0] = '\0';
    return;
  }

  int can_live = (e->found_url[0] != '\0' || e->stream_slot >= 0);
  int live_w = ui_text_w("CANLI İZLE →", 7) + 16;
  Rectangle liveb = {remb.x - 4.0f - (float)live_w, (float)(ry + 6),
                     (float)live_w, 18.0f};
  if (ui_action_btn(liveb, "CANLI İZLE →", COLOR_GREEN, can_live, 7)) {
    if (e->stream_slot < 0) gc_do_watch(e);
    snprintf(g_sn_live_focus, sizeof(g_sn_live_focus), "%.45s", e->ip);
    g_sn_sub = SN_SUB_WATCH;
  }

  int lim = (int)liveb.x - 8;
  DrawRectangle(cx, ry + 10, 3, 9, COLOR_ACCENT);
  DrawTextC("SEÇİLİ KAMERA", cx + 9, ry + 9, 9, COLOR_TEXT);
  int bx = cx + 9 + ui_text_w("SEÇİLİ KAMERA", 9) + 10;
  if (lim - bx > 60) {
    ui_clip_text(bx, ry + 8, 10, COLOR_ACCENT2, lim - bx, e->ip);
    int ipw = ui_text_w(e->ip, 10);
    if (ipw > lim - bx) ipw = lim - bx;
    bx += ipw + 8;
  }
  const char *st = gc_state_text(e->state);
  if (bx + ui_text_w(st, 7) + 12 <= lim)
    bx += ui_pill_badge(bx, ry + 7, st, 7, gc_state_color(e->state)) + 5;
  if (e->confidence > 0) {
    char cb[24];
    snprintf(cb, sizeof(cb), "güven %%%d", e->confidence);
    if (bx + ui_text_w(cb, 7) + 12 <= lim)
      ui_pill_badge(bx, ry + 7, cb, 7,
                    e->confidence >= 70 ? COLOR_GREEN : COLOR_ACCENT2);
  }

  DrawRectangle(rx + 6, ry + 28, rw - 12, 1, ui_alpha(COLOR_BORDER, 90));

  /* --- 2-Sutunlu Kompakt Kimlik / Ag Izgarasi --- */
  int col_gap = 14;
  int col_w   = (cw - col_gap) / 2;
  int c1x     = cx;
  int c2x     = cx + col_w + col_gap;
  int lbl_w   = 66;
  int gy      = ry + 34;

  char pbuf[128] = "-";
  if (e->port_count > 0) {
    pbuf[0] = '\0';
    for (int i = 0; i < e->port_count; i++) {
      char one[16];
      snprintf(one, sizeof(one), "%s%d", i > 0 ? ", " : "", e->ports[i]);
      strncat(pbuf, one, sizeof(pbuf) - strlen(pbuf) - 1);
    }
  }
  char rhbuf[80], vm[140], cred[140], onv[160];
  snprintf(rhbuf, sizeof(rhbuf), "RTSP:%d · HTTP:%d",
           e->rtsp_port > 0 ? e->rtsp_port : 554, e->http_port);
  if (e->vendor[0] && e->model[0] && strcmp(e->vendor, e->model) != 0)
    snprintf(vm, sizeof(vm), "%s / %s", e->vendor, e->model);
  else if (e->vendor[0]) snprintf(vm, sizeof(vm), "%s", e->vendor);
  else if (e->model[0])  snprintf(vm, sizeof(vm), "%s", e->model);
  else                   snprintf(vm, sizeof(vm), "-");

  if (e->found_user[0])
    snprintf(cred, sizeof(cred), "%s : %s", e->found_user,
             e->found_pass[0] ? e->found_pass : "(boş)");
  else if (e->state == GC_OPEN)
    snprintf(cred, sizeof(cred), "Kimliksiz açık akış");
  else
    snprintf(cred, sizeof(cred), "-");

  snprintf(onv, sizeof(onv), "%s%s%s",
           e->onvif_used ? "ONVIF aktif" : "ONVIF yok",
           e->realm[0] ? " · realm: " : "",
           e->realm[0] ? e->realm : "");

  struct {
    const char *l1; const char *v1; Color c1;
    const char *l2; const char *v2; Color c2;
  } grid[4] = {
    { "MAC",       e->mac[0] ? e->mac : "-", COLOR_TEXT_SEC,
      "ÜRETİCİ",   vm, e->vendor[0] ? COLOR_SOFT_ORANGE : COLOR_TEXT_DIM },
    { "SERVİS",    rhbuf, COLOR_TEXT_SEC,
      "PORTLAR",   pbuf, e->port_count > 0 ? COLOR_ACCENT2 : COLOR_TEXT_DIM },
    { "AKIŞ URL",  e->found_url[0] ? e->found_url : "(henüz yok)",
      e->found_url[0] ? COLOR_GREEN : COLOR_TEXT_DIM,
      "KİMLİK",    cred, e->found_user[0] ? COLOR_ACCENT2 : COLOR_TEXT_DIM },
    { "ONVIF",     onv, e->onvif_used ? COLOR_GREEN : COLOR_TEXT_DIM,
      "DURUM",     e->note[0] ? e->note : (e->info[0] ? e->info : "-"),
      COLOR_TEXT_SEC },
  };
  for (int i = 0; i < 4; i++) {
    int yrow = gy + i * 15;
    DrawTextC(grid[i].l1, c1x, yrow + 1, 7, COLOR_TEXT_DIM);
    ui_clip_text(c1x + lbl_w, yrow, 8, grid[i].c1, col_w - lbl_w, grid[i].v1);
    DrawTextC(grid[i].l2, c2x, yrow + 1, 7, COLOR_TEXT_DIM);
    ui_clip_text(c2x + lbl_w, yrow, 8, grid[i].c2, col_w - lbl_w, grid[i].v2);
  }

  /* --- Kesif Kanit Rozetleri (CAM_EV_*) --- */
  int evy = gy + 64;
  DrawTextC("KANITLAR", cx, evy + 2, 7, COLOR_TEXT_DIM);
  {
    static const struct { unsigned bit; const char *lbl; Color col; } evs[] = {
      { CAM_EV_RTSP,      "RTSP",     COLOR_GREEN },
      { CAM_EV_ONVIF,     "ONVIF",    COLOR_GREEN },
      { CAM_EV_RTSP_AUTH, "401 AUTH", COLOR_ACCENT2 },
      { CAM_EV_HTTP,      "HTTP UI",  COLOR_SOFT_ORANGE },
      { CAM_EV_TLS,       "TLS",      COLOR_SOFT_ORANGE },
      { CAM_EV_VPORT,     "VPORT",    COLOR_ORANGE },
      { CAM_EV_OUI,       "OUI",      COLOR_ACCENT2 },
      { CAM_EV_PORT,      "PORT",     COLOR_TEXT_SEC },
    };
    int ex = cx + lbl_w;
    int elim = rx + rw - 12;
    int drawn = 0;
    for (unsigned i = 0; i < sizeof(evs) / sizeof(evs[0]); i++) {
      if (!(e->evidence & evs[i].bit)) continue;
      int need = ui_text_w(evs[i].lbl, 7) + 12;
      if (ex + need > elim) break;
      ex += ui_pill_badge(ex, evy, evs[i].lbl, 7, evs[i].col) + 4;
      drawn++;
    }
    if (!drawn)
      DrawTextC("Temel keşif / elle giriş", cx + lbl_w, evy + 2, 7,
                COLOR_TEXT_DIM);
  }

  /* --- Alt Aksiyon Blogu: Istismar + Elle Kimlik + Wordlist (alttan sabit) --- */
  int wl_y   = ry + rh - 28;
  int man_y  = wl_y - 28;
  int act_y  = man_y - 28;
  int vul_y  = evy + 18;
  int vul_h  = act_y - 10 - vul_y;

  /* --- Bulunan Zafiyetler (kompakt ic kutu) --- */
  if (vul_h >= 28) {
    Rectangle vb = {(float)cx, (float)vul_y, (float)cw, (float)vul_h};
    DrawRectangleRounded(vb, 0.04f, 4, (Color){18, 18, 20, 255});
    DrawRectangleRoundedLinesEx(vb, 0.04f, 4, 1.0f,
                                e->vuln_mask ? ui_alpha(COLOR_RED, 130)
                                             : ui_alpha(COLOR_BORDER, 95));
    DrawTextC("BULUNAN ZAFİYETLER", cx + 8, vul_y + 4, 7,
              e->vuln_mask ? COLOR_RED : COLOR_TEXT_DIM);
    sn_draw_vulns(cx + 8, vul_y + 15, e, cw - 16, vul_y + vul_h - 3);
  }

  /* --- Satir 1: 3 Istismar Butonu + deneme ilerlemesi --- */
  DrawRectangle(rx + 6, act_y - 5, rw - 12, 1, ui_alpha(COLOR_BORDER, 80));
  {
    int bgap = 6;
    int bw = (cw - bgap * 2) / 3;
    int busy = sentinel_access_busy(e->ip);
    char albl[48];
    if (busy && e->total > 0)
      snprintf(albl, sizeof(albl), "DENENİYOR (%d/%d)", e->tried, e->total);
    else if (busy)
      snprintf(albl, sizeof(albl), "DENENİYOR...");
    else
      snprintf(albl, sizeof(albl), "OTONOM ERİŞ");

    if (ui_action_btn((Rectangle){(float)cx, (float)act_y, (float)bw, 22.0f},
                      albl, COLOR_ACCENT2, !busy, 8))
      gc_do_access(e);
    if (ui_action_btn((Rectangle){(float)(cx + bw + bgap), (float)act_y,
                                  (float)bw, 22.0f},
                      "ZAFİYET SONDASI", COLOR_RED, 1, 8))
      gc_do_vuln(e);
    if (ui_action_btn((Rectangle){(float)(cx + (bw + bgap) * 2), (float)act_y,
                                  (float)(cw - (bw + bgap) * 2), 22.0f},
                      "PARMAK İZİ + ONVIF", COLOR_SOFT_ORANGE, 1, 8))
      gc_do_fingerprint(e);
  }

  /* --- Satir 2: Elle Kimlik Denemesi --- */
  {
    int btn_w = 96;
    int bgap = 6;
    int in_w = (cw - btn_w - bgap * 2) / 2;
    Rectangle ub = {(float)cx, (float)man_y, (float)in_w, 22.0f};
    Rectangle pb = {(float)(cx + in_w + bgap), (float)man_y, (float)in_w, 22.0f};
    Rectangle db = {(float)(cx + (in_w + bgap) * 2), (float)man_y,
                    (float)(cw - (in_w + bgap) * 2), 22.0f};
    if (mclick) {
      if (CheckCollisionPointRec(GetMousePosition(), ub)) {
        g_cam_muser_edit = 1; g_cam_mpass_edit = 0; g_cam_target_edit = 0; g_cam_wl_edit = 0;
      } else if (CheckCollisionPointRec(GetMousePosition(), pb)) {
        g_cam_muser_edit = 0; g_cam_mpass_edit = 1; g_cam_target_edit = 0; g_cam_wl_edit = 0;
      } else {
        g_cam_muser_edit = 0; g_cam_mpass_edit = 0;
      }
    }
    GuiTextBox(ub, g_cam_muser, (int)sizeof(g_cam_muser), g_cam_muser_edit != 0);
    GuiTextBox(pb, g_cam_mpass, (int)sizeof(g_cam_mpass), g_cam_mpass_edit != 0);
    if (IsKeyPressed(KEY_ENTER) || IsKeyPressed(KEY_ESCAPE)) {
      g_cam_muser_edit = 0; g_cam_mpass_edit = 0;
    }
    if (!g_cam_muser[0] && !g_cam_muser_edit)
      ui_clip_text((int)ub.x + 7, (int)ub.y + 7, 7, ui_alpha(COLOR_TEXT_DIM, 160),
                   in_w - 14, "Kullanıcı (ör. admin)");
    if (!g_cam_mpass[0] && !g_cam_mpass_edit)
      ui_clip_text((int)pb.x + 7, (int)pb.y + 7, 7, ui_alpha(COLOR_TEXT_DIM, 160),
                   in_w - 14, "Parola");
    if (ui_action_btn(db, "ELLE DENE", COLOR_GREEN, 1, 8)) gc_do_manual(e);
  }

  /* --- Satir 3: Harici Wordlist Yukleme (sentinel_vuln_load_wordlist) --- */
  {
    int wlc = sentinel_vuln_wordlist_count();
    char cnt[32];
    snprintf(cnt, sizeof(cnt), "%d kayıt", wlc);
    int cnt_w = ui_text_w(cnt, 7) + 12;
    int load_w = 72;
    int lbl2_w = 56;
    int in_w = cw - lbl2_w - load_w - cnt_w - 12;
    if (in_w < 80) in_w = 80;

    DrawTextC("Wordlist:", cx, wl_y + 6, 8, COLOR_TEXT_DIM);
    Rectangle wb = {(float)(cx + lbl2_w), (float)wl_y, (float)in_w, 22.0f};
    if (mclick) {
      if (CheckCollisionPointRec(GetMousePosition(), wb)) {
        g_cam_wl_edit = 1; g_cam_muser_edit = 0; g_cam_mpass_edit = 0; g_cam_target_edit = 0;
      } else {
        g_cam_wl_edit = 0;
      }
    }
    GuiTextBox(wb, g_cam_wl_path, (int)sizeof(g_cam_wl_path), g_cam_wl_edit != 0);
    if (IsKeyPressed(KEY_ENTER) || IsKeyPressed(KEY_ESCAPE)) g_cam_wl_edit = 0;
    if (!g_cam_wl_path[0] && !g_cam_wl_edit)
      ui_clip_text((int)wb.x + 7, (int)wb.y + 7, 7, ui_alpha(COLOR_TEXT_DIM, 160),
                   in_w - 14, "/yol/wordlist.txt  (satır: kullanıcı:parola)");

    Rectangle lb = {wb.x + wb.width + 6.0f, (float)wl_y, (float)load_w, 22.0f};
    if (ui_action_btn(lb, "YÜKLE", COLOR_ACCENT2, g_cam_wl_path[0] != '\0', 8)) {
      int added = sentinel_vuln_load_wordlist(g_cam_wl_path);
      if (added >= 0)
        snprintf(g_cam_msg, sizeof(g_cam_msg),
                 "Wordlist yüklendi: +%d kimlik (toplam %d).",
                 added, sentinel_vuln_wordlist_count());
      else
        snprintf(g_cam_msg, sizeof(g_cam_msg),
                 "Wordlist okunamadı: %.120s", g_cam_wl_path);
    }
    ui_pill_badge((int)(lb.x + lb.width) + 6, wl_y + 5, cnt, 7,
                  wlc > 0 ? COLOR_GREEN : COLOR_TEXT_DIM);
  }
}

/* ========== Alt Sekme 2: LIVE (Canli Izleme Duvari + Grid + Kayit) ========== */
static void sn_draw_watch(int W, int py, int panel_h) {
  int pad = 12;
  int x = pad;
  int w = W - pad * 2;

  int n_stream = 0, n_ready = 0, n_rec = 0;
  int idx[GC_MAX], n = 0;
  for (int i = 0; i < g_cam_n; i++) {
    if (g_cam[i].stream_slot >= 0) n_stream++;
    if (g_cam[i].found_url[0])     n_ready++;
    if (g_cam[i].recording)        n_rec++;
    if (g_cam[i].stream_slot >= 0 || g_cam[i].found_url[0]) idx[n++] = i;
  }

  /* Odakli kamera hala listede mi kontrol et */
  int focus_idx = -1;
  if (g_sn_live_focus[0]) {
    for (int k = 0; k < n; k++) {
      if (strcmp(g_cam[idx[k]].ip, g_sn_live_focus) == 0) {
        focus_idx = idx[k];
        break;
      }
    }
    if (focus_idx < 0) g_sn_live_focus[0] = '\0';
  }

  /* --- Ust Kontrol Seridi (COLOR_SURFACE) --- */
  int bar_h = 38;
  DrawRoundedPanel((Rectangle){(float)x, (float)py, (float)w, (float)bar_h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  /* Sag kontroller: Grid secici (1x1 / 2x2 / 3x3) + TUMUNU BASLAT / DURDUR */
  int stop_w  = ui_text_w("TÜMÜNÜ DURDUR", 7) + 16;
  int start_w = ui_text_w("TÜMÜNÜ BAŞLAT", 7) + 16;
  Rectangle b_stop  = {(float)(x + w - 10 - stop_w), (float)(py + 9),
                       (float)stop_w, 20.0f};
  Rectangle b_start = {b_stop.x - 5.0f - (float)start_w, (float)(py + 9),
                       (float)start_w, 20.0f};
  if (ui_action_btn(b_stop, "TÜMÜNÜ DURDUR", COLOR_RED, n_stream > 0, 7)) {
    for (int k = 0; k < n; k++) {
      GcEntry *e = &g_cam[idx[k]];
      if (e->stream_slot >= 0) {
        gc_close_stream(e);
        e->state = e->found_url[0] ? GC_ACCESSED : GC_FAILED;
      }
    }
    snprintf(g_cam_msg, sizeof(g_cam_msg), "Tüm canlı akışlar durduruldu.");
  }
  if (ui_action_btn(b_start, "TÜMÜNÜ BAŞLAT", COLOR_GREEN,
                    n_ready > n_stream && sentinel_video_ffmpeg_available(), 7)) {
    for (int k = 0; k < n; k++) {
      GcEntry *e = &g_cam[idx[k]];
      if (e->stream_slot < 0 && e->found_url[0]) gc_do_watch(e);
    }
  }

  /* Grid secici cipler (1x1 / 2x2 / 3x3) */
  int gx = (int)b_start.x - 12;
  const char *glbls[3] = { "3×3", "2×2", "1×1" };
  int gvals[3]         = { 3, 2, 1 };
  for (int i = 0; i < 3; i++) {
    int gw = ui_text_w(glbls[i], 7) + 14;
    gx -= gw;
    int act = (focus_idx < 0 && g_sn_live_cols == gvals[i]);
    if (ui_toggle_chip((Rectangle){(float)gx, (float)(py + 9), (float)gw, 20.0f},
                       glbls[i], act, COLOR_ACCENT2, 1, 7)) {
      g_sn_live_cols = gvals[i];
      g_sn_live_focus[0] = '\0';
      g_sn_watch_scroll = 0;
    }
    gx -= 3;
  }

  /* Sol: Baslik + rozetler + FFMPEG durumu */
  int lim = gx - 10;
  int hx = x + 12;
  DrawRectangle(hx, py + 14, 3, 10, COLOR_GREEN);
  DrawTextC("CANLI İZLEME DUVARI", hx + 9, py + 14, 9, COLOR_TEXT);
  int bx = hx + 9 + ui_text_w("CANLI İZLEME DUVARI", 9) + 10;

  char sb[32];
  snprintf(sb, sizeof(sb), "%d izleniyor", n_stream);
  if (bx + ui_text_w(sb, 7) + 12 <= lim)
    bx += ui_pill_badge(bx, py + 12, sb, 7,
                        n_stream > 0 ? COLOR_GREEN : COLOR_TEXT_DIM) + 5;
  snprintf(sb, sizeof(sb), "%d hazır", n_ready);
  if (bx + ui_text_w(sb, 7) + 12 <= lim)
    bx += ui_pill_badge(bx, py + 12, sb, 7,
                        n_ready > 0 ? COLOR_ACCENT2 : COLOR_TEXT_DIM) + 5;
  if (n_rec > 0) {
    snprintf(sb, sizeof(sb), "REC %d", n_rec);
    if (bx + ui_text_w(sb, 7) + 12 <= lim)
      bx += ui_pill_badge(bx, py + 12, sb, 7, COLOR_RED) + 5;
  }
  {
    int ff = sentinel_video_ffmpeg_available();
    const char *fl = ff ? "FFMPEG HAZIR" : "FFMPEG YOK";
    if (bx + ui_text_w(fl, 7) + 12 <= lim)
      ui_pill_badge(bx, py + 12, fl, 7, ff ? COLOR_GREEN : COLOR_RED);
  }

  /* --- Video Duvari Konteyneri --- */
  int top = py + bar_h + 10;
  int h   = panel_h - bar_h - 10;
  if (h < 120) h = 120;
  DrawRoundedPanel((Rectangle){(float)x, (float)top, (float)w, (float)h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  if (n == 0) {
    int midx = x + w / 2;
    int midy = top + h / 2 - 20;
    draw_shield_icon((float)midx, (float)(midy - 10), 28.0f,
                     ui_alpha(COLOR_ACCENT2, 24), COLOR_ACCENT2);
    const char *m1 = "İzlenebilir kamera yok.";
    const char *m2 = "CAMERAS sekmesinden bir kameraya OTONOM ERİŞ veya ELLE DENE uygulayın.";
    DrawTextC(m1, midx - ui_text_w(m1, 11) / 2, midy + 18, 11, COLOR_TEXT_SEC);
    ui_clip_text(midx - ui_text_w(m2, 8) / 2 > x + 12
                     ? midx - ui_text_w(m2, 8) / 2
                     : x + 12,
                 midy + 36, 8, COLOR_TEXT_DIM, w - 24, m2);
    int bw = ui_text_w("CAMERAS SEKMESİNE GİT", 8) + 28;
    if (ui_action_btn((Rectangle){(float)(midx - bw / 2), (float)(midy + 56),
                                  (float)bw, 24.0f},
                      "CAMERAS SEKMESİNE GİT", COLOR_ACCENT2, 1, 8)) {
      g_sn_sub = SN_SUB_CAM;
    }
    return;
  }

  /* Odak modu (tek kamera 1x1) veya secili grid */
  int draw_list[GC_MAX];
  int draw_n = 0;
  int cols = g_sn_live_cols;
  if (focus_idx >= 0) {
    draw_list[0] = focus_idx;
    draw_n = 1;
    cols = 1;
  } else {
    for (int k = 0; k < n; k++) draw_list[k] = idx[k];
    draw_n = n;
  }

  int inner_pad = 10;
  int cgap = 10;
  int grid_w = w - inner_pad * 2 - 6;
  int cell_w = (grid_w - cgap * (cols - 1)) / cols;
  int vid_h = (int)((cell_w - 20) * 9.0f / 16.0f);
  int max_vid_h = (cols == 1) ? (h - inner_pad * 2 - 66) : 300;
  if (max_vid_h < 140) max_vid_h = 140;
  if (vid_h > max_vid_h) vid_h = max_vid_h;
  if (vid_h < 110) vid_h = 110;
  int cell_h = vid_h + 60;

  int rows = (draw_n + cols - 1) / cols;
  float content_h = (float)(rows * cell_h + (rows - 1) * cgap + inner_pad * 2);
  float maxs = content_h > (float)h ? content_h - (float)h : 0.0f;
  if (g_sn_watch_scroll > maxs) g_sn_watch_scroll = maxs;
  if (g_sn_watch_scroll < 0) g_sn_watch_scroll = 0;

  if (CheckCollisionPointRec(GetMousePosition(),
                             (Rectangle){(float)x, (float)top, (float)w, (float)h}) &&
      maxs > 0) {
    g_sn_watch_scroll -= GetMouseWheelMove() * 38.0f;
    if (g_sn_watch_scroll < 0) g_sn_watch_scroll = 0;
    if (g_sn_watch_scroll > maxs) g_sn_watch_scroll = maxs;
  }

  BeginScissorModeScaled(x + 2, top + 2, maxs > 0 ? (w - 10) : (w - 4), h - 4);
  for (int k = 0; k < draw_n; k++) {
    GcEntry *e = &g_cam[draw_list[k]];
    int col = k % cols, row = k / cols;
    int cx = x + inner_pad + col * (cell_w + cgap);
    int cy = top + inner_pad + row * (cell_h + cgap) - (int)g_sn_watch_scroll;
    if (cy + cell_h < top || cy > top + h) continue;

    int watching = (e->stream_slot >= 0);
    Color cbdr = e->recording ? ui_alpha(COLOR_RED, 170)
                              : (watching ? ui_alpha(COLOR_GREEN, 130)
                                          : ui_alpha(COLOR_BORDER, 120));
    Rectangle cell = {(float)cx, (float)cy, (float)cell_w, (float)cell_h};
    DrawRoundedPanel(cell, (Color){18, 18, 20, 255}, cbdr);

    Rectangle vid = {(float)(cx + 10), (float)(cy + 10),
                     (float)(cell_w - 20), (float)vid_h};
    DrawRectangleRounded(vid, 0.03f, 4, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(vid, 0.03f, 4, 1.0f, ui_alpha(COLOR_BORDER, 120));

    if (watching) {
      Texture2D tex = sentinel_video_texture(e->stream_slot);
      if (tex.id > 0) {
        Rectangle src = {0, 0, (float)tex.width, (float)tex.height};
        DrawTexturePro(tex, src, vid, (Vector2){0, 0}, 0.0f, WHITE);
      } else {
        const char *bl = "BAĞLANIYOR...";
        DrawTextC(bl, (int)(vid.x + (vid.width - ui_text_w(bl, 10)) / 2),
                  (int)(vid.y + vid.height / 2 - 5), 10, COLOR_ACCENT2);
      }
      /* Sol ust HUD: CANLI + REC */
      Rectangle lbg = {vid.x + 6, vid.y + 6, 48, 15};
      DrawRectangleRounded(lbg, 0.4f, 4, (Color){10, 10, 12, 200});
      draw_led(lbg.x + 8, lbg.y + 7.5f, 2.5f, COLOR_GREEN, 1);
      DrawTextC("CANLI", (int)lbg.x + 15, (int)lbg.y + 4, 7, COLOR_GREEN);

      if (e->recording) {
        Rectangle rbg = {lbg.x + lbg.width + 4, vid.y + 6, 40, 15};
        DrawRectangleRounded(rbg, 0.4f, 4, (Color){10, 10, 12, 210});
        draw_led(rbg.x + 8, rbg.y + 7.5f, 2.5f, COLOR_RED, 1);
        DrawTextC("REC", (int)rbg.x + 15, (int)rbg.y + 4, 7, COLOR_RED);
      }
    } else {
      const char *m1 = "İZLEME KAPALI";
      const char *m2 = "İZLE ile canlı akışı başlatın";
      DrawTextC(m1, (int)(vid.x + (vid.width - ui_text_w(m1, 10)) / 2),
                (int)(vid.y + vid.height / 2 - 9), 10, COLOR_TEXT_DIM);
      DrawTextC(m2, (int)(vid.x + (vid.width - ui_text_w(m2, 8)) / 2),
                (int)(vid.y + vid.height / 2 + 6), 8, ui_alpha(COLOR_TEXT_DIM, 160));
    }

    /* Sag ust HUD: Odak / Duvara Don */
    {
      const char *fl = (focus_idx >= 0) ? "DUVARA DÖN" : "ODAK 1×1";
      int fw = ui_text_w(fl, 7) + 12;
      Rectangle fb = {vid.x + vid.width - fw - 6, vid.y + 6, (float)fw, 16.0f};
      DrawRectangleRounded(fb, 0.3f, 4, (Color){10, 10, 12, 190});
      if (ui_action_btn(fb, fl, COLOR_ACCENT2, 1, 7)) {
        if (focus_idx >= 0) g_sn_live_focus[0] = '\0';
        else snprintf(g_sn_live_focus, sizeof(g_sn_live_focus), "%.45s", e->ip);
        g_sn_watch_scroll = 0;
      }
    }

    /* Alt bilgi + 3 aksiyon butonu (IZLE, ANLIK GORUNTU, KAYDET) */
    int ty = cy + 10 + vid_h + 6;
    const char *st = gc_state_text(e->state);
    int st_w = ui_text_w(st, 7) + 10;
    ui_pill_badge(cx + cell_w - 10 - st_w, ty - 1, st, 7,
                  gc_state_color(e->state));

    char lbl[160];
    snprintf(lbl, sizeof(lbl), "%s  ·  %s", e->ip,
             e->vendor[0] ? e->vendor : "IP kamera");
    ui_clip_text(cx + 10, ty + 1, 9, COLOR_TEXT, cell_w - 28 - st_w, lbl);

    int by = ty + 18;
    int bgap = 5;
    int bw = (cell_w - 20 - bgap * 2) / 3;
    Rectangle b1 = {(float)(cx + 10), (float)by, (float)bw, 21.0f};
    Rectangle b2 = {(float)(cx + 10 + bw + bgap), (float)by, (float)bw, 21.0f};
    Rectangle b3 = {(float)(cx + 10 + (bw + bgap) * 2), (float)by,
                    (float)(cell_w - 20 - (bw + bgap) * 2), 21.0f};

    if (ui_action_btn(b1, watching ? "DURDUR" : "İZLE",
                      watching ? COLOR_RED : COLOR_GREEN,
                      watching || e->found_url[0], 7)) {
      if (watching) {
        gc_close_stream(e);
        e->state = e->found_url[0] ? GC_ACCESSED : GC_FAILED;
        snprintf(g_cam_msg, sizeof(g_cam_msg), "İzleme durduruldu (%s).", e->ip);
      } else {
        gc_do_watch(e);
      }
    }
    if (ui_action_btn(b2, "ANLIK GÖRÜNTÜ", COLOR_ACCENT2,
                      watching || e->found_url[0], 7))
      gc_do_snapshot(e);
    if (ui_action_btn(b3, e->recording ? "KAYDI DURDUR" : "KAYDET",
                      e->recording ? COLOR_RED : COLOR_SOFT_ORANGE,
                      watching, 7))
      gc_do_record(e);
  }
  EndScissorMode();

  if (maxs > 0)
    draw_custom_scrollbar((float)(x + w - 7), (float)top, 5.0f, (float)h,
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
  DrawTextC("SENTINEL AUDIT", x, y, 12, COLOR_RED);
  DrawTextC("v" SN_VERSION, x + cw - 30, y + 1, 9, COLOR_TEXT_DIM);
  y += 22;

  const char *run_txt = st.run_active ? "CALISIYOR" : (st.run_done ? "TAMAMLANDI" : "HAZIR");
  Color run_clr = st.run_active ? COLOR_ACCENT : (st.run_done ? COLOR_GREEN : COLOR_TEXT_SEC);
  DrawCircle(x + 4, y + 6, 4, run_clr);
  DrawTextC(run_txt, x + 14, y, 10, run_clr);
  char pct[32];
  snprintf(pct, sizeof(pct), "%%%d", st.progress);
  DrawTextC(pct, x + cw - gc_text_w(pct, 9), y + 1, 9, COLOR_TEXT_SEC);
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
  {
    char pfit[128];
    sn_clip("Pivot etkilesimlidir - yalnizca yetkili testte acin.", pfit, sizeof(pfit), cw, 8);
    DrawTextC(pfit, x, y, 8, COLOR_RED);
  }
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

  /* Buton sutunun tamamini doldurmaz: metin + dolgu kadar, sola yasli. */
  int abw = gc_text_w("AYARLARI UYGULA", 10) + 36;
  if (abw < 140) abw = 140;
  if (abw > 220) abw = 220;
  if (abw > cw) abw = cw;
  Rectangle ab2 = {(float)x, (float)y, (float)abw, 24};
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
    int rlw = gc_text_w("Rapor: ", 8);
    sn_clip(st.report_path, fit, sizeof(fit), cw - rlw, 8);
    DrawTextC("Rapor: ", x, y, 8, COLOR_TEXT_DIM);
    DrawTextC(fit, x + rlw, y, 8, COLOR_GREEN);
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
    DrawTextC(sn_phase_state_text(ps), px + pcw - gc_text_w(sn_phase_state_text(ps), 8),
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
      DrawTextC(cv, (int)(fr.x + fr.width - gc_text_w(cv, 8) - 6), ry2 + 3, 8, sc);
    }
    EndScissorMode();
  }
}

/* ========== SENTINEL sekmesi ========== */
void draw_panel_sentinel(int W, int H) {
  int y0 = GUI_HEADER_H;
  sn_subtab_bar(W, y0);

  int py = y0 + GUI_SUBBAR_H + 8;
  int panel_h = H - py - 12;

  if (g_sn_sub == SN_SUB_CAM) {
    int pad = 12, gap = 10;
    int list_w = (W < 1020) ? 292 : 332;
    int rx = pad + list_w + gap;
    int rw = W - rx - pad;
    if (rw < 300) rw = 300;
    gui_camera_draw_list_panel(pad, py, list_w, panel_h);
    if (gc_find(g_cam_sel) >= 0) {
      int det_h = 312;
      if (panel_h - det_h - gap < 110) det_h = panel_h - 110 - gap;
      if (det_h < 220) det_h = 220;
      sn_draw_cam_detail(rx, py, rw, det_h);
      int log_y = py + det_h + gap;
      int log_h = (py + panel_h) - log_y;
      if (log_h >= 64) sn_draw_discovery_log(rx, log_y, rw, log_h, 0);
    } else {
      sn_draw_discovery_log(rx, py, rw, panel_h, 1);
    }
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
    int tw = gc_text_w(sn_toast_last, 9) + 20;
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
