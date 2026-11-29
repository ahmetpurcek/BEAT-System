/*
 * gui_siteblock.c — site karartma (sbui_*) arayuzu
 *
 * src/gui.c'den bolunen BEAT System arayuz modulu.
 * Fonksiyon govipleri ve davranis DEGISTIRILMEDI; yalnizca dosya siniri,
 * include'lar ve paylasim icin extern/prototip bildirimleri duzenlendi.
 */
#include "gui_internal.h"

#define SB_UI_SEL_MAX 128

typedef struct {
  char ip[SB_IP_LEN];
  char domain[SB_DOMAIN_LEN];
} SbUiOp;

typedef struct {
  pthread_mutex_t lock;
  pthread_t th;
  int thread_live;
  volatile int active;
  volatile int cancel;
  volatile int done;
  int op;                    /* 0 = uygula, 1 = kaldir */
  int mode;
  int total;
  volatile int processed;
  volatile int ok;
  volatile int skipped;
  volatile int failed;
  SbUiOp *ops;
  char current[SB_IP_LEN + SB_DOMAIN_LEN + 8];
  double started;
} SbUiJob;

/* ===== Modul durumu ===== */
static int   g_sb_subtab = 0;             /* 0=karartma 1=ziyaretler */
static char  g_sb_domain[SB_DOMAIN_LEN] = {0};
static int   g_sb_domain_active = 0;
static int   g_sb_mode = SB_MODE_BOTH;
static char  g_sb_sinkhole[SB_IP_LEN] = "0.0.0.0";
static int   g_sb_sinkhole_active = 0;
static char  g_sb_sel_ips[SB_UI_SEL_MAX][MAX_IP_LEN];
static int   g_sb_sel_count = 0;
static char  g_sb_ip_filter[64] = {0};
static int   g_sb_ip_filter_active = 0;
static float g_sb_scroll_ips = 0;
static char  g_sb_open_ip[MAX_IP_LEN] = {0};
static char  g_sb_dom_filter[64] = {0};
static int   g_sb_dom_filter_active = 0;
static float g_sb_scroll_doms = 0;
static char  g_sb_open_dom[SB_DOMAIN_LEN] = {0};
static char  g_sb_unb_ips[SB_UI_SEL_MAX][MAX_IP_LEN];
static int   g_sb_unb_count = 0;
static char  g_sb_vis_filter[64] = {0};
static int   g_sb_vis_filter_active = 0;
static float g_sb_scroll_vis = 0;
static int   g_sb_vis_sel = 0;
static int   g_sb_vis_open = 0;
static float g_sb_vis_dd_scroll = 0;
static char  g_sb_status[224] = {0};
static double g_sb_status_ts = 0;
static SiteBlockRule g_sb_rules_snap[SB_MAX_RULES];
static int g_sb_snap_n = 0;
static char g_sb_dom_list[SB_MAX_RULES][SB_DOMAIN_LEN];
static SbUiJob g_sb_job = { .lock = PTHREAD_MUTEX_INITIALIZER };

/* ===== Dosya ici prototipler ===== */
static void sbui_status_set(const char *msg);
static void sbui_statusf(const char *fmt, ...);
static void sbui_trim(char *s);
static void sbui_lower(char *s);
static int sbui_ci_contains(const char *hay, const char *needle);
static int sbui_in_monitor(const char *ip);
static int sbui_sel_has(const char *ip);
static int sbui_sel_add(const char *ip);
static void sbui_sel_del(const char *ip);
static int sbui_unb_has(const char *ip);
static void sbui_unb_toggle(const char *ip);
static void sbui_prune_sel(void);
static int sbui_sel_count_cur(void);
static int sbui_snap_rules(void);
static int sbui_ip_site_count(const char *ip);
static int sbui_dom_ip_count(const char *dom);
static int sbui_cmp_str(const void *a, const void *b);
static int sbui_dom_list_build(void);
static void *sbui_job_worker(void *arg);
static int sbui_job_launch(SbUiOp *ops, int total, int op, int mode);
static void sbui_job_reap(void);
static int sbui_do_ban(void);
static int sbui_do_unban(void);
static void sbui_remove_one(const char *ip, const char *domain);
static int sbui_check(Rectangle r, int on, Color col);
static int sbui_action_button(Rectangle r, const char *label, Color col, int enabled);
static int sbui_mini_button(Rectangle r, const char *label, Color col, int enabled);
static int sbui_seg_button(Rectangle r, const char *label, int active, Color col);
static void sbui_draw_clipped(const char *text, int x, int y, int maxw, int size, Color color);
static void sbui_progress_bar(Rectangle r, float pct, Color col);
static void sbui_chevron(float cx, float cy, int open, Color c);
static int sbui_ip_list_h(void);
static void sbui_draw_ip_list(int x, int y, int w, int h);
static int sbui_dom_list_h(int ndom);
static void sbui_draw_dom_list(int x, int y, int w, int h);
static void sbui_draw_main(int x, int y, int w, int h);
static void sbui_draw_visits(int x, int y, int w, int h);

/* ------------------------------------------------------------------ */
static void sbui_status_set(const char *msg) {
  if (!msg) msg = "";
  strncpy(g_sb_status, msg, sizeof(g_sb_status) - 1);
  g_sb_status[sizeof(g_sb_status) - 1] = '\0';
  g_sb_status_ts = GetTime();
}

static void sbui_statusf(const char *fmt, ...) {
  char b[sizeof(g_sb_status)];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(b, sizeof(b), fmt, ap);
  va_end(ap);
  sbui_status_set(b);
}

static void sbui_trim(char *s) {
  if (!s) return;
  char *p = s;
  while (*p && isspace((unsigned char)*p)) p++;
  if (p != s) memmove(s, p, strlen(p) + 1);
  int n = (int)strlen(s);
  while (n > 0 && isspace((unsigned char)s[n - 1])) s[--n] = '\0';
}

static void sbui_lower(char *s) {
  if (!s) return;
  for (; *s; s++) *s = (char)tolower((unsigned char)*s);
}

static int sbui_ci_contains(const char *hay, const char *needle) {
  if (!hay || !needle || !needle[0]) return 1;
  size_t nl = strlen(needle);
  for (const char *p = hay; *p; p++)
    if (strncasecmp(p, needle, nl) == 0) return 1;
  return 0;
}

static int sbui_in_monitor(const char *ip) {
  if (!ip || !ip[0]) return 0;
  for (int i = 0; i < g_mon_count; i++)
    if (strcmp(g_mon_ips[i], ip) == 0) return 1;
  return 0;
}

static int sbui_sel_has(const char *ip) {
  for (int i = 0; i < g_sb_sel_count; i++)
    if (strcmp(g_sb_sel_ips[i], ip) == 0) return 1;
  return 0;
}

static int sbui_sel_add(const char *ip) {
  if (!ip || !ip[0] || sbui_sel_has(ip)) return 0;
  if (g_sb_sel_count >= SB_UI_SEL_MAX) return -1;
  strncpy(g_sb_sel_ips[g_sb_sel_count], ip, MAX_IP_LEN - 1);
  g_sb_sel_ips[g_sb_sel_count][MAX_IP_LEN - 1] = '\0';
  g_sb_sel_count++;
  return 1;
}

static void sbui_sel_del(const char *ip) {
  for (int i = 0; i < g_sb_sel_count; i++) {
    if (strcmp(g_sb_sel_ips[i], ip) != 0) continue;
    for (int k = i; k < g_sb_sel_count - 1; k++)
      strcpy(g_sb_sel_ips[k], g_sb_sel_ips[k + 1]);
    g_sb_sel_count--;
    return;
  }
}

static int sbui_unb_has(const char *ip) {
  for (int i = 0; i < g_sb_unb_count; i++)
    if (strcmp(g_sb_unb_ips[i], ip) == 0) return 1;
  return 0;
}

static void sbui_unb_toggle(const char *ip) {
  for (int i = 0; i < g_sb_unb_count; i++) {
    if (strcmp(g_sb_unb_ips[i], ip) != 0) continue;
    for (int k = i; k < g_sb_unb_count - 1; k++)
      strcpy(g_sb_unb_ips[k], g_sb_unb_ips[k + 1]);
    g_sb_unb_count--;
    return;
  }
  if (g_sb_unb_count >= SB_UI_SEL_MAX) return;
  strncpy(g_sb_unb_ips[g_sb_unb_count], ip, MAX_IP_LEN - 1);
  g_sb_unb_ips[g_sb_unb_count][MAX_IP_LEN - 1] = '\0';
  g_sb_unb_count++;
}

static void sbui_prune_sel(void) {
  int w = 0;
  for (int i = 0; i < g_sb_sel_count; i++) {
    if (!sbui_in_monitor(g_sb_sel_ips[i])) continue;
    if (w != i) strcpy(g_sb_sel_ips[w], g_sb_sel_ips[i]);
    w++;
  }
  g_sb_sel_count = w;
}

static int sbui_sel_count_cur(void) {
  int n = 0;
  for (int i = 0; i < g_mon_count; i++)
    if (sbui_sel_has(g_mon_ips[i])) n++;
  return n;
}

static int sbui_snap_rules(void) {
  int n = 0, rc = site_block_rule_count();
  if (rc > SB_MAX_RULES) rc = SB_MAX_RULES;
  for (int i = 0; i < rc && n < SB_MAX_RULES; i++)
    if (site_block_get_rule(i, &g_sb_rules_snap[n]) == 0) n++;
  g_sb_snap_n = n;
  return n;
}

static int sbui_ip_site_count(const char *ip) {
  int n = 0;
  for (int i = 0; i < g_sb_snap_n; i++)
    if (strcmp(g_sb_rules_snap[i].ip, ip) == 0) n++;
  return n;
}

static int sbui_dom_ip_count(const char *dom) {
  int n = 0;
  for (int i = 0; i < g_sb_snap_n; i++)
    if (strcmp(g_sb_rules_snap[i].domain, dom) == 0) n++;
  return n;
}

static int sbui_cmp_str(const void *a, const void *b) {
  return strcmp((const char *)a, (const char *)b);
}

static int sbui_dom_list_build(void) {
  int n = sbui_snap_rules();
  int c = 0;
  for (int i = 0; i < n; i++) {
    int f = 0;
    for (int k = 0; k < c; k++)
      if (strcmp(g_sb_dom_list[k], g_sb_rules_snap[i].domain) == 0) { f = 1; break; }
    if (f) continue;
    strncpy(g_sb_dom_list[c], g_sb_rules_snap[i].domain, SB_DOMAIN_LEN - 1);
    g_sb_dom_list[c][SB_DOMAIN_LEN - 1] = '\0';
    c++;
  }
  qsort(g_sb_dom_list, (size_t)c, SB_DOMAIN_LEN, sbui_cmp_str);
  return c;
}

/* ---- Arka plan islem ---- */
static void *sbui_job_worker(void *arg) {
  SbUiJob *j = (SbUiJob *)arg;
  for (int i = 0; i < j->total; i++) {
    if (j->cancel) break;
    SbUiOp *o = &j->ops[i];
    pthread_mutex_lock(&j->lock);
    snprintf(j->current, sizeof(j->current), "%s -> %s", o->domain, o->ip);
    pthread_mutex_unlock(&j->lock);

    if (j->op == 0) {
      int existed = (site_block_find_rule(o->ip, o->domain) >= 0);
      int r = site_block_add_rule(o->ip, o->domain, j->mode);
      if (r >= 0) {
        if (existed) __sync_add_and_fetch(&j->skipped, 1);
        else __sync_add_and_fetch(&j->ok, 1);
      } else {
        __sync_add_and_fetch(&j->failed, 1);
      }
    } else {
      int idx = site_block_find_rule(o->ip, o->domain);
      if (idx >= 0) {
        if (site_block_remove_rule(idx) == 0)
          __sync_add_and_fetch(&j->ok, 1);
        else
          __sync_add_and_fetch(&j->failed, 1);
      } else {
        __sync_add_and_fetch(&j->skipped, 1);
      }
    }
    __sync_add_and_fetch(&j->processed, 1);
  }
  pthread_mutex_lock(&j->lock);
  j->done = 1;
  j->active = 0;
  pthread_mutex_unlock(&j->lock);
  return NULL;
}

static int sbui_job_launch(SbUiOp *ops, int total, int op, int mode) {
  g_sb_job.ops = ops;
  g_sb_job.total = total;
  g_sb_job.op = op;
  g_sb_job.mode = mode;
  g_sb_job.processed = 0;
  g_sb_job.ok = 0;
  g_sb_job.skipped = 0;
  g_sb_job.failed = 0;
  g_sb_job.cancel = 0;
  g_sb_job.done = 0;
  g_sb_job.active = 1;
  g_sb_job.started = GetTime();
  g_sb_job.current[0] = '\0';

  if (pthread_create(&g_sb_job.th, NULL, sbui_job_worker, &g_sb_job) != 0) {
    free(ops);
    g_sb_job.ops = NULL;
    g_sb_job.active = 0;
    g_sb_job.total = 0;
    sbui_status_set("Islem baslatilamadi.");
    return -1;
  }
  g_sb_job.thread_live = 1;
  sbui_statusf("%s basladi (0/%d)...", op ? "Kaldirma" : "Ban", total);
  return 0;
}

static void sbui_job_reap(void) {
  if (!g_sb_job.thread_live || !g_sb_job.done) return;
  pthread_join(g_sb_job.th, NULL);

  int op, ok, skipped, failed, processed, total, canceled;
  pthread_mutex_lock(&g_sb_job.lock);
  op = g_sb_job.op;
  ok = g_sb_job.ok;
  skipped = g_sb_job.skipped;
  failed = g_sb_job.failed;
  processed = g_sb_job.processed;
  total = g_sb_job.total;
  canceled = g_sb_job.cancel;
  pthread_mutex_unlock(&g_sb_job.lock);

  g_sb_job.thread_live = 0;
  g_sb_job.active = 0;
  free(g_sb_job.ops);
  g_sb_job.ops = NULL;

  if (canceled) {
    sbui_statusf("Iptal edildi (%d/%d).", processed, total);
  } else if (op == 0) {
    sbui_statusf("Ban tamam: %d eklendi, %d zaten vardi, %d hata.",
                 ok, skipped, failed);
  } else {
    sbui_statusf("Kaldirma tamam: %d kaldirildi, %d bulunamadi, %d hata.",
                 ok, skipped, failed);
  }
}

void sbui_job_shutdown(void) {
  if (!g_sb_job.thread_live) return;
  g_sb_job.cancel = 1;
  pthread_join(g_sb_job.th, NULL);
  g_sb_job.thread_live = 0;
  g_sb_job.active = 0;
  free(g_sb_job.ops);
  g_sb_job.ops = NULL;
}

/* ---- Islemler ---- */
static int sbui_do_ban(void) {
  if (g_sb_job.thread_live) {
    sbui_status_set("Islem suruyor, bitmesini bekleyin.");
    return -1;
  }
  char dom[SB_DOMAIN_LEN];
  strncpy(dom, g_sb_domain, sizeof(dom) - 1);
  dom[sizeof(dom) - 1] = '\0';
  sbui_trim(dom);
  sbui_lower(dom);
  if (!dom[0]) {
    sbui_status_set("Once site adini yazin.");
    return -1;
  }
  int nip = sbui_sel_count_cur();
  if (nip <= 0) {
    sbui_status_set("Soldaki listeden en az bir IP isaretleyin.");
    return -1;
  }
  if (site_block_rule_count() >= SB_MAX_RULES) {
    sbui_statusf("Kural siniri dolu (%d).", SB_MAX_RULES);
    return -1;
  }

  SbUiOp *ops = (SbUiOp *)malloc((size_t)nip * sizeof(SbUiOp));
  if (!ops) {
    sbui_status_set("Bellek yetersiz.");
    return -1;
  }
  int k = 0;
  for (int i = 0; i < g_mon_count && k < nip; i++) {
    const char *ip = g_mon_ips[i];
    if (!sbui_sel_has(ip)) continue;
    strncpy(ops[k].ip, ip, SB_IP_LEN - 1);
    ops[k].ip[SB_IP_LEN - 1] = '\0';
    strncpy(ops[k].domain, dom, SB_DOMAIN_LEN - 1);
    ops[k].domain[SB_DOMAIN_LEN - 1] = '\0';
    k++;
  }
  if (sbui_job_launch(ops, k, 0, g_sb_mode) == 0) {
    strncpy(g_sb_open_dom, dom, SB_DOMAIN_LEN - 1);
    g_sb_open_dom[SB_DOMAIN_LEN - 1] = '\0';
    g_sb_domain[0] = '\0';
  }
  return 0;
}

static int sbui_do_unban(void) {
  if (g_sb_job.thread_live) {
    sbui_status_set("Islem suruyor, bitmesini bekleyin.");
    return -1;
  }
  if (!g_sb_open_dom[0] || g_sb_unb_count <= 0) {
    sbui_status_set("Sag listede siteden IP isaretleyin.");
    return -1;
  }
  SbUiOp *ops = (SbUiOp *)malloc((size_t)g_sb_unb_count * sizeof(SbUiOp));
  if (!ops) {
    sbui_status_set("Bellek yetersiz.");
    return -1;
  }
  for (int i = 0; i < g_sb_unb_count; i++) {
    strncpy(ops[i].ip, g_sb_unb_ips[i], SB_IP_LEN - 1);
    ops[i].ip[SB_IP_LEN - 1] = '\0';
    strncpy(ops[i].domain, g_sb_open_dom, SB_DOMAIN_LEN - 1);
    ops[i].domain[SB_DOMAIN_LEN - 1] = '\0';
  }
  int n = g_sb_unb_count;
  if (sbui_job_launch(ops, n, 1, g_sb_mode) == 0) g_sb_unb_count = 0;
  return 0;
}

static void sbui_remove_one(const char *ip, const char *domain) {
  if (g_sb_job.thread_live) {
    sbui_status_set("Islem suruyor, bitmesini bekleyin.");
    return;
  }
  int idx = site_block_find_rule(ip, domain);
  if (idx < 0) {
    sbui_status_set("Kural bulunamadi.");
    return;
  }
  if (site_block_remove_rule(idx) == 0)
    sbui_statusf("%s -> %s kaldirildi.", domain, ip);
  else
    sbui_status_set("Kural kaldirilamadi.");
}

/* ---- Cizim yardimcilari ---- */
static int sbui_check(Rectangle r, int on, Color col) {
  int hov = CheckCollisionPointRec(GetMousePosition(), r);
  DrawRectangleRounded(r, 0.22f, 3, on ? ui_alpha(col, 55) : COLOR_SURFACE);
  DrawRectangleRoundedLinesEx(r, 0.22f, 3, 1.0f,
                              ui_alpha(col, on ? 230 : (hov ? 150 : 80)));
  if (on) {
    DrawRectangleRounded((Rectangle){r.x + 3, r.y + 3, r.width - 6,
                                     r.height - 6}, 0.18f, 2, col);
    DrawLineEx((Vector2){r.x + 4, r.y + r.height * 0.55f},
               (Vector2){r.x + r.width * 0.45f, r.y + r.height - 4},
               1.5f, COLOR_BG);
    DrawLineEx((Vector2){r.x + r.width * 0.45f, r.y + r.height - 4},
               (Vector2){r.x + r.width - 3, r.y + 4}, 1.5f, COLOR_BG);
  }
  return hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
}

static int sbui_action_button(Rectangle r, const char *label, Color col, int enabled) {
  int hov = CheckCollisionPointRec(GetMousePosition(), r) && enabled;
  DrawRectangleRounded(r, 0.28f, 6,
                       ui_alpha(col, enabled ? (hov ? 95 : 42) : 10));
  DrawRectangleRoundedLinesEx(r, 0.28f, 6, 1.0f,
                              ui_alpha(col, enabled ? (hov ? 230 : 170) : 45));
  Color tc = enabled ? (hov ? COLOR_TEXT : COLOR_TEXT_SEC)
                     : ui_alpha(COLOR_TEXT_DIM, 140);
  int tw = ui_text_w(label, 12);
  DrawTextC(label, (int)(r.x + (r.width - tw) / 2),
            (int)(r.y + (r.height - 12) / 2), 12, tc);
  return enabled && hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
}

static int sbui_mini_button(Rectangle r, const char *label, Color col, int enabled) {
  int hov = CheckCollisionPointRec(GetMousePosition(), r) && enabled;
  DrawRectangleRounded(r, 0.3f, 4,
                       ui_alpha(col, enabled ? (hov ? 90 : 38) : 8));
  DrawRectangleRoundedLinesEx(r, 0.3f, 4, 1.0f,
                              ui_alpha(col, enabled ? (hov ? 220 : 140) : 35));
  int tw = ui_text_w(label, 8);
  DrawTextC(label, (int)(r.x + (r.width - tw) / 2),
            (int)(r.y + (r.height - 8) / 2), 8,
            enabled ? (hov ? COLOR_TEXT : COLOR_TEXT_SEC)
                    : ui_alpha(COLOR_TEXT_DIM, 130));
  return enabled && hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
}

static int sbui_seg_button(Rectangle r, const char *label, int active, Color col) {
  int hov = CheckCollisionPointRec(GetMousePosition(), r);
  DrawRectangleRounded(r, 0.3f, 5,
                       active ? ui_alpha(col, 45)
                              : (hov ? COLOR_PANEL_HOVER : COLOR_SURFACE2));
  DrawRectangleRoundedLinesEx(r, 0.3f, 5, 1.0f,
                              active ? col : ui_alpha(COLOR_BORDER, 140));
  int tw = ui_text_w(label, 10);
  DrawTextC(label, (int)(r.x + (r.width - tw) / 2),
            (int)(r.y + (r.height - 10) / 2), 10,
            active ? col : COLOR_TEXT_SEC);
  return hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
}

static void sbui_draw_clipped(const char *text, int x, int y, int maxw,
                              int size, Color color) {
  if (!text || maxw <= 0) return;
  if (ui_text_w(text, size) <= maxw) {
    DrawTextC(text, x, y, size, color);
    return;
  }
  char b[SB_DOMAIN_LEN];
  strncpy(b, text, sizeof(b) - 1);
  b[sizeof(b) - 1] = '\0';
  while (b[0] && ui_text_w(b, size) + ui_text_w("...", size) > maxw) {
    int n = (int)strlen(b);
    if (n <= 1) break;
    b[n - 1] = '\0';
  }
  char out[SB_DOMAIN_LEN + 4];
  snprintf(out, sizeof(out), "%s...", b);
  DrawTextC(out, x, y, size, color);
}

static void sbui_progress_bar(Rectangle r, float pct, Color col) {
  if (pct < 0) pct = 0;
  if (pct > 1) pct = 1;
  DrawRectangleRounded(r, 0.5f, 4, COLOR_SURFACE2);
  if (pct > 0.001f)
    DrawRectangleRounded((Rectangle){r.x, r.y, r.width * pct, r.height},
                         0.5f, 4, col);
  DrawRectangleRoundedLinesEx(r, 0.5f, 4, 1.0f, ui_alpha(col, 110));
}

static void sbui_chevron(float cx, float cy, int open, Color c) {
  if (open)
    DrawTriangle((Vector2){cx, cy}, (Vector2){cx + 9, cy},
                 (Vector2){cx + 4.5f, cy + 7}, c);
  else
    DrawTriangle((Vector2){cx, cy}, (Vector2){cx, cy + 9},
                 (Vector2){cx + 7, cy + 4.5f}, c);
}

/* ------------------------------------------------------------------
 *  SOL LISTE — IP'ler (kutu = sec, satir = o IP'nin siteleri)
 * ------------------------------------------------------------------ */
static int sbui_ip_list_h(void) {
  int h = 0;
  for (int i = 0; i < g_mon_count; i++) {
    const char *ip = g_mon_ips[i];
    if (!sbui_ci_contains(ip, g_sb_ip_filter)) continue;
    h += 32;
    if (strcmp(g_sb_open_ip, ip) == 0) {
      int c = sbui_ip_site_count(ip);
      h += (c > 0 ? c : 1) * 26 + 8;
    }
  }
  return h + 8;
}

static void sbui_draw_ip_list(int x, int y, int w, int h) {
  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                   COLOR_PANEL, ui_alpha(COLOR_BORDER, 150));
  draw_panel_title(x + 12, y + 10, "IP LISTESI", 12, COLOR_CYAN);

  char b[64];
  snprintf(b, sizeof(b), "%d secili", sbui_sel_count_cur());
  DrawTextC(b, x + w - ui_text_w(b, 9) - 12, y + 12, 9,
            sbui_sel_count_cur() ? COLOR_CYAN : COLOR_TEXT_DIM);

  int mclick = IsMouseButtonPressed(MOUSE_BUTTON_LEFT);

  Rectangle sr = {(float)(x + 12), (float)(y + 32), (float)(w - 24), 24};
  int shov = CheckCollisionPointRec(GetMousePosition(), sr);
  if (mclick && shov) {
    g_sb_ip_filter_active = 1;
    g_sb_domain_active = 0;
    g_sb_dom_filter_active = 0;
    g_sb_vis_filter_active = 0;
    g_sb_sinkhole_active = 0;
  } else if (mclick && !shov) {
    g_sb_ip_filter_active = 0;
  }
  GuiTextBox(sr, g_sb_ip_filter, (int)sizeof(g_sb_ip_filter),
             g_sb_ip_filter_active != 0);
  if (!g_sb_ip_filter[0] && !g_sb_ip_filter_active)
    DrawTextC("IP ara...", (int)sr.x + 8, (int)sr.y + 7, 9,
              ui_alpha(COLOR_TEXT_DIM, 160));

  int half = (w - 24 - 6) / 2;
  if (sbui_mini_button((Rectangle){x + 12, (float)(y + 62), (float)half, 20},
                       "TUMUNU SEC", COLOR_CYAN, g_mon_count > 0)) {
    g_sb_sel_count = 0;
    for (int i = 0; i < g_mon_count; i++) sbui_sel_add(g_mon_ips[i]);
    sbui_statusf("%d IP secildi.", sbui_sel_count_cur());
  }
  if (sbui_mini_button((Rectangle){x + 18 + half, (float)(y + 62),
                                   (float)half, 20}, "SECIMI TEMIZLE",
                       COLOR_TEXT_DIM, g_sb_sel_count > 0)) {
    g_sb_sel_count = 0;
    sbui_status_set("Secim temizlendi.");
  }

  int list_top = y + 90;
  int list_h = h - (list_top - y) - 10;
  if (list_h < 40) list_h = 40;
  Rectangle area = {(float)(x + 8), (float)list_top, (float)(w - 16),
                    (float)list_h};
  int content_h = sbui_ip_list_h();
  float max_scroll = (float)content_h - list_h;
  if (max_scroll < 0) max_scroll = 0;
  if (CheckCollisionPointRec(GetMousePosition(), area)) {
    g_sb_scroll_ips -= GetMouseWheelMove() * 26.0f;
    if (g_sb_scroll_ips < 0) g_sb_scroll_ips = 0;
    if (g_sb_scroll_ips > max_scroll) g_sb_scroll_ips = max_scroll;
  }

  BeginScissorModeScaled((int)area.x, (int)area.y, (int)area.width,
                         (int)area.height);
  int yy = list_top - (int)g_sb_scroll_ips;

  if (g_mon_count == 0) {
    DrawTextC("Izleme listesi bos.", (int)area.x + 10, yy + 8, 10,
              COLOR_TEXT_DIM);
    DrawTextC("Kontrol Paneli > TUMUNU EKLE ile doldurun.",
              (int)area.x + 10, yy + 26, 9, ui_alpha(COLOR_TEXT_DIM, 170));
  }

  for (int i = 0; i < g_mon_count; i++) {
    const char *ip = g_mon_ips[i];
    if (!sbui_ci_contains(ip, g_sb_ip_filter)) continue;

    Rectangle row = {(float)(x + 10), (float)yy, (float)(w - 20), 30};
    int hov = CheckCollisionPointRec(GetMousePosition(), row);
    int sel = sbui_sel_has(ip);
    int open = (strcmp(g_sb_open_ip, ip) == 0);
    if (open) DrawRectangleRounded(row, 0.1f, 3, COLOR_SURFACE);
    else if (hov) DrawRectangleRounded(row, 0.1f, 3, COLOR_PANEL_HOVER);

    Rectangle cb = {row.x + 8, row.y + 7, 16, 16};
    int over_cb = CheckCollisionPointRec(GetMousePosition(), cb);
    if (sbui_check(cb, sel, COLOR_CYAN)) {
      if (sel) sbui_sel_del(ip);
      else sbui_sel_add(ip);
    } else if (hov && mclick && !over_cb) {
      if (open) g_sb_open_ip[0] = '\0';
      else {
        strncpy(g_sb_open_ip, ip, MAX_IP_LEN - 1);
        g_sb_open_ip[MAX_IP_LEN - 1] = '\0';
      }
    }

    DrawTextC(ip, (int)row.x + 34, (int)row.y + 10, 11,
              sel ? COLOR_TEXT : COLOR_TEXT_SEC);

    int cnt = sbui_ip_site_count(ip);
    if (cnt > 0) {
      snprintf(b, sizeof(b), "%d site", cnt);
      DrawTextC(b, x + w - 42 - ui_text_w(b, 8), yy + 11, 8, COLOR_RED);
    }
    sbui_chevron((float)(x + w - 26), (float)(yy + 11), open, COLOR_TEXT_DIM);
    yy += 32;

    if (!open) continue;

    int c = sbui_ip_site_count(ip);
    if (c == 0) {
      DrawTextC("Bu IP'de karartma yok.", (int)row.x + 34, yy + 5, 9,
                COLOR_TEXT_DIM);
      yy += 26;
    } else {
      for (int k = 0; k < g_sb_snap_n; k++) {
        SiteBlockRule r = g_sb_rules_snap[k];
        if (strcmp(r.ip, ip) != 0) continue;
        Rectangle sr2 = {(float)(x + 16), (float)yy, (float)(w - 30), 24};
        int h2 = CheckCollisionPointRec(GetMousePosition(), sr2);
        if (h2) DrawRectangleRounded(sr2, 0.1f, 3, ui_alpha(COLOR_PANEL_HOVER, 160));
        DrawRectangle((int)sr2.x, (int)sr2.y + 3, 2, 18, COLOR_RED);
        sbui_draw_clipped(r.domain, (int)sr2.x + 12, (int)sr2.y + 7, w - 130,
                          10, COLOR_TEXT);
        if (sbui_mini_button((Rectangle){x + w - 84, (float)(yy + 4), 66, 17},
                             "Kaldir", COLOR_RED, !g_sb_job.thread_live))
          sbui_remove_one(r.ip, r.domain);
        yy += 26;
      }
    }
    yy += 8;
  }
  EndScissorMode();
  draw_custom_scrollbar((float)(x + w - 10), (float)list_top, 7.0f,
                        (float)list_h, (float)content_h, &g_sb_scroll_ips);
}

/* ------------------------------------------------------------------
 *  SAG LISTE — Siteler (satir = o sitede banli IP'ler)
 * ------------------------------------------------------------------ */
static int sbui_dom_list_h(int ndom) {
  int h = 0;
  for (int i = 0; i < ndom; i++) {
    const char *d = g_sb_dom_list[i];
    if (!sbui_ci_contains(d, g_sb_dom_filter)) continue;
    h += 32;
    if (strcmp(g_sb_open_dom, d) == 0) {
      int c = sbui_dom_ip_count(d);
      h += (c > 0 ? c : 1) * 26 + 36;
    }
  }
  return h + 8;
}

static void sbui_draw_dom_list(int x, int y, int w, int h) {
  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                   COLOR_PANEL, ui_alpha(COLOR_BORDER, 150));
  draw_panel_title(x + 12, y + 10, "SITE LISTESI", 12, COLOR_RED);
  {
    const char *hint = "satira tikla: o sitede banli IP'ler";
    DrawTextC(hint, x + w - ui_text_w(hint, 8) - 12, y + 12, 8,
              ui_alpha(COLOR_TEXT_DIM, 190));
  }

  int mclick = IsMouseButtonPressed(MOUSE_BUTTON_LEFT);

  Rectangle sr = {(float)(x + 12), (float)(y + 32), (float)(w - 24), 24};
  int shov = CheckCollisionPointRec(GetMousePosition(), sr);
  if (mclick && shov) {
    g_sb_dom_filter_active = 1;
    g_sb_domain_active = 0;
    g_sb_ip_filter_active = 0;
    g_sb_vis_filter_active = 0;
    g_sb_sinkhole_active = 0;
  } else if (mclick && !shov) {
    g_sb_dom_filter_active = 0;
  }
  GuiTextBox(sr, g_sb_dom_filter, (int)sizeof(g_sb_dom_filter),
             g_sb_dom_filter_active != 0);
  if (!g_sb_dom_filter[0] && !g_sb_dom_filter_active)
    DrawTextC("site ara...", (int)sr.x + 8, (int)sr.y + 7, 9,
              ui_alpha(COLOR_TEXT_DIM, 160));

  int ndom = sbui_dom_list_build();

  int list_top = y + 62;
  int list_h = h - (list_top - y) - 10;
  if (list_h < 40) list_h = 40;
  Rectangle area = {(float)(x + 8), (float)list_top, (float)(w - 16),
                    (float)list_h};
  int content_h = sbui_dom_list_h(ndom);
  float max_scroll = (float)content_h - list_h;
  if (max_scroll < 0) max_scroll = 0;
  if (CheckCollisionPointRec(GetMousePosition(), area)) {
    g_sb_scroll_doms -= GetMouseWheelMove() * 26.0f;
    if (g_sb_scroll_doms < 0) g_sb_scroll_doms = 0;
    if (g_sb_scroll_doms > max_scroll) g_sb_scroll_doms = max_scroll;
  }

  BeginScissorModeScaled((int)area.x, (int)area.y, (int)area.width,
                         (int)area.height);
  int yy = list_top - (int)g_sb_scroll_doms;

  if (ndom == 0) {
    DrawTextC("Henuz ban yok. Soldan IP isaretleyip asagidan site yazin.",
              (int)area.x + 10, yy + 8, 10, COLOR_TEXT_DIM);
  }

  char b[64];
  for (int i = 0; i < ndom; i++) {
    const char *d = g_sb_dom_list[i];
    if (!sbui_ci_contains(d, g_sb_dom_filter)) continue;
    int open = (strcmp(g_sb_open_dom, d) == 0);

    Rectangle row = {(float)(x + 10), (float)yy, (float)(w - 20), 30};
    int hov = CheckCollisionPointRec(GetMousePosition(), row);
    if (open) DrawRectangleRounded(row, 0.1f, 3, COLOR_SURFACE);
    else if (hov) DrawRectangleRounded(row, 0.1f, 3, COLOR_PANEL_HOVER);

    if (!open) sbui_chevron((float)(row.x + 10), (float)(yy + 11), 0,
                            COLOR_TEXT_DIM);
    else sbui_chevron((float)(row.x + 10), (float)(yy + 11), 1, COLOR_RED);

    sbui_draw_clipped(d, (int)row.x + 26, (int)yy + 10, w - 150, 11,
                      open ? COLOR_RED : COLOR_TEXT);

    int cnt = sbui_dom_ip_count(d);
    snprintf(b, sizeof(b), "%d IP", cnt);
    DrawTextC(b, x + w - 24 - ui_text_w(b, 9) - 14, yy + 10, 9, COLOR_TEXT_DIM);

    if (hov && mclick) {
      if (open) g_sb_open_dom[0] = '\0';
      else {
        strncpy(g_sb_open_dom, d, SB_DOMAIN_LEN - 1);
        g_sb_open_dom[SB_DOMAIN_LEN - 1] = '\0';
        g_sb_unb_count = 0;
      }
    }
    yy += 32;

    if (!open) continue;

    const char *joker_ip = NULL;
    for (int k = 0; k < g_sb_snap_n; k++) {
      SiteBlockRule r = g_sb_rules_snap[k];
      if (strcmp(r.domain, d) != 0) continue;

      if (strcmp(r.ip, "*") == 0) {
        joker_ip = "*";
        continue;
      }
      Rectangle sr2 = {(float)(x + 20), (float)yy, (float)(w - 34), 24};
      int h2 = CheckCollisionPointRec(GetMousePosition(), sr2);
      if (h2) DrawRectangleRounded(sr2, 0.1f, 3, ui_alpha(COLOR_PANEL_HOVER, 160));
      Rectangle cb = {sr2.x + 6, sr2.y + 4, 16, 16};
      int on = sbui_unb_has(r.ip);
      if (sbui_check(cb, on, COLOR_AMBER)) sbui_unb_toggle(r.ip);
      else if (h2 && mclick &&
               !CheckCollisionPointRec(GetMousePosition(), cb))
        sbui_unb_toggle(r.ip);
      DrawTextC(r.ip, (int)sr2.x + 30, (int)sr2.y + 7, 10, COLOR_TEXT);
      if (sbui_in_monitor(r.ip))
        DrawTextC("izleniyor", (int)(sr2.x + sr2.width - 60),
                  (int)sr2.y + 8, 8, ui_alpha(COLOR_GREEN, 150));
      yy += 26;
    }

    if (joker_ip) {
      DrawTextC("Tum ag (joker) kurali - tek tek kaldirilamaz.",
                (int)row.x + 26, yy + 5, 9, COLOR_TEXT_DIM);
      yy += 26;
    }

    Rectangle br = {(float)(x + 20), (float)(yy + 4), (float)(w - 36), 26};
    char lbl[96];
    snprintf(lbl, sizeof(lbl), "SECILI %d IP'NIN BANINI KALDIR", g_sb_unb_count);
    if (sbui_action_button(br, lbl, COLOR_AMBER,
                           !g_sb_job.thread_live && g_sb_unb_count > 0))
      sbui_do_unban();
    yy += 36;
  }
  EndScissorMode();
  draw_custom_scrollbar((float)(x + w - 10), (float)list_top, 7.0f,
                        (float)list_h, (float)content_h, &g_sb_scroll_doms);
}

/* ------------------------------------------------------------------
 *  Karartma ekrani = iki liste + alt islem cubugu
 * ------------------------------------------------------------------ */
static void sbui_draw_main(int x, int y, int w, int h) {
  int mclick = IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
  sbui_snap_rules();

  int set_h = 34;
  int bar_h = 84;
  int list_y = y + set_h + 8;
  int list_h = h - set_h - 8 - bar_h - 8;
  if (list_h < 220) {
    list_h = h - set_h - 8;
    bar_h = 0;
  }

  /* --- Ayar seridi --- */
  DrawTextC("Mod:", x + 4, y + 11, 10, COLOR_TEXT_SEC);
  int modes[3] = {SB_MODE_SINKHOLE, SB_MODE_RST, SB_MODE_BOTH};
  const char *mlab[3] = {"DNS", "RST", "Ikisi"};
  for (int m = 0; m < 3; m++) {
    Rectangle r = {(float)(x + 42 + m * 62), (float)y, 58, 24};
    int act = (g_sb_mode == modes[m]);
    int hov = CheckCollisionPointRec(GetMousePosition(), r);
    DrawRectangleRounded(r, 0.3f, 4,
                         act ? ui_alpha(COLOR_RED, 45)
                             : (hov ? COLOR_PANEL_HOVER : COLOR_SURFACE2));
    if (act) DrawRectangleRoundedLinesEx(r, 0.3f, 4, 1.0f, COLOR_RED);
    int tw = ui_text_w(mlab[m], 9);
    DrawTextC(mlab[m], (int)(r.x + (r.width - tw) / 2), (int)r.y + 8, 9,
              act ? COLOR_RED : COLOR_TEXT_SEC);
    if (hov && mclick) g_sb_mode = modes[m];
  }

  DrawTextC("Sinkhole:", x + 246, y + 11, 10, COLOR_TEXT_SEC);
  Rectangle sbox = {(float)(x + 308), (float)y, 140, 24};
  int shov = CheckCollisionPointRec(GetMousePosition(), sbox);
  if (mclick && shov) {
    g_sb_sinkhole_active = 1;
    g_sb_domain_active = 0;
    g_sb_ip_filter_active = 0;
    g_sb_dom_filter_active = 0;
    g_sb_vis_filter_active = 0;
  } else if (mclick && !shov) {
    g_sb_sinkhole_active = 0;
  }
  if (GuiTextBox(sbox, g_sb_sinkhole, (int)sizeof(g_sb_sinkhole),
                 g_sb_sinkhole_active != 0))
    site_block_set_sinkhole_ip(g_sb_sinkhole);

  /* --- Iki liste --- */
  int lw = (w - 8) * 44 / 100;
  if (lw < 380) lw = 380;
  if (lw > w - 320) lw = w - 320;
  sbui_draw_ip_list(x, list_y, lw, list_h);
  sbui_draw_dom_list(x + lw + 8, list_y, w - lw - 8, list_h);

  if (bar_h <= 0) return;

  /* --- Alt islem cubugu --- */
  int by = y + h - bar_h;
  DrawRoundedPanel((Rectangle){(float)x, (float)by, (float)w, (float)bar_h},
                   COLOR_PANEL, ui_alpha(COLOR_BORDER, 150));

  int nsel = sbui_sel_count_cur();
  char b[160];
  snprintf(b, sizeof(b), "Secili %d IP", nsel);
  DrawTextC(b, x + 16, by + 18, 14,
            nsel > 0 ? COLOR_CYAN : COLOR_TEXT_DIM);
  DrawTextC(nsel > 0 ? "asagidaki siteye ban uygulanir"
                     : "soldaki listeden IP isaretleyin",
            x + 16, by + 42, 9, COLOR_TEXT_DIM);

  int bx = x + 214;
  int bin_w = 400;
  if (bin_w > w - 214 - 176 - 60) bin_w = w - 214 - 176 - 60;
  if (bin_w < 140) bin_w = 140;
  DrawTextC("Site:", bx, by + 12, 10, COLOR_TEXT_SEC);
  Rectangle in = {(float)bx, (float)(by + 28), (float)bin_w, 30};
  int ihov = CheckCollisionPointRec(GetMousePosition(), in);
  if (mclick && ihov) {
    g_sb_domain_active = 1;
    g_sb_ip_filter_active = 0;
    g_sb_dom_filter_active = 0;
    g_sb_vis_filter_active = 0;
    g_sb_sinkhole_active = 0;
  } else if (mclick && !ihov) {
    g_sb_domain_active = 0;
  }
  int entered = GuiTextBox(in, g_sb_domain, (int)sizeof(g_sb_domain),
                           g_sb_domain_active != 0);
  if (!g_sb_domain[0] && !g_sb_domain_active)
    DrawTextC("ornek: instagram.com", (int)in.x + 9, (int)in.y + 10, 9,
              ui_alpha(COLOR_TEXT_DIM, 150));

  Rectangle bb = {(float)(bx + bin_w + 10), (float)(by + 28), 160, 30};
  if (sbui_action_button(bb, "BANLA", COLOR_RED,
                         !g_sb_job.thread_live && nsel > 0 && g_sb_domain[0]))
    sbui_do_ban();
  if (entered && g_sb_domain[0] && nsel > 0) sbui_do_ban();

  if (g_sb_job.thread_live) {
    int processed = g_sb_job.processed;
    int total = g_sb_job.total;
    float pct = total > 0 ? (float)processed / (float)total : 0;
    char cur[sizeof(g_sb_job.current)];
    pthread_mutex_lock(&g_sb_job.lock);
    snprintf(cur, sizeof(cur), "%s", g_sb_job.current);
    pthread_mutex_unlock(&g_sb_job.lock);
    int sx = (int)(bb.x + bb.width + 16);
    int sw2 = x + w - 16 - sx;
    if (sw2 > 60) {
      snprintf(b, sizeof(b), "%d / %d", processed, total);
      DrawTextC(b, sx, by + 14, 10, COLOR_TEXT);
      if (sbui_mini_button((Rectangle){x + w - 96, by + 10, 80, 18}, "IPTAL",
                           COLOR_RED, 1))
        g_sb_job.cancel = 1;
      sbui_progress_bar((Rectangle){(float)sx, (float)(by + 34),
                                    (float)(sw2 > 420 ? 420 : sw2), 8},
                        pct, COLOR_RED);
      sbui_draw_clipped(cur, sx, by + 48, sw2 - 90, 8, COLOR_TEXT_DIM);
    }
  } else if (g_sb_status[0]) {
    int sx = (int)(bb.x + bb.width + 16);
    int sw2 = x + w - 16 - sx;
    if (sw2 > 60)
      sbui_draw_clipped(g_sb_status, sx, by + 12, sw2, 9,
                        (GetTime() - g_sb_status_ts < 8.0) ? COLOR_TEXT_SEC
                                                           : COLOR_TEXT_DIM);
  }
}

/* ------------------------------------------------------------------
 *  Ziyaretler
 * ------------------------------------------------------------------ */
static void sbui_draw_visits(int x, int y, int w, int h) {
  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                   COLOR_PANEL, ui_alpha(COLOR_BORDER, 150));
  draw_panel_title(x + 12, y + 10, "ZIYARET EDILEN SITELER", 12, COLOR_GREEN);

  if (g_sb_vis_sel > g_mon_count) g_sb_vis_sel = 0;
  int mclick = IsMouseButtonPressed(MOUSE_BUTTON_LEFT);

  if (sbui_mini_button((Rectangle){x + w - 66, y + 9, 54, 18}, "Temizle",
                       COLOR_TEXT_DIM, 1)) {
    site_block_clear_observations();
    sbui_status_set("Gozlem listesi temizlendi.");
  }

  SiteBlockObs obs[SB_OBS_MAX];
  int n = site_block_observations(obs, SB_OBS_MAX);

  const char *cur = (g_sb_vis_sel == 0) ? "Tum IP'ler"
                                        : g_mon_ips[g_sb_vis_sel - 1];
  Rectangle db = {(float)(x + 12), (float)(y + 32), 210, 24};
  int dh = CheckCollisionPointRec(GetMousePosition(), db);
  DrawRectangleRounded(db, 0.25f, 4, dh ? COLOR_PANEL_HOVER : COLOR_SURFACE);
  DrawRectangleRoundedLinesEx(db, 0.25f, 4, 1.0f,
                              ui_alpha(COLOR_BORDER, 150));
  sbui_draw_clipped(cur, (int)db.x + 9, (int)db.y + 8, (int)db.width - 30, 9,
                    COLOR_TEXT);
  DrawTriangle((Vector2){db.x + db.width - 16, db.y + 10},
               (Vector2){db.x + db.width - 8, db.y + 10},
               (Vector2){db.x + db.width - 12, db.y + 15}, COLOR_TEXT_SEC);
  if (dh && mclick) {
    g_sb_vis_open = !g_sb_vis_open;
    g_sb_domain_active = 0;
    g_sb_ip_filter_active = 0;
    g_sb_dom_filter_active = 0;
  }

  int sw = 260;
  Rectangle sr = {(float)(x + w - sw - 12), (float)(y + 32), (float)sw, 24};
  int shov = CheckCollisionPointRec(GetMousePosition(), sr);
  if (mclick && shov) {
    g_sb_vis_filter_active = 1;
    g_sb_domain_active = 0;
    g_sb_ip_filter_active = 0;
    g_sb_dom_filter_active = 0;
  } else if (mclick && !shov) {
    g_sb_vis_filter_active = 0;
  }
  GuiTextBox(sr, g_sb_vis_filter, (int)sizeof(g_sb_vis_filter),
             g_sb_vis_filter_active != 0);
  if (!g_sb_vis_filter[0] && !g_sb_vis_filter_active)
    DrawTextC("site veya IP ara...", (int)sr.x + 8, (int)sr.y + 7, 9,
              ui_alpha(COLOR_TEXT_DIM, 160));

  /* Acilir listenin kapladigi alan: altindaki satirlar hover ALMAZ */
  Rectangle dd = {0, 0, 0, 0};
  if (g_sb_vis_open) {
    int items = g_mon_count + 1;
    int fullh = items * 22;
    int listh = fullh < 240 ? fullh : 240;
    dd = (Rectangle){db.x, db.y + db.height + 3, 240.0f, (float)listh + 8};
    if (dd.x + dd.width > x + w - 8) dd.x = (float)(x + w - 8 - dd.width);
  }
  int over_dd = g_sb_vis_open &&
                CheckCollisionPointRec(GetMousePosition(), dd);

  int vis = 0;
  for (int i = 0; i < n; i++) {
    if (g_sb_vis_sel > 0 && strcmp(obs[i].ip, g_mon_ips[g_sb_vis_sel - 1]) != 0)
      continue;
    if (g_sb_vis_filter[0] && !sbui_ci_contains(obs[i].domain, g_sb_vis_filter) &&
        !sbui_ci_contains(obs[i].ip, g_sb_vis_filter))
      continue;
    vis++;
  }

  int list_top = y + 64;
  int list_h = h - (list_top - y) - 10;
  if (list_h < 40) list_h = 40;
  Rectangle area = {(float)(x + 6), (float)list_top, (float)(w - 12),
                    (float)list_h};
  float content_h = (float)vis * 22.0f;
  float max_scroll = content_h - list_h;
  if (max_scroll < 0) max_scroll = 0;
  if (CheckCollisionPointRec(GetMousePosition(), area) && !over_dd) {
    g_sb_scroll_vis -= GetMouseWheelMove() * 22.0f;
    if (g_sb_scroll_vis < 0) g_sb_scroll_vis = 0;
    if (g_sb_scroll_vis > max_scroll) g_sb_scroll_vis = max_scroll;
  }

  BeginScissorModeScaled((int)area.x, (int)area.y, (int)area.width,
                         (int)area.height);
  if (vis == 0) {
    DrawTextC(n == 0
                  ? "Gozlem yok. Kontrol Paneli'nden trafik izlemeyi baslatip cihazlari gezin."
                  : "Bu filtreyle eslesen ziyaret yok.",
              (int)area.x + 12, (int)area.y + 12, 10, COLOR_TEXT_DIM);
  }
  int yy = list_top - (int)g_sb_scroll_vis;
  char b[96];
  for (int i = 0; i < n; i++) {
    if (g_sb_vis_sel > 0 && strcmp(obs[i].ip, g_mon_ips[g_sb_vis_sel - 1]) != 0)
      continue;
    if (g_sb_vis_filter[0] && !sbui_ci_contains(obs[i].domain, g_sb_vis_filter) &&
        !sbui_ci_contains(obs[i].ip, g_sb_vis_filter))
      continue;
    if (yy + 21 >= list_top && yy <= list_top + list_h) {
      Rectangle row = {(float)(x + 10), (float)yy, (float)(w - 20), 21};
      int hov = !over_dd && CheckCollisionPointRec(GetMousePosition(), row);
      if (hov)
        DrawRectangleRounded(row, 0.12f, 3, ui_alpha(COLOR_PANEL_HOVER, 170));
      DrawTextC(obs[i].ip, (int)row.x + 8, (int)row.y + 6, 9, COLOR_TEXT_SEC);
      int domw = w - 420;
      if (domw < 60) domw = 60;
      sbui_draw_clipped(obs[i].domain, (int)row.x + 130, (int)row.y + 6, domw,
                        10, obs[i].blocked ? COLOR_RED : COLOR_TEXT);
      snprintf(b, sizeof(b), "x%lu", obs[i].count);
      DrawTextC(b, x + w - 250, yy + 6, 8, COLOR_TEXT_DIM);
      if (obs[i].blocked)
        DrawTextC("BLOK", x + w - 200, yy + 6, 8, COLOR_RED);

      Rectangle bb = {(float)(x + w - 130), (float)(yy + 3), 96, 16};
      int blocked = obs[i].blocked;
      if (!over_dd &&
          sbui_mini_button(bb, blocked ? "ENGELI AC" : "BLOKLA",
                           blocked ? COLOR_AMBER : COLOR_RED,
                           !g_sb_job.thread_live)) {
        if (blocked) {
          site_block_unblock_observed(obs[i].ip, obs[i].domain);
          sbui_statusf("%s -> %s acildi.", obs[i].domain, obs[i].ip);
        } else {
          site_block_block_observed(obs[i].ip, obs[i].domain, g_sb_mode);
          sbui_statusf("%s -> %s bloklandi.", obs[i].domain, obs[i].ip);
        }
      }
    }
    yy += 22;
  }
  EndScissorMode();
  draw_custom_scrollbar((float)(x + w - 9), (float)list_top, 7.0f,
                        (float)list_h, content_h, &g_sb_scroll_vis);

  if (g_sb_status[0])
    sbui_draw_clipped(g_sb_status, x + 12, y + h - 18, w - 24, 9,
                      (GetTime() - g_sb_status_ts < 8.0) ? COLOR_TEXT_SEC
                                                         : COLOR_TEXT_DIM);

  /* IP secim listesi en ustte */
  if (g_sb_vis_open) {
    int items = g_mon_count + 1;
    int fullh = items * 22;
    float dmax = (float)fullh - (dd.height - 8);
    if (dmax < 0) dmax = 0;
    if (CheckCollisionPointRec(GetMousePosition(), dd)) {
      g_sb_vis_dd_scroll -= GetMouseWheelMove() * 22.0f;
      if (g_sb_vis_dd_scroll < 0) g_sb_vis_dd_scroll = 0;
      if (g_sb_vis_dd_scroll > dmax) g_sb_vis_dd_scroll = dmax;
    }
    DrawRectangleRounded(dd, 0.05f, 4, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(dd, 0.05f, 4, 1.0f,
                                ui_alpha(COLOR_ACCENT, 130));
    BeginScissorModeScaled((int)dd.x + 1, (int)dd.y + 1, (int)dd.width - 2,
                           (int)dd.height - 2);
    int ry = (int)dd.y + 4 - (int)g_sb_vis_dd_scroll;
    for (int i = 0; i < items; i++) {
      const char *lbl = (i == 0) ? "Tum IP'ler" : g_mon_ips[i - 1];
      Rectangle ir = {(float)(dd.x + 2), (float)ry, (float)(dd.width - 4), 22};
      int ih = CheckCollisionPointRec(GetMousePosition(), ir);
      if (i == g_sb_vis_sel)
        DrawRectangleRounded(ir, 0.1f, 3, ui_alpha(COLOR_GREEN, 28));
      else if (ih)
        DrawRectangleRounded(ir, 0.1f, 3, COLOR_PANEL_HOVER);
      DrawTextC(lbl, (int)ir.x + 8, (int)ir.y + 6, 9,
                i == g_sb_vis_sel ? COLOR_GREEN : COLOR_TEXT);
      if (ih && mclick) {
        g_sb_vis_sel = i;
        g_sb_vis_open = 0;
        g_sb_scroll_vis = 0;
      }
      ry += 22;
    }
    EndScissorMode();
    if (dmax > 0)
      draw_custom_scrollbar((float)(dd.x + dd.width - 8), dd.y + 4, 6.0f,
                            dd.height - 8, (float)fullh, &g_sb_vis_dd_scroll);

    if (mclick && !CheckCollisionPointRec(GetMousePosition(), dd) &&
        !CheckCollisionPointRec(GetMousePosition(), db))
      g_sb_vis_open = 0;
  }
}

/* ------------------------------------------------------------------ */
void draw_panel_site_block(int W, int H) {
  sbui_job_reap();
  sbui_prune_sel();

  int y0 = 86;
  const char *labels[2] = {"KARARTMA", "ZIYARETLER"};
  Color cols[2] = {COLOR_RED, COLOR_GREEN};
  int tw = 200;
  for (int i = 0; i < 2; i++) {
    Rectangle r = {(float)(16 + i * (tw + 6)), (float)y0, (float)tw, 26};
    if (sbui_seg_button(r, labels[i], g_sb_subtab == i, cols[i])) {
      g_sb_subtab = i;
      g_sb_vis_open = 0;
    }
  }

  int en = site_block_is_enabled();
  char b[96];
  snprintf(b, sizeof(b), "%d kural", site_block_rule_count());
  DrawTextC(b, W - 200, y0 + 8, 9, COLOR_TEXT_SEC);
  draw_led((float)(W - 128), (float)(y0 + 13), 3.0f,
           en ? COLOR_GREEN : COLOR_RED, en);
  DrawTextC(en ? "ACIK" : "KAPALI", W - 120, y0 + 8, 9,
            en ? COLOR_GREEN : COLOR_TEXT_DIM);
  if (sbui_mini_button((Rectangle){(float)(W - 66), (float)(y0 + 4), 50, 18},
                       en ? "Kapat" : "Ac", en ? COLOR_RED : COLOR_GREEN, 1)) {
    site_block_set_enabled(!en);
    sbui_status_set(en ? "Site karartma kapatildi." : "Site karartma acildi.");
  }

  int py = y0 + 34;
  int ph = H - py - 12;
  if (g_sb_subtab == 0) sbui_draw_main(16, py, W - 32, ph);
  else sbui_draw_visits(16, py, W - 32, ph);
}
