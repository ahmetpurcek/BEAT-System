/*
 * gui_decider.c — Decider (dui_*) arayuzu
 *
 * src/gui.c'den bolunen BEAT System arayuz modulu.
 * Fonksiyon govipleri ve davranis DEGISTIRILMEDI; yalnizca dosya siniri,
 * include'lar ve paylasim icin extern/prototip bildirimleri duzenlendi.
 */
#include "gui_internal.h"

#define DEC_UI_SEL_MAX 128

typedef struct {
  char ip[DEC_IP_LEN];
  char domain[DEC_DOMAIN_LEN];
} DecUiOp;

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
  DecUiOp *ops;
  char current[DEC_IP_LEN + DEC_DOMAIN_LEN + 8];
  double started;
} DecUiJob;

/* ===== Modul durumu ===== */
static int   g_dec_subtab = 0;             /* 0=blocklist 1=ratelimit 2=history */
static char  g_dec_domain[DEC_DOMAIN_LEN] = {0};
static int   g_dec_domain_active = 0;
static int   g_dec_mode = DEC_MODE_BOTH;
static char  g_dec_sinkhole[DEC_IP_LEN] = "0.0.0.0";
static int   g_dec_sinkhole_active = 0;
static char  g_dec_sel_ips[DEC_UI_SEL_MAX][MAX_IP_LEN];
static int   g_dec_sel_count = 0;
static char  g_dec_ip_filter[64] = {0};
static int   g_dec_ip_filter_active = 0;
static float g_dec_scroll_ips = 0;
static char  g_dec_dom_filter[64] = {0};
static int   g_dec_dom_filter_active = 0;
static float g_dec_scroll_doms = 0;
static char  g_dec_open_dom[DEC_DOMAIN_LEN] = {0};
static char  g_dec_unb_ips[DEC_UI_SEL_MAX][MAX_IP_LEN];
static int   g_dec_unb_count = 0;
static char  g_dec_vis_filter[64] = {0};
static int   g_dec_vis_filter_active = 0;
static float g_dec_hist_scroll = 0;
static int   g_dec_hist_sel = 0;
static int   g_dec_hist_open = 0;
static float g_dec_hist_dd_scroll = 0;
static char  g_dec_status[224] = {0};
static double g_dec_status_ts = 0;
static DeciderRule g_dec_rules_snap[DEC_MAX_RULES];
static int g_dec_snap_n = 0;
static char g_dec_dom_list[DEC_MAX_RULES][DEC_DOMAIN_LEN];
static DecUiJob g_dec_job = { .lock = PTHREAD_MUTEX_INITIALIZER };

/* ===== Rate Limiter sekmesi durumu =====
 * Secim icin blocklist ile AYNI g_dec_sel_ips / dui_sel_* deseni kullanilir;
 * burada yalnizca deger kutulari ve liste kaydirma durumu tutulur. */
static DeciderRateLimitRule g_dec_rl_snap[DEC_RL_MAX];
static int   g_dec_rl_n = 0;
static char  g_dec_rl_down[16] = "20";
static char  g_dec_rl_up[16]   = "5";
static int   g_dec_rl_down_active = 0;
static int   g_dec_rl_up_active = 0;
static float g_dec_rl_scroll = 0;

/* ===== Dosya ici prototipler ===== */
static void dui_status_set(const char *msg);
static void dui_statusf(const char *fmt, ...);
static void dui_trim(char *s);
static void dui_lower(char *s);
static int dui_ci_contains(const char *hay, const char *needle);
static int dui_in_monitor(const char *ip);
static int dui_sel_has(const char *ip);
static int dui_sel_add(const char *ip);
static void dui_sel_del(const char *ip);
static int dui_unb_has(const char *ip);
static void dui_unb_toggle(const char *ip);
static void dui_prune_sel(void);
static int dui_sel_count_cur(void);
static int dui_snap_rules(void);
static int dui_ip_site_count(const char *ip);
static int dui_dom_ip_count(const char *dom);
static int dui_cmp_str(const void *a, const void *b);
static int dui_dom_list_build(void);
static void *dui_job_worker(void *arg);
static int dui_job_launch(DecUiOp *ops, int total, int op, int mode);
static void dui_job_reap(void);
static int dui_do_ban(void);
static int dui_do_unban(void);
static void dui_remove_one(const char *ip, const char *domain);
static int dui_check(Rectangle r, int on, Color col);
static int dui_action_button(Rectangle r, const char *label, Color col, int enabled);
static int dui_mini_button(Rectangle r, const char *label, Color col, int enabled);
static void dui_draw_clipped(const char *text, int x, int y, int maxw, int size, Color color);
static void dui_progress_bar(Rectangle r, float pct, Color col);
static void dui_chevron(float cx, float cy, int open, Color c);
static int dui_ip_list_h(void);
static void dui_draw_ip_list(int x, int y, int w, int h);
static int dui_dom_list_h(int ndom);
static void dui_draw_dom_list(int x, int y, int w, int h);
/* Blocklist satirlari icin coklu genisleme (History'den bagimsiz depo) */
static int  dui_blk_ip_open(const char *ip);
static void dui_blk_ip_toggle(const char *ip);
static int  dui_blk_dom_open(const char *d);
static void dui_blk_dom_toggle(const char *d);
static void dui_draw_blocklist(int x, int y, int w, int h);
static void dui_draw_ratelimit(int x, int y, int w, int h);
static void dui_draw_history(int x, int y, int w, int h);

/* ------------------------------------------------------------------ */
static void dui_status_set(const char *msg) {
  if (!msg) msg = "";
  strncpy(g_dec_status, msg, sizeof(g_dec_status) - 1);
  g_dec_status[sizeof(g_dec_status) - 1] = '\0';
  g_dec_status_ts = GetTime();
}

static void dui_statusf(const char *fmt, ...) {
  char b[sizeof(g_dec_status)];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(b, sizeof(b), fmt, ap);
  va_end(ap);
  dui_status_set(b);
}

static void dui_trim(char *s) {
  if (!s) return;
  char *p = s;
  while (*p && isspace((unsigned char)*p)) p++;
  if (p != s) memmove(s, p, strlen(p) + 1);
  int n = (int)strlen(s);
  while (n > 0 && isspace((unsigned char)s[n - 1])) s[--n] = '\0';
}

static void dui_lower(char *s) {
  if (!s) return;
  for (; *s; s++) *s = (char)tolower((unsigned char)*s);
}

static int dui_ci_contains(const char *hay, const char *needle) {
  if (!hay || !needle || !needle[0]) return 1;
  size_t nl = strlen(needle);
  for (const char *p = hay; *p; p++)
    if (strncasecmp(p, needle, nl) == 0) return 1;
  return 0;
}

static int dui_in_monitor(const char *ip) {
  if (!ip || !ip[0]) return 0;
  for (int i = 0; i < g_mon_count; i++)
    if (strcmp(g_mon_ips[i], ip) == 0) return 1;
  return 0;
}

static int dui_sel_has(const char *ip) {
  for (int i = 0; i < g_dec_sel_count; i++)
    if (strcmp(g_dec_sel_ips[i], ip) == 0) return 1;
  return 0;
}

static int dui_sel_add(const char *ip) {
  if (!ip || !ip[0] || dui_sel_has(ip)) return 0;
  if (g_dec_sel_count >= DEC_UI_SEL_MAX) return -1;
  strncpy(g_dec_sel_ips[g_dec_sel_count], ip, MAX_IP_LEN - 1);
  g_dec_sel_ips[g_dec_sel_count][MAX_IP_LEN - 1] = '\0';
  g_dec_sel_count++;
  return 1;
}

static void dui_sel_del(const char *ip) {
  for (int i = 0; i < g_dec_sel_count; i++) {
    if (strcmp(g_dec_sel_ips[i], ip) != 0) continue;
    for (int k = i; k < g_dec_sel_count - 1; k++)
      strcpy(g_dec_sel_ips[k], g_dec_sel_ips[k + 1]);
    g_dec_sel_count--;
    return;
  }
}

static int dui_unb_has(const char *ip) {
  for (int i = 0; i < g_dec_unb_count; i++)
    if (strcmp(g_dec_unb_ips[i], ip) == 0) return 1;
  return 0;
}

static void dui_unb_toggle(const char *ip) {
  for (int i = 0; i < g_dec_unb_count; i++) {
    if (strcmp(g_dec_unb_ips[i], ip) != 0) continue;
    for (int k = i; k < g_dec_unb_count - 1; k++)
      strcpy(g_dec_unb_ips[k], g_dec_unb_ips[k + 1]);
    g_dec_unb_count--;
    return;
  }
  if (g_dec_unb_count >= DEC_UI_SEL_MAX) return;
  strncpy(g_dec_unb_ips[g_dec_unb_count], ip, MAX_IP_LEN - 1);
  g_dec_unb_ips[g_dec_unb_count][MAX_IP_LEN - 1] = '\0';
  g_dec_unb_count++;
}

static void dui_prune_sel(void) {
  int w = 0;
  for (int i = 0; i < g_dec_sel_count; i++) {
    if (!dui_in_monitor(g_dec_sel_ips[i])) continue;
    if (w != i) strcpy(g_dec_sel_ips[w], g_dec_sel_ips[i]);
    w++;
  }
  g_dec_sel_count = w;
}

static int dui_sel_count_cur(void) {
  int n = 0;
  for (int i = 0; i < g_mon_count; i++)
    if (dui_sel_has(g_mon_ips[i])) n++;
  return n;
}

static int dui_snap_rules(void) {
  int n = 0, rc = decider_rule_count();
  if (rc > DEC_MAX_RULES) rc = DEC_MAX_RULES;
  for (int i = 0; i < rc && n < DEC_MAX_RULES; i++)
    if (decider_get_rule(i, &g_dec_rules_snap[n]) == 0) n++;
  g_dec_snap_n = n;
  return n;
}

static int dui_ip_site_count(const char *ip) {
  int n = 0;
  for (int i = 0; i < g_dec_snap_n; i++)
    if (strcmp(g_dec_rules_snap[i].ip, ip) == 0) n++;
  return n;
}

static int dui_dom_ip_count(const char *dom) {
  int n = 0;
  for (int i = 0; i < g_dec_snap_n; i++)
    if (strcmp(g_dec_rules_snap[i].domain, dom) == 0) n++;
  return n;
}

static int dui_cmp_str(const void *a, const void *b) {
  return strcmp((const char *)a, (const char *)b);
}

static int dui_dom_list_build(void) {
  int n = dui_snap_rules();
  int c = 0;
  for (int i = 0; i < n; i++) {
    int f = 0;
    for (int k = 0; k < c; k++)
      if (strcmp(g_dec_dom_list[k], g_dec_rules_snap[i].domain) == 0) { f = 1; break; }
    if (f) continue;
    strncpy(g_dec_dom_list[c], g_dec_rules_snap[i].domain, DEC_DOMAIN_LEN - 1);
    g_dec_dom_list[c][DEC_DOMAIN_LEN - 1] = '\0';
    c++;
  }
  qsort(g_dec_dom_list, (size_t)c, DEC_DOMAIN_LEN, dui_cmp_str);
  return c;
}

/* ---- Arka plan islem ---- */
static void *dui_job_worker(void *arg) {
  DecUiJob *j = (DecUiJob *)arg;
  for (int i = 0; i < j->total; i++) {
    if (j->cancel) break;
    DecUiOp *o = &j->ops[i];
    pthread_mutex_lock(&j->lock);
    snprintf(j->current, sizeof(j->current), "%s -> %s", o->domain, o->ip);
    pthread_mutex_unlock(&j->lock);

    if (j->op == 0) {
      int existed = (decider_find_rule(o->ip, o->domain) >= 0);
      int r = decider_add_rule(o->ip, o->domain, j->mode);
      if (r >= 0) {
        if (existed) __sync_add_and_fetch(&j->skipped, 1);
        else __sync_add_and_fetch(&j->ok, 1);
      } else {
        __sync_add_and_fetch(&j->failed, 1);
      }
    } else {
      int idx = decider_find_rule(o->ip, o->domain);
      if (idx >= 0) {
        if (decider_remove_rule(idx) == 0)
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

static int dui_job_launch(DecUiOp *ops, int total, int op, int mode) {
  g_dec_job.ops = ops;
  g_dec_job.total = total;
  g_dec_job.op = op;
  g_dec_job.mode = mode;
  g_dec_job.processed = 0;
  g_dec_job.ok = 0;
  g_dec_job.skipped = 0;
  g_dec_job.failed = 0;
  g_dec_job.cancel = 0;
  g_dec_job.done = 0;
  g_dec_job.active = 1;
  g_dec_job.started = GetTime();
  g_dec_job.current[0] = '\0';

  if (pthread_create(&g_dec_job.th, NULL, dui_job_worker, &g_dec_job) != 0) {
    free(ops);
    g_dec_job.ops = NULL;
    g_dec_job.active = 0;
    g_dec_job.total = 0;
    dui_status_set("Islem baslatilamadi.");
    return -1;
  }
  g_dec_job.thread_live = 1;
  dui_statusf("%s basladi (0/%d)...", op ? "Kaldirma" : "Ban", total);
  return 0;
}

static void dui_job_reap(void) {
  if (!g_dec_job.thread_live || !g_dec_job.done) return;
  pthread_join(g_dec_job.th, NULL);

  int op, ok, skipped, failed, processed, total, canceled;
  pthread_mutex_lock(&g_dec_job.lock);
  op = g_dec_job.op;
  ok = g_dec_job.ok;
  skipped = g_dec_job.skipped;
  failed = g_dec_job.failed;
  processed = g_dec_job.processed;
  total = g_dec_job.total;
  canceled = g_dec_job.cancel;
  pthread_mutex_unlock(&g_dec_job.lock);

  g_dec_job.thread_live = 0;
  g_dec_job.active = 0;
  free(g_dec_job.ops);
  g_dec_job.ops = NULL;

  if (canceled) {
    dui_statusf("Iptal edildi (%d/%d).", processed, total);
  } else if (op == 0) {
    dui_statusf("Ban tamam: %d eklendi, %d zaten vardi, %d hata.",
                 ok, skipped, failed);
  } else {
    dui_statusf("Kaldirma tamam: %d kaldirildi, %d bulunamadi, %d hata.",
                 ok, skipped, failed);
  }
}

void dui_job_shutdown(void) {
  if (!g_dec_job.thread_live) return;
  g_dec_job.cancel = 1;
  pthread_join(g_dec_job.th, NULL);
  g_dec_job.thread_live = 0;
  g_dec_job.active = 0;
  free(g_dec_job.ops);
  g_dec_job.ops = NULL;
}

/* ---- Islemler ---- */
static int dui_do_ban(void) {
  if (g_dec_job.thread_live) {
    dui_status_set("Islem suruyor, bitmesini bekleyin.");
    return -1;
  }
  char dom[DEC_DOMAIN_LEN];
  strncpy(dom, g_dec_domain, sizeof(dom) - 1);
  dom[sizeof(dom) - 1] = '\0';
  dui_trim(dom);
  dui_lower(dom);
  if (!dom[0]) {
    dui_status_set("Once site adini yazin.");
    return -1;
  }
  int nip = dui_sel_count_cur();
  if (nip <= 0) {
    dui_status_set("Soldaki listeden en az bir IP isaretleyin.");
    return -1;
  }
  if (decider_rule_count() >= DEC_MAX_RULES) {
    dui_statusf("Kural siniri dolu (%d).", DEC_MAX_RULES);
    return -1;
  }

  DecUiOp *ops = (DecUiOp *)malloc((size_t)nip * sizeof(DecUiOp));
  if (!ops) {
    dui_status_set("Bellek yetersiz.");
    return -1;
  }
  int k = 0;
  for (int i = 0; i < g_mon_count && k < nip; i++) {
    const char *ip = g_mon_ips[i];
    if (!dui_sel_has(ip)) continue;
    strncpy(ops[k].ip, ip, DEC_IP_LEN - 1);
    ops[k].ip[DEC_IP_LEN - 1] = '\0';
    strncpy(ops[k].domain, dom, DEC_DOMAIN_LEN - 1);
    ops[k].domain[DEC_DOMAIN_LEN - 1] = '\0';
    k++;
  }
  if (dui_job_launch(ops, k, 0, g_dec_mode) == 0) {
    strncpy(g_dec_open_dom, dom, DEC_DOMAIN_LEN - 1);
    g_dec_open_dom[DEC_DOMAIN_LEN - 1] = '\0';
    g_dec_domain[0] = '\0';
  }
  return 0;
}

static int dui_do_unban(void) {
  if (g_dec_job.thread_live) {
    dui_status_set("Islem suruyor, bitmesini bekleyin.");
    return -1;
  }
  if (!g_dec_open_dom[0] || g_dec_unb_count <= 0) {
    dui_status_set("Sag listede siteden IP isaretleyin.");
    return -1;
  }
  DecUiOp *ops = (DecUiOp *)malloc((size_t)g_dec_unb_count * sizeof(DecUiOp));
  if (!ops) {
    dui_status_set("Bellek yetersiz.");
    return -1;
  }
  for (int i = 0; i < g_dec_unb_count; i++) {
    strncpy(ops[i].ip, g_dec_unb_ips[i], DEC_IP_LEN - 1);
    ops[i].ip[DEC_IP_LEN - 1] = '\0';
    strncpy(ops[i].domain, g_dec_open_dom, DEC_DOMAIN_LEN - 1);
    ops[i].domain[DEC_DOMAIN_LEN - 1] = '\0';
  }
  int n = g_dec_unb_count;
  if (dui_job_launch(ops, n, 1, g_dec_mode) == 0) g_dec_unb_count = 0;
  return 0;
}

static void dui_remove_one(const char *ip, const char *domain) {
  if (g_dec_job.thread_live) {
    dui_status_set("Islem suruyor, bitmesini bekleyin.");
    return;
  }
  int idx = decider_find_rule(ip, domain);
  if (idx < 0) {
    dui_status_set("Kural bulunamadi.");
    return;
  }
  if (decider_remove_rule(idx) == 0)
    dui_statusf("%s -> %s kaldirildi.", domain, ip);
  else
    dui_status_set("Kural kaldirilamadi.");
}

/* ---- Cizim yardimcilari ---- */
static int dui_check(Rectangle r, int on, Color col) {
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

static int dui_action_button(Rectangle r, const char *label, Color col, int enabled) {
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

static int dui_mini_button(Rectangle r, const char *label, Color col, int enabled) {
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

/* Etikete gore kompakt buton genisligi: metin + 30px dolgu, en fazla 240px.
 * Satiri doldurmak yerine butonu yalnizca icerigi kadar genis tutar. */
static int dui_fit_btn_w(const char *label) {
  int w = ui_text_w(label, 8) + 38;   /* metin + her yanda 19px dolgu */
  if (w < 110) w = 110;
  if (w > 240) w = 240;
  return w;
}

static void dui_draw_clipped(const char *text, int x, int y, int maxw,
                              int size, Color color) {
  if (!text || maxw <= 0) return;
  if (ui_text_w(text, size) <= maxw) {
    DrawTextC(text, x, y, size, color);
    return;
  }
  char b[DEC_DOMAIN_LEN];
  strncpy(b, text, sizeof(b) - 1);
  b[sizeof(b) - 1] = '\0';
  while (b[0] && ui_text_w(b, size) + ui_text_w("...", size) > maxw) {
    int n = (int)strlen(b);
    if (n <= 1) break;
    b[n - 1] = '\0';
  }
  char out[DEC_DOMAIN_LEN + 4];
  snprintf(out, sizeof(out), "%s...", b);
  DrawTextC(out, x, y, size, color);
}

static void dui_progress_bar(Rectangle r, float pct, Color col) {
  if (pct < 0) pct = 0;
  if (pct > 1) pct = 1;
  DrawRectangleRounded(r, 0.5f, 4, COLOR_SURFACE2);
  if (pct > 0.001f)
    DrawRectangleRounded((Rectangle){r.x, r.y, r.width * pct, r.height},
                         0.5f, 4, col);
  DrawRectangleRoundedLinesEx(r, 0.5f, 4, 1.0f, ui_alpha(col, 110));
}

static void dui_chevron(float cx, float cy, int open, Color c) {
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
static int dui_ip_list_h(void) {
  int h = 0;
  for (int i = 0; i < g_mon_count; i++) {
    const char *ip = g_mon_ips[i];
    if (!dui_ci_contains(ip, g_dec_ip_filter)) continue;
    h += 32;
    if (dui_blk_ip_open(ip)) {   /* her acik satir yukseklige eklenir */
      int c = dui_ip_site_count(ip);
      h += (c > 0 ? c : 1) * 26 + 8;
    }
  }
  return h + 8;
}

static void dui_draw_ip_list(int x, int y, int w, int h) {
  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                   COLOR_PANEL, ui_alpha(COLOR_BORDER, 150));
  draw_panel_title(x + 12, y + 10, "IP LISTESI", 12, COLOR_CYAN);

  char b[64];
  snprintf(b, sizeof(b), "%d secili", dui_sel_count_cur());
  DrawTextC(b, x + w - ui_text_w(b, 9) - 12, y + 12, 9,
            dui_sel_count_cur() ? COLOR_CYAN : COLOR_TEXT_DIM);

  int mclick = IsMouseButtonPressed(MOUSE_BUTTON_LEFT);

  Rectangle sr = {(float)(x + 12), (float)(y + 32), (float)(w - 24), 24};
  int shov = CheckCollisionPointRec(GetMousePosition(), sr);
  if (mclick && shov) {
    g_dec_ip_filter_active = 1;
    g_dec_domain_active = 0;
    g_dec_dom_filter_active = 0;
    g_dec_vis_filter_active = 0;
    g_dec_sinkhole_active = 0;
  } else if (mclick && !shov) {
    g_dec_ip_filter_active = 0;
  }
  GuiTextBox(sr, g_dec_ip_filter, (int)sizeof(g_dec_ip_filter),
             g_dec_ip_filter_active != 0);
  if (!g_dec_ip_filter[0] && !g_dec_ip_filter_active)
    DrawTextC("IP ara...", (int)sr.x + 8, (int)sr.y + 7, 9,
              ui_alpha(COLOR_TEXT_DIM, 160));

  int selw = dui_fit_btn_w("TUMUNU SEC");
  int clrw = dui_fit_btn_w("SECIMI TEMIZLE");
  if (dui_mini_button((Rectangle){x + 12, (float)(y + 62), (float)selw, 22},
                       "TUMUNU SEC", COLOR_CYAN, g_mon_count > 0)) {
    g_dec_sel_count = 0;
    for (int i = 0; i < g_mon_count; i++) dui_sel_add(g_mon_ips[i]);
    dui_statusf("%d IP secildi.", dui_sel_count_cur());
  }
  if (dui_mini_button((Rectangle){x + 18 + selw, (float)(y + 62),
                                   (float)clrw, 22}, "SECIMI TEMIZLE",
                       COLOR_TEXT_DIM, g_dec_sel_count > 0)) {
    g_dec_sel_count = 0;
    dui_status_set("Secim temizlendi.");
  }

  int list_top = y + 90;
  int list_h = h - (list_top - y) - 10;
  if (list_h < 40) list_h = 40;
  Rectangle area = {(float)(x + 8), (float)list_top, (float)(w - 16),
                    (float)list_h};
  int content_h = dui_ip_list_h();
  float max_scroll = (float)content_h - list_h;
  if (max_scroll < 0) max_scroll = 0;
  if (CheckCollisionPointRec(GetMousePosition(), area)) {
    g_dec_scroll_ips -= GetMouseWheelMove() * 26.0f;
    if (g_dec_scroll_ips < 0) g_dec_scroll_ips = 0;
    if (g_dec_scroll_ips > max_scroll) g_dec_scroll_ips = max_scroll;
  }

  BeginScissorModeScaled((int)area.x, (int)area.y, (int)area.width,
                         (int)area.height);
  int yy = list_top - (int)g_dec_scroll_ips;

  if (g_mon_count == 0) {
    DrawTextC("Izleme listesi bos.", (int)area.x + 10, yy + 8, 10,
              COLOR_TEXT_DIM);
    DrawTextC("Kontrol Paneli > TUMUNU EKLE ile doldurun.",
              (int)area.x + 10, yy + 26, 9, ui_alpha(COLOR_TEXT_DIM, 170));
  }

  for (int i = 0; i < g_mon_count; i++) {
    const char *ip = g_mon_ips[i];
    if (!dui_ci_contains(ip, g_dec_ip_filter)) continue;

    Rectangle row = {(float)(x + 10), (float)yy, (float)(w - 20), 30};
    int hov = CheckCollisionPointRec(GetMousePosition(), row);
    int sel = dui_sel_has(ip);
    int open = dui_blk_ip_open(ip);
    if (open) DrawRectangleRounded(row, 0.1f, 3, COLOR_SURFACE);
    else if (hov) DrawRectangleRounded(row, 0.1f, 3, COLOR_PANEL_HOVER);

    Rectangle cb = {row.x + 8, row.y + 7, 16, 16};
    int over_cb = CheckCollisionPointRec(GetMousePosition(), cb);
    if (dui_check(cb, sel, COLOR_CYAN)) {
      if (sel) dui_sel_del(ip);
      else dui_sel_add(ip);
    } else if (hov && mclick && !over_cb) {
      /* Coklu genisleme: onceki satir acik kalir (History ile ayni). */
      dui_blk_ip_toggle(ip);
    }

    DrawTextC(ip, (int)row.x + 34, (int)row.y + 10, 11,
              sel ? COLOR_TEXT : COLOR_TEXT_SEC);

    int cnt = dui_ip_site_count(ip);
    if (cnt > 0) {
      snprintf(b, sizeof(b), "%d site", cnt);
      DrawTextC(b, x + w - 42 - ui_text_w(b, 8), yy + 11, 8, COLOR_RED);
    }
    dui_chevron((float)(x + w - 26), (float)(yy + 11), open, COLOR_TEXT_DIM);
    yy += 32;

    if (!open) continue;

    int c = dui_ip_site_count(ip);
    if (c == 0) {
      DrawTextC("Bu IP'de blok yok.", (int)row.x + 34, yy + 5, 9,
                COLOR_TEXT_DIM);
      yy += 26;
    } else {
      for (int k = 0; k < g_dec_snap_n; k++) {
        DeciderRule r = g_dec_rules_snap[k];
        if (strcmp(r.ip, ip) != 0) continue;
        Rectangle sr2 = {(float)(x + 16), (float)yy, (float)(w - 30), 24};
        int h2 = CheckCollisionPointRec(GetMousePosition(), sr2);
        if (h2) DrawRectangleRounded(sr2, 0.1f, 3, ui_alpha(COLOR_PANEL_HOVER, 160));
        DrawRectangle((int)sr2.x, (int)sr2.y + 3, 2, 18, COLOR_RED);
        dui_draw_clipped(r.domain, (int)sr2.x + 12, (int)sr2.y + 7, w - 130,
                          10, COLOR_TEXT);
        if (dui_mini_button((Rectangle){x + w - 84, (float)(yy + 4), 66, 17},
                             "Kaldir", COLOR_RED, !g_dec_job.thread_live))
          dui_remove_one(r.ip, r.domain);
        yy += 26;
      }
    }
    yy += 8;
  }
  EndScissorMode();
  draw_custom_scrollbar((float)(x + w - 10), (float)list_top, 7.0f,
                        (float)list_h, (float)content_h, &g_dec_scroll_ips);
}

/* ------------------------------------------------------------------
 *  SAG LISTE — Siteler (satir = o sitede banli IP'ler)
 * ------------------------------------------------------------------ */
static int dui_dom_list_h(int ndom) {
  int h = 0;
  for (int i = 0; i < ndom; i++) {
    const char *d = g_dec_dom_list[i];
    if (!dui_ci_contains(d, g_dec_dom_filter)) continue;
    h += 32;
    if (dui_blk_dom_open(d)) {   /* her acik satir yukseklige eklenir */
      int c = dui_dom_ip_count(d);
      h += (c > 0 ? c : 1) * 26 + 36;
    }
  }
  return h + 8;
}

static void dui_draw_dom_list(int x, int y, int w, int h) {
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
    g_dec_dom_filter_active = 1;
    g_dec_domain_active = 0;
    g_dec_ip_filter_active = 0;
    g_dec_vis_filter_active = 0;
    g_dec_sinkhole_active = 0;
  } else if (mclick && !shov) {
    g_dec_dom_filter_active = 0;
  }
  GuiTextBox(sr, g_dec_dom_filter, (int)sizeof(g_dec_dom_filter),
             g_dec_dom_filter_active != 0);
  if (!g_dec_dom_filter[0] && !g_dec_dom_filter_active)
    DrawTextC("site ara...", (int)sr.x + 8, (int)sr.y + 7, 9,
              ui_alpha(COLOR_TEXT_DIM, 160));

  int ndom = dui_dom_list_build();

  int list_top = y + 62;
  int list_h = h - (list_top - y) - 10;
  if (list_h < 40) list_h = 40;
  Rectangle area = {(float)(x + 8), (float)list_top, (float)(w - 16),
                    (float)list_h};
  int content_h = dui_dom_list_h(ndom);
  float max_scroll = (float)content_h - list_h;
  if (max_scroll < 0) max_scroll = 0;
  if (CheckCollisionPointRec(GetMousePosition(), area)) {
    g_dec_scroll_doms -= GetMouseWheelMove() * 26.0f;
    if (g_dec_scroll_doms < 0) g_dec_scroll_doms = 0;
    if (g_dec_scroll_doms > max_scroll) g_dec_scroll_doms = max_scroll;
  }

  BeginScissorModeScaled((int)area.x, (int)area.y, (int)area.width,
                         (int)area.height);
  int yy = list_top - (int)g_dec_scroll_doms;

  if (ndom == 0) {
    DrawTextC("Henuz ban yok. Soldan IP isaretleyip asagidan site yazin.",
              (int)area.x + 10, yy + 8, 10, COLOR_TEXT_DIM);
  }

  char b[64];
  for (int i = 0; i < ndom; i++) {
    const char *d = g_dec_dom_list[i];
    if (!dui_ci_contains(d, g_dec_dom_filter)) continue;
    int open = dui_blk_dom_open(d);

    Rectangle row = {(float)(x + 10), (float)yy, (float)(w - 20), 30};
    int hov = CheckCollisionPointRec(GetMousePosition(), row);
    if (open) DrawRectangleRounded(row, 0.1f, 3, COLOR_SURFACE);
    else if (hov) DrawRectangleRounded(row, 0.1f, 3, COLOR_PANEL_HOVER);

    if (!open) dui_chevron((float)(row.x + 10), (float)(yy + 11), 0,
                            COLOR_TEXT_DIM);
    else dui_chevron((float)(row.x + 10), (float)(yy + 11), 1, COLOR_RED);

    dui_draw_clipped(d, (int)row.x + 26, (int)yy + 10, w - 150, 11,
                      open ? COLOR_RED : COLOR_TEXT);

    int cnt = dui_dom_ip_count(d);
    snprintf(b, sizeof(b), "%d IP", cnt);
    DrawTextC(b, x + w - 24 - ui_text_w(b, 9) - 14, yy + 10, 9, COLOR_TEXT_DIM);

    if (hov && mclick) {
      /* Coklu genisleme: onceki site acik kalir. Asagi islem hedefi
       * (g_dec_open_dom) en son acilan siteyi izler. */
      dui_blk_dom_toggle(d);
      if (open) {
        if (strcmp(g_dec_open_dom, d) == 0) {
          g_dec_open_dom[0] = '\0';
          g_dec_unb_count = 0;
        }
      } else {
        strncpy(g_dec_open_dom, d, DEC_DOMAIN_LEN - 1);
        g_dec_open_dom[DEC_DOMAIN_LEN - 1] = '\0';
        g_dec_unb_count = 0;
      }
    }
    yy += 32;

    if (!open) continue;

    const char *joker_ip = NULL;
    for (int k = 0; k < g_dec_snap_n; k++) {
      DeciderRule r = g_dec_rules_snap[k];
      if (strcmp(r.domain, d) != 0) continue;

      if (strcmp(r.ip, "*") == 0) {
        joker_ip = "*";
        continue;
      }
      Rectangle sr2 = {(float)(x + 20), (float)yy, (float)(w - 34), 24};
      int h2 = CheckCollisionPointRec(GetMousePosition(), sr2);
      if (h2) DrawRectangleRounded(sr2, 0.1f, 3, ui_alpha(COLOR_PANEL_HOVER, 160));
      Rectangle cb = {sr2.x + 6, sr2.y + 4, 16, 16};
      int on = dui_unb_has(r.ip);
      int hit_cb = dui_check(cb, on, COLOR_AMBER);
      int hit_row = h2 && mclick &&
                    !CheckCollisionPointRec(GetMousePosition(), cb);
      if (hit_cb || hit_row) {
        /* Secim yapilan site aktif domain olur: coklu genisleme acikken
         * "KALDIR" dugmesi her zaman dogru siteye uygulanir. */
        if (strcmp(g_dec_open_dom, d) != 0) {
          strncpy(g_dec_open_dom, d, DEC_DOMAIN_LEN - 1);
          g_dec_open_dom[DEC_DOMAIN_LEN - 1] = '\0';
          g_dec_unb_count = 0;
        }
        dui_unb_toggle(r.ip);
      }
      DrawTextC(r.ip, (int)sr2.x + 30, (int)sr2.y + 7, 10, COLOR_TEXT);
      if (dui_in_monitor(r.ip))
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
    /* Yalnizca bu sitenin (aktif domain) secimi gecerlidir; baska bir acik
     * satirin secimi bu dugmeyi etkilemez. */
    int dom_active = (strcmp(g_dec_open_dom, d) == 0);
    int nsel = dom_active ? g_dec_unb_count : 0;
    snprintf(lbl, sizeof(lbl), "SECILI %d IP'NIN BANINI KALDIR", nsel);
    if (dui_action_button(br, lbl, COLOR_AMBER,
                           !g_dec_job.thread_live && nsel > 0))
      dui_do_unban();
    yy += 36;
  }
  EndScissorMode();
  draw_custom_scrollbar((float)(x + w - 10), (float)list_top, 7.0f,
                        (float)list_h, (float)content_h, &g_dec_scroll_doms);
}

/* ------------------------------------------------------------------
 *  Blocklist ekrani = iki liste + alt islem cubugu
 * ------------------------------------------------------------------ */
static void dui_draw_blocklist(int x, int y, int w, int h) {
  int mclick = IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
  dui_snap_rules();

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
  int modes[3] = {DEC_MODE_SINKHOLE, DEC_MODE_RST, DEC_MODE_BOTH};
  const char *mlab[3] = {"DNS", "RST", "Ikisi"};
  for (int m = 0; m < 3; m++) {
    Rectangle r = {(float)(x + 42 + m * 62), (float)y, 58, 24};
    int act = (g_dec_mode == modes[m]);
    int hov = CheckCollisionPointRec(GetMousePosition(), r);
    DrawRectangleRounded(r, 0.3f, 4,
                         act ? ui_alpha(COLOR_RED, 45)
                             : (hov ? COLOR_PANEL_HOVER : COLOR_SURFACE2));
    if (act) DrawRectangleRoundedLinesEx(r, 0.3f, 4, 1.0f, COLOR_RED);
    int tw = ui_text_w(mlab[m], 9);
    DrawTextC(mlab[m], (int)(r.x + (r.width - tw) / 2), (int)r.y + 8, 9,
              act ? COLOR_RED : COLOR_TEXT_SEC);
    if (hov && mclick) g_dec_mode = modes[m];
  }

  DrawTextC("Sinkhole:", x + 246, y + 11, 10, COLOR_TEXT_SEC);
  Rectangle sbox = {(float)(x + 308), (float)y, 140, 24};
  int shov = CheckCollisionPointRec(GetMousePosition(), sbox);
  if (mclick && shov) {
    g_dec_sinkhole_active = 1;
    g_dec_domain_active = 0;
    g_dec_ip_filter_active = 0;
    g_dec_dom_filter_active = 0;
    g_dec_vis_filter_active = 0;
  } else if (mclick && !shov) {
    g_dec_sinkhole_active = 0;
  }
  if (GuiTextBox(sbox, g_dec_sinkhole, (int)sizeof(g_dec_sinkhole),
                 g_dec_sinkhole_active != 0))
    decider_set_sinkhole_ip(g_dec_sinkhole);

  /* --- Iki liste --- */
  int lw = (w - 8) * 44 / 100;
  if (lw < 380) lw = 380;
  if (lw > w - 320) lw = w - 320;
  dui_draw_ip_list(x, list_y, lw, list_h);
  dui_draw_dom_list(x + lw + 8, list_y, w - lw - 8, list_h);

  if (bar_h <= 0) return;

  /* --- Alt islem cubugu --- */
  int by = y + h - bar_h;
  DrawRoundedPanel((Rectangle){(float)x, (float)by, (float)w, (float)bar_h},
                   COLOR_PANEL, ui_alpha(COLOR_BORDER, 150));

  int nsel = dui_sel_count_cur();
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
    g_dec_domain_active = 1;
    g_dec_ip_filter_active = 0;
    g_dec_dom_filter_active = 0;
    g_dec_vis_filter_active = 0;
    g_dec_sinkhole_active = 0;
  } else if (mclick && !ihov) {
    g_dec_domain_active = 0;
  }
  int entered = GuiTextBox(in, g_dec_domain, (int)sizeof(g_dec_domain),
                           g_dec_domain_active != 0);
  if (!g_dec_domain[0] && !g_dec_domain_active)
    DrawTextC("ornek: instagram.com", (int)in.x + 9, (int)in.y + 10, 9,
              ui_alpha(COLOR_TEXT_DIM, 150));

  Rectangle bb = {(float)(bx + bin_w + 10), (float)(by + 28), 160, 30};
  if (dui_action_button(bb, "BANLA", COLOR_RED,
                         !g_dec_job.thread_live && nsel > 0 && g_dec_domain[0]))
    dui_do_ban();
  if (entered && g_dec_domain[0] && nsel > 0) dui_do_ban();

  if (g_dec_job.thread_live) {
    int processed = g_dec_job.processed;
    int total = g_dec_job.total;
    float pct = total > 0 ? (float)processed / (float)total : 0;
    char cur[sizeof(g_dec_job.current)];
    pthread_mutex_lock(&g_dec_job.lock);
    snprintf(cur, sizeof(cur), "%s", g_dec_job.current);
    pthread_mutex_unlock(&g_dec_job.lock);
    int sx = (int)(bb.x + bb.width + 16);
    int sw2 = x + w - 16 - sx;
    if (sw2 > 60) {
      snprintf(b, sizeof(b), "%d / %d", processed, total);
      DrawTextC(b, sx, by + 14, 10, COLOR_TEXT);
      if (dui_mini_button((Rectangle){x + w - 96, by + 10, 80, 18}, "IPTAL",
                           COLOR_RED, 1))
        g_dec_job.cancel = 1;
      dui_progress_bar((Rectangle){(float)sx, (float)(by + 34),
                                    (float)(sw2 > 420 ? 420 : sw2), 8},
                        pct, COLOR_RED);
      dui_draw_clipped(cur, sx, by + 48, sw2 - 90, 8, COLOR_TEXT_DIM);
    }
  } else if (g_dec_status[0]) {
    int sx = (int)(bb.x + bb.width + 16);
    int sw2 = x + w - 16 - sx;
    if (sw2 > 60)
      dui_draw_clipped(g_dec_status, sx, by + 12, sw2, 9,
                        (GetTime() - g_dec_status_ts < 8.0) ? COLOR_TEXT_SEC
                                                           : COLOR_TEXT_DIM);
  }
}

/* ------------------------------------------------------------------
 *  Rate Limiter (tc/htb + iptables MARK)
 *
 *  Secim deseni blocklist ile AYNI: g_dec_sel_ips + dui_sel_*.
 *  Toplu uygulama/kaldirma tek aksiyonla yapilir.
 * ------------------------------------------------------------------ */

static int dui_rl_find(const char *ip, DeciderRateLimitRule *out) {
  for (int i = 0; i < g_dec_rl_n; i++) {
    if (strcmp(g_dec_rl_snap[i].target_ip, ip) != 0) continue;
    if (out) *out = g_dec_rl_snap[i];
    return 1;
  }
  return 0;
}

static void dui_rl_fmt(char *out, size_t n, int kbps) {
  if (kbps >= 1000) snprintf(out, n, "%.1f Mbit", (double)kbps / 1000.0);
  else snprintf(out, n, "%d kbit", kbps);
}

static const char *dui_rl_err_short(int code) {
  switch (code) {
  case DEC_RL_ERR_TC:       return "tc yok";
  case DEC_RL_ERR_IPTABLES: return "iptables yok";
  case DEC_RL_ERR_IFACE:    return "arayuz yok";
  case DEC_RL_ERR_IFB:      return "ifb yok";
  case DEC_RL_ERR_ARGS:     return "gecersiz IP";
  case DEC_RL_ERR_FULL:     return "tablo dolu";
  default:                  return "hata";
  }
}

static void dui_rl_badge(int right_x, int cy, const char *text, Color col) {
  int tw = ui_text_w(text, 8);
  int bw = tw + 14;
  Rectangle r = {(float)(right_x - bw), (float)(cy - 9), (float)bw, 18};
  DrawRectangleRounded(r, 0.45f, 4, ui_alpha(col, 26));
  DrawRectangleRoundedLinesEx(r, 0.45f, 4, 1.0f, ui_alpha(col, 150));
  DrawTextC(text, (int)r.x + 7, (int)r.y + 5, 8, col);
}

/* Mbit kutusu -> kbit/s (tc "kbit" = 1000 bit/s). */
static int dui_rl_input_kbps(const char *txt) {
  double v = atof(txt);
  if (v < 0) v = 0;
  if (v > 100000.0) v = 100000.0;   /* 100 Gbit ust sinir */
  return (int)(v * 1000.0 + 0.5);
}

/* Secili IP'lerden limiti olanlarin sayisi (KALDIR dugmesi icin). */
static int dui_rl_sel_limited(void) {
  int n = 0;
  DeciderRateLimitRule r;
  for (int i = 0; i < g_mon_count; i++) {
    if (!dui_sel_has(g_mon_ips[i])) continue;
    if (decider_ratelimit_get(g_mon_ips[i], &r) &&
        (r.down_kbps > 0 || r.up_kbps > 0)) n++;
  }
  return n;
}

static void dui_rl_apply_selected(void) {
  int dk = dui_rl_input_kbps(g_dec_rl_down);
  int uk = dui_rl_input_kbps(g_dec_rl_up);
  if (dk <= 0 && uk <= 0) {
    dui_status_set("Indirme veya yukleme degeri girin (Mbit).");
    return;
  }

  const char *ips[DEC_UI_SEL_MAX];
  int n = 0;
  for (int i = 0; i < g_mon_count && n < DEC_UI_SEL_MAX; i++)
    if (dui_sel_has(g_mon_ips[i])) ips[n++] = g_mon_ips[i];
  if (n == 0) {
    dui_status_set("Once soldaki listeden IP isaretleyin.");
    return;
  }

  int rc = decider_ratelimit_apply_bulk(ips, n, dk, uk);
  if (rc == DEC_RL_OK)
    dui_statusf("%d IP'ye uygulandi: indirme %.1f / yukleme %.1f Mbit",
                n, dk / 1000.0, uk / 1000.0);
  else
    dui_statusf("rate limit uygulanamadi: %s", decider_ratelimit_strerror(rc));
}

static void dui_rl_remove_selected(void) {
  const char *ips[DEC_UI_SEL_MAX];
  int n = 0;
  DeciderRateLimitRule r;
  for (int i = 0; i < g_mon_count && n < DEC_UI_SEL_MAX; i++) {
    if (!dui_sel_has(g_mon_ips[i])) continue;
    if (!decider_ratelimit_get(g_mon_ips[i], &r)) continue;
    ips[n++] = g_mon_ips[i];
  }
  if (n == 0) {
    dui_status_set("Secili IP'lerde limit yok.");
    return;
  }
  decider_ratelimit_remove_bulk(ips, n);
  dui_statusf("%d IP'den rate limit kaldirildi.", n);
}

static void dui_draw_ratelimit(int x, int y, int w, int h) {
  int mclick = IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
  char b[256], r1[32], r2[32];

  /* Tablo kopyasi: decider_ratelimit_list kilit altinda kopyalar. */
  int total_rules = 0;
  g_dec_rl_n = decider_ratelimit_list(g_dec_rl_snap, DEC_RL_MAX, &total_rules);

  int nsel = dui_sel_count_cur();
  int nlim = dui_rl_sel_limited();
  int dk = dui_rl_input_kbps(g_dec_rl_down);
  int uk = dui_rl_input_kbps(g_dec_rl_up);

  /* ---- Ust serit: degerler + toplu islemler ---- */
  int strip_h = 88;
  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)strip_h},
                   COLOR_PANEL, ui_alpha(COLOR_BORDER, 150));

  DrawTextC("Indirme:", x + 14, y + 14, 10, COLOR_TEXT_SEC);
  Rectangle din = {(float)(x + 74), (float)(y + 5), 74, 26};
  int hovd = CheckCollisionPointRec(GetMousePosition(), din);
  if (mclick && hovd) {
    g_dec_rl_down_active = 1;
    g_dec_rl_up_active = 0;
    g_dec_domain_active = 0;
    g_dec_ip_filter_active = 0;
    g_dec_dom_filter_active = 0;
    g_dec_vis_filter_active = 0;
    g_dec_sinkhole_active = 0;
  } else if (mclick && !hovd) {
    g_dec_rl_down_active = 0;
  }
  GuiTextBox(din, g_dec_rl_down, (int)sizeof(g_dec_rl_down),
             g_dec_rl_down_active != 0);
  DrawTextC("Mbit", x + 154, y + 13, 9, COLOR_TEXT_DIM);

  DrawTextC("Yukleme:", x + 196, y + 14, 10, COLOR_TEXT_SEC);
  Rectangle uin = {(float)(x + 258), (float)(y + 5), 74, 26};
  int hovu = CheckCollisionPointRec(GetMousePosition(), uin);
  if (mclick && hovu) {
    g_dec_rl_down_active = 0;
    g_dec_rl_up_active = 1;
    g_dec_domain_active = 0;
    g_dec_ip_filter_active = 0;
    g_dec_dom_filter_active = 0;
    g_dec_vis_filter_active = 0;
    g_dec_sinkhole_active = 0;
  } else if (mclick && !hovu) {
    g_dec_rl_up_active = 0;
  }
  GuiTextBox(uin, g_dec_rl_up, (int)sizeof(g_dec_rl_up),
             g_dec_rl_up_active != 0);
  DrawTextC("Mbit", x + 338, y + 13, 9, COLOR_TEXT_DIM);

  snprintf(b, sizeof(b), "UYGULA (%d)", nsel);
  if (dui_action_button((Rectangle){(float)(x + 378), (float)(y + 5), 148, 26},
                        b, COLOR_CYAN, nsel > 0 && (dk > 0 || uk > 0)))
    dui_rl_apply_selected();

  snprintf(b, sizeof(b), "KALDIR (%d)", nlim);
  if (dui_action_button((Rectangle){(float)(x + 534), (float)(y + 5), 138, 26},
                        b, COLOR_RED, nlim > 0))
    dui_rl_remove_selected();

  snprintf(b, sizeof(b), "Secili %d IP  -  %d IP'de limit kayitli", nsel,
           total_rules);
  DrawTextC(b, x + 14, y + 40, 9, nsel > 0 ? COLOR_CYAN : COLOR_TEXT_DIM);

  dui_draw_clipped("Indirme = gateway -> istemci (LAN cikisi). Yukleme = istemci -> gateway (ifb0). 0 = o yon sinirsiz.",
                   x + 14, y + 56, w - 28, 8, ui_alpha(COLOR_TEXT_DIM, 200));

  if (g_dec_status[0])
    dui_draw_clipped(g_dec_status, x + 14, y + 71, w - 28, 9,
                     (GetTime() - g_dec_status_ts < 8.0) ? COLOR_TEXT_SEC
                                                        : COLOR_TEXT_DIM);

  /* ---- IP listesi: blocklist ile ayni coklu secim deseni ---- */
  int ly = y + strip_h + 8;
  int lh = h - strip_h - 8;
  if (lh < 120) lh = 120;
  DrawRoundedPanel((Rectangle){(float)x, (float)ly, (float)w, (float)lh},
                   COLOR_PANEL, ui_alpha(COLOR_BORDER, 150));
  draw_panel_title(x + 12, ly + 10, "IP LISTESI", 12, COLOR_CYAN);

  snprintf(b, sizeof(b), "%d secili", nsel);
  DrawTextC(b, x + w - ui_text_w(b, 9) - 12, ly + 12, 9,
            nsel ? COLOR_CYAN : COLOR_TEXT_DIM);

  int selw = dui_fit_btn_w("TUMUNU SEC");
  int clrw = dui_fit_btn_w("SECIMI TEMIZLE");
  if (dui_mini_button((Rectangle){x + 12, (float)(ly + 32), (float)selw, 22},
                      "TUMUNU SEC", COLOR_CYAN, g_mon_count > 0)) {
    g_dec_sel_count = 0;
    for (int i = 0; i < g_mon_count; i++) dui_sel_add(g_mon_ips[i]);
    dui_statusf("%d IP secildi.", dui_sel_count_cur());
  }
  if (dui_mini_button((Rectangle){x + 18 + selw, (float)(ly + 32),
                                  (float)clrw, 22}, "SECIMI TEMIZLE",
                      COLOR_TEXT_DIM, g_dec_sel_count > 0)) {
    g_dec_sel_count = 0;
    dui_status_set("Secim temizlendi.");
  }

  int list_top = ly + 60;
  int list_h = lh - (list_top - ly) - 10;
  if (list_h < 40) list_h = 40;
  Rectangle area = {(float)(x + 8), (float)list_top, (float)(w - 16),
                    (float)list_h};
  float content_h = (float)g_mon_count * 32.0f;
  float max_scroll = content_h - list_h;
  if (max_scroll < 0) max_scroll = 0;
  if (CheckCollisionPointRec(GetMousePosition(), area)) {
    g_dec_rl_scroll -= GetMouseWheelMove() * 26.0f;
    if (g_dec_rl_scroll < 0) g_dec_rl_scroll = 0;
    if (g_dec_rl_scroll > max_scroll) g_dec_rl_scroll = max_scroll;
  }

  BeginScissorModeScaled((int)area.x, (int)area.y, (int)area.width,
                         (int)area.height);
  int yy = list_top - (int)g_dec_rl_scroll;

  if (g_mon_count == 0) {
    DrawTextC("Izleme listesi bos.", (int)area.x + 10, yy + 8, 10,
              COLOR_TEXT_DIM);
    DrawTextC("Kontrol Paneli > TUMUNU EKLE ile doldurun.",
              (int)area.x + 10, yy + 26, 9, ui_alpha(COLOR_TEXT_DIM, 170));
  }

  for (int i = 0; i < g_mon_count; i++) {
    const char *ip = g_mon_ips[i];
    Rectangle row = {(float)(x + 10), (float)yy, (float)(w - 20), 30};
    int hov = CheckCollisionPointRec(GetMousePosition(), row);
    int sel = dui_sel_has(ip);
    if (sel) DrawRectangleRounded(row, 0.1f, 3, ui_alpha(COLOR_CYAN, 20));
    else if (hov) DrawRectangleRounded(row, 0.1f, 3, COLOR_PANEL_HOVER);

    Rectangle cb = {row.x + 8, row.y + 7, 16, 16};
    if (dui_check(cb, sel, COLOR_CYAN)) {
      if (sel) dui_sel_del(ip);
      else dui_sel_add(ip);
    }

    DrawTextC(ip, (int)row.x + 34, (int)row.y + 10, 11,
              sel ? COLOR_TEXT : COLOR_TEXT_SEC);

    DeciderRateLimitRule rl;
    int has = dui_rl_find(ip, &rl);
    if (has && rl.error != 0) {
      dui_rl_badge(x + w - 18, yy + 15, dui_rl_err_short(rl.error), COLOR_RED);
    } else if (has && (rl.down_kbps > 0 || rl.up_kbps > 0)) {
      if (rl.down_kbps > 0 && rl.up_kbps > 0) {
        dui_rl_fmt(r1, sizeof(r1), rl.down_kbps);
        dui_rl_fmt(r2, sizeof(r2), rl.up_kbps);
        snprintf(b, sizeof(b), "IND %s / YUK %s", r1, r2);
      } else if (rl.down_kbps > 0) {
        dui_rl_fmt(r1, sizeof(r1), rl.down_kbps);
        snprintf(b, sizeof(b), "IND %s", r1);
      } else {
        dui_rl_fmt(r2, sizeof(r2), rl.up_kbps);
        snprintf(b, sizeof(b), "YUK %s", r2);
      }
      /* yesil = cekirdekte kurulu, amber = kayit var ama uygulanamadi */
      dui_rl_badge(x + w - 18, yy + 15, b,
                   rl.applied ? COLOR_GREEN : COLOR_AMBER);
    } else {
      DrawTextC("Sinirsiz", x + w - 18 - ui_text_w("Sinirsiz", 8), yy + 11,
                8, ui_alpha(COLOR_TEXT_DIM, 190));
    }
    yy += 32;
  }
  EndScissorMode();
  draw_custom_scrollbar((float)(x + w - 10), (float)list_top, 7.0f,
                        (float)list_h, content_h, &g_dec_rl_scroll);
}

/* ------------------------------------------------------------------
 *  Ziyaretler — genisleyen satirlar
 *
 *  Her (IP, alan adi) satiri BAGIMSIZ olarak acilip kapanabilir; ayni anda
 *  birden fazla satir acik kalabilir (accordion degil). Secim deseninden
 *  (dui_sel_*) ayridir: burada "secili" degil "genisletilmis" durumu tutulur.
 * ------------------------------------------------------------------ */

#define DUI_EXP_MAX      64   /* ayni anda acik satir ust siniri */
#define DUI_EXP_STEP     20   /* "Daha fazla yukle" adimi */
#define DUI_EXP_INDENT   34   /* detay blogunun sol girintisi */
#define DUI_EXP_LINE_H   16   /* bir olay satirinin yuksekligi */
#define DUI_EXP_HEAD_H   14   /* kolon basligi yuksekligi */
#define DUI_EXP_PAD       6

typedef struct {
  char ip[MAX_IP_LEN];
  char domain[DEC_DOMAIN_LEN];
  int  shown;                  /* gosterilen olay sayisi (20, 40, ...) */
} DecUiExp;

static DecUiExp g_dec_exp[DUI_EXP_MAX];
static int      g_dec_exp_count = 0;

/* Son karedeki satir geometrisi (giris isleme icin; obs indeksiyle). */
static int g_dec_hrow[DEC_OBS_MAX];
static int g_dec_hrow_rh[DEC_OBS_MAX];

static int dui_exp_find(const char *ip, const char *domain) {
  for (int i = 0; i < g_dec_exp_count; i++)
    if (strcmp(g_dec_exp[i].ip, ip) == 0 &&
        strcmp(g_dec_exp[i].domain, domain) == 0) return i;
  return -1;
}
static int dui_exp_has(const char *ip, const char *domain) {
  return dui_exp_find(ip, domain) >= 0;
}
static int dui_exp_shown(const char *ip, const char *domain) {
  int i = dui_exp_find(ip, domain);
  return i >= 0 ? g_dec_exp[i].shown : 0;
}
static void dui_exp_clear(void) { g_dec_exp_count = 0; }

static void dui_exp_toggle(const char *ip, const char *domain) {
  int i = dui_exp_find(ip, domain);
  if (i >= 0) {                       /* kapat */
    for (int k = i; k < g_dec_exp_count - 1; k++) g_dec_exp[k] = g_dec_exp[k + 1];
    g_dec_exp_count--;
    return;
  }
  if (g_dec_exp_count >= DUI_EXP_MAX) {   /* en eski genislemeyi dusur */
    for (int k = 1; k < g_dec_exp_count; k++) g_dec_exp[k - 1] = g_dec_exp[k];
    g_dec_exp_count--;
  }
  DecUiExp *e = &g_dec_exp[g_dec_exp_count++];
  memset(e, 0, sizeof(*e));
  strncpy(e->ip, ip, sizeof(e->ip) - 1);
  strncpy(e->domain, domain, sizeof(e->domain) - 1);
  e->shown = DUI_EXP_STEP;
}

/* ---- Blocklist satirlari icin coklu genisleme ----
 * History'nin g_dec_exp listesinden AYRI tutulur; boylece History'de
 * filtre/temizle islemleri blocklist genislemelerini kapatmaz.
 * Anahtar: IP satiri = (ip, ""), site satiri = ("", domain). */
static DecUiExp g_blk_exp[DUI_EXP_MAX];
static int      g_blk_exp_n = 0;

static int blk_exp_find(const char *ip, const char *domain) {
  for (int i = 0; i < g_blk_exp_n; i++)
    if (strcmp(g_blk_exp[i].ip, ip) == 0 &&
        strcmp(g_blk_exp[i].domain, domain) == 0) return i;
  return -1;
}
static int dui_blk_ip_open(const char *ip) {
  return blk_exp_find(ip, "") >= 0;
}
static int dui_blk_dom_open(const char *d) {
  return blk_exp_find("", d) >= 0;
}
static void blk_exp_toggle(const char *ip, const char *domain) {
  int i = blk_exp_find(ip, domain);
  if (i >= 0) {                       /* kapat */
    for (int k = i; k < g_blk_exp_n - 1; k++) g_blk_exp[k] = g_blk_exp[k + 1];
    g_blk_exp_n--;
    return;
  }
  if (g_blk_exp_n >= DUI_EXP_MAX) {   /* en eski genislemeyi dusur */
    for (int k = 1; k < g_blk_exp_n; k++) g_blk_exp[k - 1] = g_blk_exp[k];
    g_blk_exp_n--;
  }
  DecUiExp *e = &g_blk_exp[g_blk_exp_n++];
  memset(e, 0, sizeof(*e));
  strncpy(e->ip, ip, sizeof(e->ip) - 1);
  strncpy(e->domain, domain, sizeof(e->domain) - 1);
}
static void dui_blk_ip_toggle(const char *ip) { blk_exp_toggle(ip, ""); }
static void dui_blk_dom_toggle(const char *d) { blk_exp_toggle("", d); }

static void dui_exp_more(const char *ip, const char *domain) {
  int i = dui_exp_find(ip, domain);
  if (i < 0) return;
  if (g_dec_exp[i].shown < DECIDER_OBS_EVENT_CAP)
    g_dec_exp[i].shown += DUI_EXP_STEP;
}

/* Gosterilecek olay satiri sayisi. */
static int dui_exp_rows(int shown, int stored) {
  int rows = shown < stored ? shown : stored;
  return rows > 0 ? rows : 0;
}

/* Detay blogunun toplam yuksekligi (satir basligi haric). */
static int dui_exp_detail_h(int stored, int shown, int hits) {
  int h = DUI_EXP_PAD + DUI_EXP_HEAD_H + dui_exp_rows(shown, stored) * DUI_EXP_LINE_H;
  if (shown < stored) h += 24;          /* "Daha fazla yukle" dugmesi */
  if (hits > stored)  h += 14;          /* "sadece son N kayit" notu */
  return h + DUI_EXP_PAD;
}

/* "Daha fazla yukle" dugmesinin konumu (yerlesim ve cizim AYNI formul). */
static Rectangle dui_exp_more_rect(int x, int row_y, int stored, int shown) {
  int dy = row_y + 22;
  int by = dy + DUI_EXP_PAD + DUI_EXP_HEAD_H + dui_exp_rows(shown, stored) * DUI_EXP_LINE_H;
  Rectangle r = {(float)(x + 10 + DUI_EXP_INDENT), (float)(by + 6), 150.0f, 18.0f};
  return r;
}

static void dui_obs_time(char *out, size_t n, time_t ts) {
  if (ts <= 0) { snprintf(out, n, "-"); return; }
  time_t now = time(NULL);
  struct tm tv, nv;
  localtime_r(&ts, &tv);
  localtime_r(&now, &nv);
  if (tv.tm_year == nv.tm_year && tv.tm_yday == nv.tm_yday)
    strftime(out, n, "%H:%M:%S", &tv);
  else
    strftime(out, n, "%d.%m %H:%M", &tv);
}

static const char *dui_obs_method_label(DeciderObsMethod m) {
  switch (m) {
  case DECIDER_OBS_METHOD_DNS:  return "DNS sorgusu";
  case DECIDER_OBS_METHOD_QUIC: return "QUIC";
  case DECIDER_OBS_METHOD_SNI:
  default:                      return "TLS SNI";
  }
}

static Color dui_obs_method_color(DeciderObsMethod m) {
  switch (m) {
  case DECIDER_OBS_METHOD_DNS:  return COLOR_CYAN;
  case DECIDER_OBS_METHOD_QUIC: return COLOR_AMBER;
  case DECIDER_OBS_METHOD_SNI:
  default:                      return COLOR_GREEN;
  }
}

/* Acik satirin altindaki olay listesi. row_y = satir basliginin ust kenari. */
static void dui_exp_draw(int x, int w, int row_y, const char *ip,
                         const char *domain) {
  int dy = row_y + 22;
  int shown = dui_exp_shown(ip, domain);
  int lim = shown < DECIDER_OBS_EVENT_CAP ? shown : DECIDER_OBS_EVENT_CAP;
  if (lim <= 0) lim = DUI_EXP_STEP;

  DeciderObsEvent ev[DECIDER_OBS_EVENT_CAP];
  int stored = 0, hits = 0;
  decider_obs_events(ip, domain, ev, lim, &stored, &hits);
  int rows = dui_exp_rows(shown, stored);
  int dh = dui_exp_detail_h(stored, shown, hits);

  /* Grup arka plani + sol aksan cizgisi */
  DrawRectangleRounded((Rectangle){(float)(x + 10), (float)dy, (float)(w - 20),
                                   (float)dh}, 0.05f, 3,
                       ui_alpha(COLOR_TERMINAL_BG, 170));
  DrawRectangle(x + 12, dy + 4, 2, dh - 8, ui_alpha(COLOR_GREEN, 120));

  int cx = x + 10 + DUI_EXP_INDENT;
  int hy = dy + DUI_EXP_PAD;
  DrawTextC("ZAMAN", cx, hy, 7, ui_alpha(COLOR_TEXT_DIM, 200));
  DrawTextC("HEDEF IP", cx + 76, hy, 7, ui_alpha(COLOR_TEXT_DIM, 200));
  DrawTextC("YONTEM", cx + 210, hy, 7, ui_alpha(COLOR_TEXT_DIM, 200));

  char tb[24];
  int ey = hy + DUI_EXP_HEAD_H;
  if (rows == 0)
    DrawTextC("Kayitli olay yok.", cx, ey + 1, 8, ui_alpha(COLOR_TEXT_DIM, 170));

  for (int k = 0; k < rows; k++) {
    int ly = ey + k * DUI_EXP_LINE_H + 3;
    dui_obs_time(tb, sizeof(tb), ev[k].ts);
    DrawTextC(tb, cx, ly, 8, COLOR_TEXT_SEC);
    DrawTextC(ev[k].resolved_ip[0] ? ev[k].resolved_ip : "-",
              cx + 76, ly, 8, COLOR_TEXT);
    DrawTextC(dui_obs_method_label(ev[k].method), cx + 210, ly, 8,
              dui_obs_method_color(ev[k].method));
  }

  int by = ey + rows * DUI_EXP_LINE_H;
  if (shown < stored) {
    char lb[48];
    snprintf(lb, sizeof(lb), "Daha fazla yukle (%d)", stored - rows);
    /* Tiklama cagiran tarafta islenir; burada yalnizca cizilir. */
    dui_mini_button(dui_exp_more_rect(x, row_y, stored, shown), lb, COLOR_GREEN, 1);
    by += 24;
  }
  if (hits > stored) {
    char nb[192];
    snprintf(nb, sizeof(nb),
             "Sadece son %d kayit saklaniyor, toplam %d eslesme oldu.",
             stored, hits);
    DrawTextC(nb, cx, by + 2, 7, ui_alpha(COLOR_AMBER, 215));
  }
}

static void dui_draw_history(int x, int y, int w, int h) {
  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                   COLOR_PANEL, ui_alpha(COLOR_BORDER, 150));
  draw_panel_title(x + 12, y + 10, "HISTORY", 12, COLOR_GREEN);

  if (g_dec_hist_sel > g_mon_count) g_dec_hist_sel = 0;
  int mclick = IsMouseButtonPressed(MOUSE_BUTTON_LEFT);

  if (dui_mini_button((Rectangle){x + w - 66, y + 9, 54, 18}, "Temizle",
                       COLOR_TEXT_DIM, 1)) {
    decider_clear_observations();
    dui_exp_clear();
    dui_status_set("Gozlem listesi temizlendi.");
  }

  /* Arama kutusu veya "Tum IP'ler" secici degisince eski genislemeler kafa
   * karistirmasin: hepsini kapat. */
  {
    static char exp_prev_filter[64] = {0};
    static int  exp_prev_sel = -1;
    if (exp_prev_sel != g_dec_hist_sel ||
        strcmp(exp_prev_filter, g_dec_vis_filter) != 0) {
      dui_exp_clear();
      strncpy(exp_prev_filter, g_dec_vis_filter, sizeof(exp_prev_filter) - 1);
      exp_prev_filter[sizeof(exp_prev_filter) - 1] = '\0';
      exp_prev_sel = g_dec_hist_sel;
    }
  }

  /* DeciderObs artik IP+domain basina 64 olaylik ring buffer tasiyor
   * (~4 KB/kayit). 2048 kayit stack'e sigmaz; tek kopya statik tutulur ve
   * decider_observations() yalnizca ozet alanlari doldurur. */
  static DeciderObs obs[DEC_OBS_MAX];
  int n = decider_observations(obs, DEC_OBS_MAX);

  const char *cur = (g_dec_hist_sel == 0) ? "Tum IP'ler"
                                        : g_mon_ips[g_dec_hist_sel - 1];
  Rectangle db = {(float)(x + 12), (float)(y + 32), 210, 24};
  int dh = CheckCollisionPointRec(GetMousePosition(), db);
  DrawRectangleRounded(db, 0.25f, 4, dh ? COLOR_PANEL_HOVER : COLOR_SURFACE);
  DrawRectangleRoundedLinesEx(db, 0.25f, 4, 1.0f,
                              ui_alpha(COLOR_BORDER, 150));
  dui_draw_clipped(cur, (int)db.x + 9, (int)db.y + 8, (int)db.width - 30, 9,
                    COLOR_TEXT);
  DrawTriangle((Vector2){db.x + db.width - 16, db.y + 10},
               (Vector2){db.x + db.width - 8, db.y + 10},
               (Vector2){db.x + db.width - 12, db.y + 15}, COLOR_TEXT_SEC);
  if (dh && mclick) {
    g_dec_hist_open = !g_dec_hist_open;
    g_dec_domain_active = 0;
    g_dec_ip_filter_active = 0;
    g_dec_dom_filter_active = 0;
  }

  int sw = 260;
  Rectangle sr = {(float)(x + w - sw - 12), (float)(y + 32), (float)sw, 24};
  int shov = CheckCollisionPointRec(GetMousePosition(), sr);
  if (mclick && shov) {
    g_dec_vis_filter_active = 1;
    g_dec_domain_active = 0;
    g_dec_ip_filter_active = 0;
    g_dec_dom_filter_active = 0;
  } else if (mclick && !shov) {
    g_dec_vis_filter_active = 0;
  }
  GuiTextBox(sr, g_dec_vis_filter, (int)sizeof(g_dec_vis_filter),
             g_dec_vis_filter_active != 0);
  if (!g_dec_vis_filter[0] && !g_dec_vis_filter_active)
    DrawTextC("site veya IP ara...", (int)sr.x + 8, (int)sr.y + 7, 9,
              ui_alpha(COLOR_TEXT_DIM, 160));

  /* Acilir listenin kapladigi alan: altindaki satirlar hover ALMAZ */
  Rectangle dd = {0, 0, 0, 0};
  if (g_dec_hist_open) {
    int items = g_mon_count + 1;
    int fullh = items * 22;
    int listh = fullh < 240 ? fullh : 240;
    dd = (Rectangle){db.x, db.y + db.height + 3, 240.0f, (float)listh + 8};
    if (dd.x + dd.width > x + w - 8) dd.x = (float)(x + w - 8 - dd.width);
  }
  int over_dd = g_dec_hist_open &&
                CheckCollisionPointRec(GetMousePosition(), dd);

  /* --- Gecis 1: satir yukseklikleri (acik satirlarin detayi dahil) --- */
  int vis = 0;
  float content_h = 0.0f;
  for (int i = 0; i < n; i++) {
    if (g_dec_hist_sel > 0 && strcmp(obs[i].ip, g_mon_ips[g_dec_hist_sel - 1]) != 0)
      continue;
    if (g_dec_vis_filter[0] && !dui_ci_contains(obs[i].domain, g_dec_vis_filter) &&
        !dui_ci_contains(obs[i].ip, g_dec_vis_filter))
      continue;
    vis++;
    int rh = 22;
    if (dui_exp_has(obs[i].ip, obs[i].domain)) {
      int stored = 0, hits = 0;
      decider_obs_events(obs[i].ip, obs[i].domain, NULL, 0, &stored, &hits);
      rh += dui_exp_detail_h(stored, dui_exp_shown(obs[i].ip, obs[i].domain), hits);
    }
    content_h += (float)rh;
  }

  int list_top = y + 64;
  int list_h = h - (list_top - y) - 10;
  if (list_h < 40) list_h = 40;
  Rectangle area = {(float)(x + 6), (float)list_top, (float)(w - 12),
                    (float)list_h};
  float max_scroll = content_h - list_h;
  if (max_scroll < 0) max_scroll = 0;
  if (CheckCollisionPointRec(GetMousePosition(), area) && !over_dd) {
    g_dec_hist_scroll -= GetMouseWheelMove() * 22.0f;
    if (g_dec_hist_scroll < 0) g_dec_hist_scroll = 0;
    if (g_dec_hist_scroll > max_scroll) g_dec_hist_scroll = max_scroll;
  }

  BeginScissorModeScaled((int)area.x, (int)area.y, (int)area.width,
                         (int)area.height);
  if (vis == 0) {
    DrawTextC(n == 0
                  ? "Gozlem yok. Kontrol Paneli'nden trafik izlemeyi baslatip cihazlari gezin."
                  : "Bu filtreyle eslesen ziyaret yok.",
              (int)area.x + 12, (int)area.y + 12, 10, COLOR_TEXT_DIM);
  }

  /* --- Gecis 2: yerlesim + tiklama ---
   * Satirlar yukaridan asagiya islenir; bir satiri acmak yalnizca O satirin
   * yuksekligini degistirir, bu yuzden toplam yukseklik ayni karede dogru
   * kalir (scrollbar gecikmesiz). */
  Vector2 mp = GetMousePosition();
  int in_list = CheckCollisionPointRec(mp, area) && !over_dd;
  char b[96];
  int yy = list_top - (int)g_dec_hist_scroll;
  float content_h2 = 0.0f;

  for (int i = 0; i < n; i++) {
    if (g_dec_hist_sel > 0 && strcmp(obs[i].ip, g_mon_ips[g_dec_hist_sel - 1]) != 0)
      continue;
    if (g_dec_vis_filter[0] && !dui_ci_contains(obs[i].domain, g_dec_vis_filter) &&
        !dui_ci_contains(obs[i].ip, g_dec_vis_filter))
      continue;

    int ry = yy;
    int open = dui_exp_has(obs[i].ip, obs[i].domain);
    int stored = 0, hits = 0;
    if (open) decider_obs_events(obs[i].ip, obs[i].domain, NULL, 0, &stored, &hits);
    int rh = 22 + (open ? dui_exp_detail_h(stored,
                                           dui_exp_shown(obs[i].ip, obs[i].domain),
                                           hits)
                        : 0);

    if (mclick && in_list) {
      Rectangle head = {(float)(x + 10), (float)ry, (float)(w - 20), 22.0f};
      Rectangle bbtn = {(float)(x + w - 130), (float)(ry + 3), 96.0f, 16.0f};
      if (CheckCollisionPointRec(mp, head) &&
          !CheckCollisionPointRec(mp, bbtn)) {
        /* Satirin bos alanina tiklandi: ac/kapa (BLOKLA dugmesi haric) */
        dui_exp_toggle(obs[i].ip, obs[i].domain);
        open = dui_exp_has(obs[i].ip, obs[i].domain);
        if (open)
          decider_obs_events(obs[i].ip, obs[i].domain, NULL, 0, &stored, &hits);
        rh = 22 + (open ? dui_exp_detail_h(stored,
                                           dui_exp_shown(obs[i].ip, obs[i].domain),
                                           hits)
                        : 0);
      } else if (open && dui_exp_shown(obs[i].ip, obs[i].domain) < stored) {
        Rectangle mr = dui_exp_more_rect(x, ry, stored,
                                         dui_exp_shown(obs[i].ip, obs[i].domain));
        if (CheckCollisionPointRec(mp, mr)) {
          dui_exp_more(obs[i].ip, obs[i].domain);
          rh = 22 + dui_exp_detail_h(stored,
                                     dui_exp_shown(obs[i].ip, obs[i].domain),
                                     hits);
        }
      }
    }

    g_dec_hrow[i] = ry;
    g_dec_hrow_rh[i] = rh;
    content_h2 += (float)rh;
    yy += rh;
  }

  /* --- Gecis 3: cizim --- */
  for (int i = 0; i < n; i++) {
    if (g_dec_hist_sel > 0 && strcmp(obs[i].ip, g_mon_ips[g_dec_hist_sel - 1]) != 0)
      continue;
    if (g_dec_vis_filter[0] && !dui_ci_contains(obs[i].domain, g_dec_vis_filter) &&
        !dui_ci_contains(obs[i].ip, g_dec_vis_filter))
      continue;

    int ry = g_dec_hrow[i];
    int rh = g_dec_hrow_rh[i];
    if (ry + rh < list_top || ry > list_top + list_h) continue;

    int open = dui_exp_has(obs[i].ip, obs[i].domain);
    Rectangle row = {(float)(x + 10), (float)ry, (float)(w - 20), 21};
    if (open)
      DrawRectangleRounded(row, 0.12f, 3, ui_alpha(COLOR_GREEN, 16));
    int hov = !over_dd && CheckCollisionPointRec(mp, row);
    if (hov)
      DrawRectangleRounded(row, 0.12f, 3, ui_alpha(COLOR_PANEL_HOVER, 170));

    dui_chevron((float)(row.x + 5), (float)(ry + 7), open,
                open ? COLOR_GREEN : COLOR_TEXT_DIM);
    DrawTextC(obs[i].ip, (int)row.x + 18, (int)row.y + 6, 9, COLOR_TEXT_SEC);
    int domw = w - 430;
    if (domw < 60) domw = 60;
    dui_draw_clipped(obs[i].domain, (int)row.x + 138, (int)row.y + 6, domw,
                     10, obs[i].blocked ? COLOR_RED : COLOR_TEXT);
    snprintf(b, sizeof(b), "x%lu", obs[i].count);
    DrawTextC(b, x + w - 250, ry + 6, 8, COLOR_TEXT_DIM);
    if (obs[i].blocked)
      DrawTextC("BLOK", x + w - 200, ry + 6, 8, COLOR_RED);

    Rectangle bb = {(float)(x + w - 130), (float)(ry + 3), 96, 16};
    int blocked = obs[i].blocked;
    if (!over_dd &&
        dui_mini_button(bb, blocked ? "ENGELI AC" : "BLOKLA",
                         blocked ? COLOR_AMBER : COLOR_RED,
                         !g_dec_job.thread_live)) {
      if (blocked) {
        decider_unblock_observed(obs[i].ip, obs[i].domain);
        dui_statusf("%s -> %s acildi.", obs[i].domain, obs[i].ip);
      } else {
        decider_block_observed(obs[i].ip, obs[i].domain, g_dec_mode);
        dui_statusf("%s -> %s bloklandi.", obs[i].domain, obs[i].ip);
      }
    }

    if (open) dui_exp_draw(x, w, ry, obs[i].ip, obs[i].domain);
  }
  EndScissorMode();
  draw_custom_scrollbar((float)(x + w - 9), (float)list_top, 7.0f,
                        (float)list_h, content_h2, &g_dec_hist_scroll);

  if (g_dec_status[0])
    dui_draw_clipped(g_dec_status, x + 12, y + h - 18, w - 24, 9,
                      (GetTime() - g_dec_status_ts < 8.0) ? COLOR_TEXT_SEC
                                                         : COLOR_TEXT_DIM);

  /* IP secim listesi en ustte */
  if (g_dec_hist_open) {
    int items = g_mon_count + 1;
    int fullh = items * 22;
    float dmax = (float)fullh - (dd.height - 8);
    if (dmax < 0) dmax = 0;
    if (CheckCollisionPointRec(GetMousePosition(), dd)) {
      g_dec_hist_dd_scroll -= GetMouseWheelMove() * 22.0f;
      if (g_dec_hist_dd_scroll < 0) g_dec_hist_dd_scroll = 0;
      if (g_dec_hist_dd_scroll > dmax) g_dec_hist_dd_scroll = dmax;
    }
    DrawRectangleRounded(dd, 0.05f, 4, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(dd, 0.05f, 4, 1.0f,
                                ui_alpha(COLOR_ACCENT, 130));
    BeginScissorModeScaled((int)dd.x + 1, (int)dd.y + 1, (int)dd.width - 2,
                           (int)dd.height - 2);
    int ry = (int)dd.y + 4 - (int)g_dec_hist_dd_scroll;
    for (int i = 0; i < items; i++) {
      const char *lbl = (i == 0) ? "Tum IP'ler" : g_mon_ips[i - 1];
      Rectangle ir = {(float)(dd.x + 2), (float)ry, (float)(dd.width - 4), 22};
      int ih = CheckCollisionPointRec(GetMousePosition(), ir);
      if (i == g_dec_hist_sel)
        DrawRectangleRounded(ir, 0.1f, 3, ui_alpha(COLOR_GREEN, 28));
      else if (ih)
        DrawRectangleRounded(ir, 0.1f, 3, COLOR_PANEL_HOVER);
      DrawTextC(lbl, (int)ir.x + 8, (int)ir.y + 6, 9,
                i == g_dec_hist_sel ? COLOR_GREEN : COLOR_TEXT);
      if (ih && mclick) {
        g_dec_hist_sel = i;
        g_dec_hist_open = 0;
        g_dec_hist_scroll = 0;
      }
      ry += 22;
    }
    EndScissorMode();
    if (dmax > 0)
      draw_custom_scrollbar((float)(dd.x + dd.width - 8), dd.y + 4, 6.0f,
                            dd.height - 8, (float)fullh, &g_dec_hist_dd_scroll);

    if (mclick && !CheckCollisionPointRec(GetMousePosition(), dd) &&
        !CheckCollisionPointRec(GetMousePosition(), db))
      g_dec_hist_open = 0;
  }
}

/* ------------------------------------------------------------------ */
void draw_panel_decider(int W, int H) {
  dui_job_reap();
  dui_prune_sel();

  int y0 = 86;
  /* Alt sekmeler SENTINEL ile ayni ortak subtab_bar() bilesenini kullanir:
   * metne gore kompakt genislik, sola yasli, cerceveli aktif gosterge. */
  const char *labels[3] = {"BLOCKLIST", "RATE LIMITER", "HISTORY"};
  Color cols[3] = {COLOR_RED, COLOR_CYAN, COLOR_GREEN};
  int hit = subtab_bar(16, y0, labels, cols, 3, g_dec_subtab);
  if (hit >= 0) {
    g_dec_subtab = hit;
    g_dec_hist_open = 0;
    g_dec_rl_down_active = 0;
    g_dec_rl_up_active = 0;
  }

  int en = decider_is_enabled();
  char b[96];
  snprintf(b, sizeof(b), "%d kural", decider_rule_count());
  DrawTextC(b, W - 200, y0 + 8, 9, COLOR_TEXT_SEC);
  draw_led((float)(W - 128), (float)(y0 + 13), 3.0f,
           en ? COLOR_GREEN : COLOR_RED, en);
  DrawTextC(en ? "ACIK" : "KAPALI", W - 120, y0 + 8, 9,
            en ? COLOR_GREEN : COLOR_TEXT_DIM);
  if (dui_mini_button((Rectangle){(float)(W - 66), (float)(y0 + 4), 50, 18},
                       en ? "Kapat" : "Ac", en ? COLOR_RED : COLOR_GREEN, 1)) {
    decider_set_enabled(!en);
    dui_status_set(en ? "Decider kapatildi." : "Decider acildi.");
  }

  int py = y0 + 34;
  int ph = H - py - 12;
  if (g_dec_subtab == 0) dui_draw_blocklist(16, py, W - 32, ph);
  else if (g_dec_subtab == 1) dui_draw_ratelimit(16, py, W - 32, ph);
  else dui_draw_history(16, py, W - 32, ph);
}
