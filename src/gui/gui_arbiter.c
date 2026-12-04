/*
 * gui_arbiter.c — ARBITER (Site Engelleme, Hiz Sinirlama ve Ziyaret Gecmisi)
 *
 * Ashwire arayuz modulu — Sonar/Audit 2-bolgeli tasarim dili:
 *   Ust  : Yalin subtab_bar (BLOCKLIST · RATE LIMITER · HISTORY)
 *   Sol  : Paylasilan ARBITER motor kontrolu (ACIK/KAPALI, RAW/iptables,
 *          Sinkhole/RST/ICMP/DROP telemetrisi) + ortak Hedef IP secimi
 *   Sag  : Aktif alt sekmenin calisma alani:
 *            - BLOCKLIST    : Kural olusturma (Site/Mod/Sinkhole) + Siteler/IP'ler
 *                             gorunum gecisli aktif kurallar (mod + hit sayaci)
 *            - RATE LIMITER : Hiz siniri + hizli on-ayarlar + tc/HTB tablosu
 *            - HISTORY      : Yontem filtreli canli gozlemler + olay gecmisi
 */
#include "gui_internal.h"

#define ARB_UI_SEL_MAX 128

typedef struct {
  char ip[ARB_IP_LEN];
  char domain[ARB_DOMAIN_LEN];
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
  char current[ARB_IP_LEN + ARB_DOMAIN_LEN + 8];
  double started;
} DecUiJob;

/* ===== Modul durumu ===== */
static int   g_dec_subtab    = 0; /* 0=blocklist 1=ratelimit 2=history */
static int   g_dec_blk_view  = 0; /* 0=Siteler, 1=IP'ler */
static char  g_dec_domain[ARB_DOMAIN_LEN] = {0};
static int   g_dec_domain_active = 0;
static int   g_dec_mode      = ARB_MODE_BOTH;
static char  g_dec_sinkhole[ARB_IP_LEN] = "0.0.0.0";
static int   g_dec_sinkhole_active = 0;

static char  g_dec_sel_ips[ARB_UI_SEL_MAX][MAX_IP_LEN];
static int   g_dec_sel_count = 0;
static char  g_dec_ip_filter[64] = {0};
static int   g_dec_ip_filter_active = 0;
static float g_dec_scroll_ips = 0.0f;

static char  g_dec_dom_filter[64] = {0};
static int   g_dec_dom_filter_active = 0;
static float g_dec_scroll_doms = 0.0f;
static char  g_dec_open_dom[ARB_DOMAIN_LEN] = {0};
static char  g_dec_unb_ips[ARB_UI_SEL_MAX][MAX_IP_LEN];
static int   g_dec_unb_count = 0;

static char  g_dec_vis_filter[64] = {0};
static int   g_dec_vis_filter_active = 0;
static int   g_dec_hist_method = 0; /* 0=Tumu, 1=DNS, 2=SNI/HTTP, 3=QUIC, 4=Engelli */
static float g_dec_hist_scroll = 0.0f;
static int   g_dec_hist_sel = 0;    /* 0=Tum IP'ler, >0=g_mon_ips[sel-1] */

static char  g_dec_status[224] = {0};
static double g_dec_status_ts = 0.0;

static ArbiterRule g_dec_rules_snap[ARB_MAX_RULES];
static int         g_dec_snap_n = 0;
static char        g_dec_dom_list[ARB_MAX_RULES][ARB_DOMAIN_LEN];
static char        g_dec_rule_ips[ARB_MAX_RULES][ARB_IP_LEN];
static DecUiJob    g_dec_job = { .lock = PTHREAD_MUTEX_INITIALIZER };

/* Rate Limiter durumu */
static ArbiterRateLimitRule g_dec_rl_snap[ARB_RL_MAX];
static int   g_dec_rl_n = 0;
static int   g_dec_rl_total = 0;
static char  g_dec_rl_down[16] = "20";
static char  g_dec_rl_up[16]   = "5";
static int   g_dec_rl_down_active = 0;
static int   g_dec_rl_up_active   = 0;
static float g_dec_rl_scroll = 0.0f;

/* Motor istatistik onbellegi */
static ArbiterStats g_arb_stats;
static double       g_arb_stats_ts = -10.0;

/* History + Blocklist genisleme durumu */
#define DUI_EXP_MAX    64
#define DUI_EXP_STEP   20
#define DUI_EXP_INDENT 28
#define DUI_EXP_LINE_H 15
#define DUI_EXP_HEAD_H 14
#define DUI_EXP_PAD    6

typedef struct {
  char ip[MAX_IP_LEN];
  char domain[ARB_DOMAIN_LEN];
  int  shown;
} DecUiExp;

static DecUiExp g_dec_exp[DUI_EXP_MAX];
static int      g_dec_exp_count = 0;
static int      g_dec_hrow[ARB_OBS_MAX];
static int      g_dec_hrow_rh[ARB_OBS_MAX];

static DecUiExp g_blk_exp[DUI_EXP_MAX];
static int      g_blk_exp_n = 0;

/* ===== Yardimcilar ===== */
static void dui_unfocus_all(void) {
  g_dec_domain_active     = 0;
  g_dec_sinkhole_active   = 0;
  g_dec_ip_filter_active  = 0;
  g_dec_dom_filter_active = 0;
  g_dec_vis_filter_active = 0;
  g_dec_rl_down_active    = 0;
  g_dec_rl_up_active      = 0;
}

static void dui_status_set(const char *msg) {
  if (!msg) msg = "";
  snprintf(g_dec_status, sizeof(g_dec_status), "%s", msg);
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
  if (!needle || !needle[0]) return 1;
  if (!hay || !hay[0]) return 0;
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
  if (g_dec_sel_count >= ARB_UI_SEL_MAX) return -1;
  snprintf(g_dec_sel_ips[g_dec_sel_count], MAX_IP_LEN, "%.45s", ip);
  g_dec_sel_count++;
  return 1;
}

void gui_arbiter_focus_ip(const char *ip) {
  if (!ip || !ip[0]) return;
  g_dec_sel_count = 0;
  dui_sel_add(ip);
  g_active_tab = TAB_ARBITER;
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
  if (g_dec_unb_count >= ARB_UI_SEL_MAX) return;
  snprintf(g_dec_unb_ips[g_dec_unb_count], MAX_IP_LEN, "%.45s", ip);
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
  int n = 0, rc = arbiter_rule_count();
  if (rc > ARB_MAX_RULES) rc = ARB_MAX_RULES;
  for (int i = 0; i < rc && n < ARB_MAX_RULES; i++)
    if (arbiter_get_rule(i, &g_dec_rules_snap[n]) == 0) n++;
  g_dec_snap_n = n;
  return n;
}

static int dui_ip_site_count(const char *ip) {
  int n = 0;
  for (int i = 0; i < g_dec_snap_n; i++)
    if (strcmp(g_dec_rules_snap[i].ip, ip) == 0) n++;
  return n;
}

static unsigned long dui_ip_hit_sum(const char *ip) {
  unsigned long h = 0;
  for (int i = 0; i < g_dec_snap_n; i++)
    if (strcmp(g_dec_rules_snap[i].ip, ip) == 0) h += g_dec_rules_snap[i].hits;
  return h;
}

static int dui_dom_ip_count(const char *dom) {
  int n = 0;
  for (int i = 0; i < g_dec_snap_n; i++)
    if (strcmp(g_dec_rules_snap[i].domain, dom) == 0) n++;
  return n;
}

static unsigned long dui_dom_hit_sum(const char *dom) {
  unsigned long h = 0;
  for (int i = 0; i < g_dec_snap_n; i++)
    if (strcmp(g_dec_rules_snap[i].domain, dom) == 0) h += g_dec_rules_snap[i].hits;
  return h;
}

static int dui_cmp_dom(const void *a, const void *b) {
  return strcmp((const char *)a, (const char *)b);
}

static int dui_dom_list_build(void) {
  int c = 0;
  for (int i = 0; i < g_dec_snap_n; i++) {
    int f = 0;
    for (int k = 0; k < c; k++)
      if (strcmp(g_dec_dom_list[k], g_dec_rules_snap[i].domain) == 0) { f = 1; break; }
    if (f) continue;
    snprintf(g_dec_dom_list[c], ARB_DOMAIN_LEN, "%s", g_dec_rules_snap[i].domain);
    c++;
  }
  qsort(g_dec_dom_list, (size_t)c, ARB_DOMAIN_LEN, dui_cmp_dom);
  return c;
}

static int dui_rule_ip_list_build(void) {
  int c = 0;
  for (int i = 0; i < g_dec_snap_n; i++) {
    int f = 0;
    for (int k = 0; k < c; k++)
      if (strcmp(g_dec_rule_ips[k], g_dec_rules_snap[i].ip) == 0) { f = 1; break; }
    if (f) continue;
    snprintf(g_dec_rule_ips[c], ARB_IP_LEN, "%.45s", g_dec_rules_snap[i].ip);
    c++;
  }
  qsort(g_dec_rule_ips, (size_t)c, ARB_IP_LEN, dui_cmp_dom);
  return c;
}

static const char *dui_mode_label(int mode) {
  if (mode == ARB_MODE_SINKHOLE) return "DNS";
  if (mode == ARB_MODE_RST)      return "RST";
  return "İKİSİ";
}

static Color dui_mode_color(int mode) {
  if (mode == ARB_MODE_SINKHOLE) return COLOR_SOFT_ORANGE;
  if (mode == ARB_MODE_RST)      return COLOR_ORANGE;
  return COLOR_RED;
}

/* ---- Arka plan islem (birebir korunur) ---- */
static void *dui_job_worker(void *arg) {
  DecUiJob *j = (DecUiJob *)arg;
  for (int i = 0; i < j->total; i++) {
    if (j->cancel) break;
    DecUiOp *o = &j->ops[i];
    pthread_mutex_lock(&j->lock);
    snprintf(j->current, sizeof(j->current), "%s → %s", o->domain, o->ip);
    pthread_mutex_unlock(&j->lock);

    if (j->op == 0) {
      int existed = (arbiter_find_rule(o->ip, o->domain) >= 0);
      int r = arbiter_add_rule(o->ip, o->domain, j->mode);
      if (r >= 0) {
        if (existed) __sync_add_and_fetch(&j->skipped, 1);
        else __sync_add_and_fetch(&j->ok, 1);
      } else {
        __sync_add_and_fetch(&j->failed, 1);
      }
    } else {
      int idx = arbiter_find_rule(o->ip, o->domain);
      if (idx >= 0) {
        if (arbiter_remove_rule(idx) == 0)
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
    dui_status_set("İşlem başlatılamadı.");
    return -1;
  }
  g_dec_job.thread_live = 1;
  dui_statusf("%s başladı (0/%d)...", op ? "Kaldırma" : "Ban", total);
  return 0;
}

static void dui_job_reap(void) {
  if (!g_dec_job.thread_live || !g_dec_job.done) return;
  pthread_join(g_dec_job.th, NULL);

  int op, ok, skipped, failed, processed, total, canceled;
  pthread_mutex_lock(&g_dec_job.lock);
  op        = g_dec_job.op;
  ok        = g_dec_job.ok;
  skipped   = g_dec_job.skipped;
  failed    = g_dec_job.failed;
  processed = g_dec_job.processed;
  total     = g_dec_job.total;
  canceled  = g_dec_job.cancel;
  pthread_mutex_unlock(&g_dec_job.lock);

  g_dec_job.thread_live = 0;
  g_dec_job.active = 0;
  free(g_dec_job.ops);
  g_dec_job.ops = NULL;

  if (canceled) {
    dui_statusf("İptal edildi (%d/%d).", processed, total);
  } else if (op == 0) {
    dui_statusf("Ban tamam: %d eklendi, %d zaten vardı, %d hata.",
                ok, skipped, failed);
  } else {
    dui_statusf("Kaldırma tamam: %d kaldırıldı, %d bulunamadı, %d hata.",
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

/* ---- Blocklist islemleri ---- */
static int dui_do_ban(void) {
  if (g_dec_job.thread_live) {
    dui_status_set("İşlem sürüyor, bitmesini bekleyin.");
    return -1;
  }
  char dom[ARB_DOMAIN_LEN];
  snprintf(dom, sizeof(dom), "%s", g_dec_domain);
  dui_trim(dom);
  dui_lower(dom);
  if (!dom[0]) {
    dui_status_set("Önce site adını yazın.");
    return -1;
  }
  int nip = dui_sel_count_cur();
  if (nip <= 0) {
    dui_status_set("Soldaki listeden en az bir IP işaretleyin.");
    return -1;
  }
  if (arbiter_rule_count() >= ARB_MAX_RULES) {
    dui_statusf("Kural sınırı dolu (%d).", ARB_MAX_RULES);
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
    snprintf(ops[k].ip, ARB_IP_LEN, "%.45s", ip);
    snprintf(ops[k].domain, ARB_DOMAIN_LEN, "%s", dom);
    k++;
  }
  if (dui_job_launch(ops, k, 0, g_dec_mode) == 0) {
    snprintf(g_dec_open_dom, sizeof(g_dec_open_dom), "%s", dom);
    g_dec_domain[0] = '\0';
  }
  return 0;
}

static int dui_do_unban(void) {
  if (g_dec_job.thread_live) {
    dui_status_set("İşlem sürüyor, bitmesini bekleyin.");
    return -1;
  }
  if (!g_dec_open_dom[0] || g_dec_unb_count <= 0) {
    dui_status_set("Siteden kaldırılacak IP işaretleyin.");
    return -1;
  }
  DecUiOp *ops = (DecUiOp *)malloc((size_t)g_dec_unb_count * sizeof(DecUiOp));
  if (!ops) {
    dui_status_set("Bellek yetersiz.");
    return -1;
  }
  for (int i = 0; i < g_dec_unb_count; i++) {
    snprintf(ops[i].ip, ARB_IP_LEN, "%.45s", g_dec_unb_ips[i]);
    snprintf(ops[i].domain, ARB_DOMAIN_LEN, "%s", g_dec_open_dom);
  }
  int n = g_dec_unb_count;
  if (dui_job_launch(ops, n, 1, g_dec_mode) == 0) g_dec_unb_count = 0;
  return 0;
}

static void dui_remove_one(const char *ip, const char *domain) {
  if (g_dec_job.thread_live) {
    dui_status_set("İşlem sürüyor, bitmesini bekleyin.");
    return;
  }
  int idx = arbiter_find_rule(ip, domain);
  if (idx < 0) {
    dui_status_set("Kural bulunamadı.");
    return;
  }
  if (arbiter_remove_rule(idx) == 0)
    dui_statusf("%s → %s kaldırıldı.", domain, ip);
  else
    dui_status_set("Kural kaldırılamadı.");
}

/* ---- Cizim kucuk yardimcilari ---- */
static int dui_check(Rectangle r, int on, Color col) {
  int hov = CheckCollisionPointRec(GetMousePosition(), r);
  DrawRectangleRounded(r, 0.25f, 3,
                       on ? ui_alpha(col, 68) : (Color){255, 255, 255, 10});
  DrawRectangleRoundedLinesEx(r, 0.25f, 3, 1.0f,
                              on ? col : ui_alpha(COLOR_BORDER, hov ? 220 : 155));
  if (on) {
    DrawLineEx((Vector2){r.x + 2.5f, r.y + r.height * 0.52f},
               (Vector2){r.x + r.width * 0.44f, r.y + r.height - 2.8f},
               1.6f, COLOR_TEXT);
    DrawLineEx((Vector2){r.x + r.width * 0.44f, r.y + r.height - 2.8f},
               (Vector2){r.x + r.width - 2.4f, r.y + 2.6f},
               1.6f, COLOR_TEXT);
  }
  return hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
}

static void dui_chevron(float cx, float cy, int open, Color c) {
  if (open)
    DrawTriangle((Vector2){cx, cy}, (Vector2){cx + 7.0f, cy},
                 (Vector2){cx + 3.5f, cy + 5.5f}, c);
  else
    DrawTriangle((Vector2){cx, cy}, (Vector2){cx, cy + 7.0f},
                 (Vector2){cx + 5.5f, cy + 3.5f}, c);
}

static void dui_progress_bar(Rectangle r, float pct, Color col) {
  if (pct < 0) pct = 0;
  if (pct > 1) pct = 1;
  DrawRectangleRounded(r, 0.5f, 4, (Color){255, 255, 255, 16});
  if (pct > 0.001f)
    DrawRectangleRounded((Rectangle){r.x, r.y, r.width * pct, r.height},
                         0.5f, 4, col);
}

/* ---- Rate Limiter yardimcilari ---- */
static int dui_rl_find(const char *ip, ArbiterRateLimitRule *out) {
  for (int i = 0; i < g_dec_rl_n; i++) {
    if (strcmp(g_dec_rl_snap[i].target_ip, ip) != 0) continue;
    if (out) *out = g_dec_rl_snap[i];
    return 1;
  }
  return 0;
}

static void dui_rl_fmt(char *out, size_t n, int kbps) {
  if (kbps <= 0) snprintf(out, n, "Sınırsız");
  else if (kbps >= 1000) snprintf(out, n, "%.1f Mbit", (double)kbps / 1000.0);
  else snprintf(out, n, "%d kbit", kbps);
}

static const char *dui_rl_err_short(int code) {
  switch (code) {
    case ARB_RL_ERR_TC:       return "tc yok";
    case ARB_RL_ERR_IPTABLES: return "iptables yok";
    case ARB_RL_ERR_IFACE:    return "arayüz yok";
    case ARB_RL_ERR_IFB:      return "ifb yok";
    case ARB_RL_ERR_ARGS:     return "geçersiz IP";
    case ARB_RL_ERR_FULL:     return "tablo dolu";
    default:                  return "hata";
  }
}

static int dui_rl_input_kbps(const char *txt) {
  double v = atof(txt);
  if (v < 0) v = 0;
  if (v > 100000.0) v = 100000.0;
  return (int)(v * 1000.0 + 0.5);
}

static int dui_rl_sel_limited(void) {
  int n = 0;
  ArbiterRateLimitRule r;
  for (int i = 0; i < g_mon_count; i++) {
    if (!dui_sel_has(g_mon_ips[i])) continue;
    if (arbiter_ratelimit_get(g_mon_ips[i], &r) &&
        (r.down_kbps > 0 || r.up_kbps > 0)) n++;
  }
  return n;
}

static void dui_rl_apply_selected(void) {
  int dk = dui_rl_input_kbps(g_dec_rl_down);
  int uk = dui_rl_input_kbps(g_dec_rl_up);
  if (dk <= 0 && uk <= 0) {
    dui_status_set("İndirme veya yükleme değeri girin (Mbit).");
    return;
  }
  const char *ips[ARB_UI_SEL_MAX];
  int n = 0;
  for (int i = 0; i < g_mon_count && n < ARB_UI_SEL_MAX; i++)
    if (dui_sel_has(g_mon_ips[i])) ips[n++] = g_mon_ips[i];
  if (n == 0) {
    dui_status_set("Önce soldaki listeden IP işaretleyin.");
    return;
  }
  int rc = arbiter_ratelimit_apply_bulk(ips, n, dk, uk);
  if (rc == ARB_RL_OK)
    dui_statusf("%d IP'ye uygulandı: İND %.1f / YÜK %.1f Mbit",
                n, dk / 1000.0, uk / 1000.0);
  else
    dui_statusf("Limit uygulanamadı: %s", arbiter_ratelimit_strerror(rc));
}

static void dui_rl_remove_selected(void) {
  const char *ips[ARB_UI_SEL_MAX];
  int n = 0;
  ArbiterRateLimitRule r;
  for (int i = 0; i < g_mon_count && n < ARB_UI_SEL_MAX; i++) {
    if (!dui_sel_has(g_mon_ips[i])) continue;
    if (!arbiter_ratelimit_get(g_mon_ips[i], &r)) continue;
    ips[n++] = g_mon_ips[i];
  }
  if (n == 0) {
    dui_status_set("Seçili IP'lerde limit yok.");
    return;
  }
  arbiter_ratelimit_remove_bulk(ips, n);
  dui_statusf("%d IP'den hız limiti kaldırıldı.", n);
}

/* ---- Genisleme yardimcilari (Blocklist & History ayri) ---- */
static int blk_exp_find(const char *ip, const char *domain) {
  for (int i = 0; i < g_blk_exp_n; i++)
    if (strcmp(g_blk_exp[i].ip, ip) == 0 &&
        strcmp(g_blk_exp[i].domain, domain) == 0) return i;
  return -1;
}
static int  dui_blk_ip_open(const char *ip)  { return blk_exp_find(ip, "") >= 0; }
static int  dui_blk_dom_open(const char *d)  { return blk_exp_find("", d) >= 0; }
static void blk_exp_toggle(const char *ip, const char *domain) {
  int i = blk_exp_find(ip, domain);
  if (i >= 0) {
    for (int k = i; k < g_blk_exp_n - 1; k++) g_blk_exp[k] = g_blk_exp[k + 1];
    g_blk_exp_n--;
    return;
  }
  if (g_blk_exp_n >= DUI_EXP_MAX) {
    for (int k = 1; k < g_blk_exp_n; k++) g_blk_exp[k - 1] = g_blk_exp[k];
    g_blk_exp_n--;
  }
  DecUiExp *e = &g_blk_exp[g_blk_exp_n++];
  memset(e, 0, sizeof(*e));
  snprintf(e->ip, sizeof(e->ip), "%.45s", ip);
  snprintf(e->domain, sizeof(e->domain), "%.159s", domain);
}
static void dui_blk_ip_toggle(const char *ip) { blk_exp_toggle(ip, ""); }
static void dui_blk_dom_toggle(const char *d) { blk_exp_toggle("", d); }

static int dui_exp_find(const char *ip, const char *domain) {
  for (int i = 0; i < g_dec_exp_count; i++)
    if (strcmp(g_dec_exp[i].ip, ip) == 0 &&
        strcmp(g_dec_exp[i].domain, domain) == 0) return i;
  return -1;
}
static int  dui_exp_has(const char *ip, const char *domain)   { return dui_exp_find(ip, domain) >= 0; }
static int  dui_exp_shown(const char *ip, const char *domain) {
  int i = dui_exp_find(ip, domain);
  return i >= 0 ? g_dec_exp[i].shown : 0;
}
static void dui_exp_clear(void) { g_dec_exp_count = 0; }
static void dui_exp_toggle(const char *ip, const char *domain) {
  int i = dui_exp_find(ip, domain);
  if (i >= 0) {
    for (int k = i; k < g_dec_exp_count - 1; k++) g_dec_exp[k] = g_dec_exp[k + 1];
    g_dec_exp_count--;
    return;
  }
  if (g_dec_exp_count >= DUI_EXP_MAX) {
    for (int k = 1; k < g_dec_exp_count; k++) g_dec_exp[k - 1] = g_dec_exp[k];
    g_dec_exp_count--;
  }
  DecUiExp *e = &g_dec_exp[g_dec_exp_count++];
  memset(e, 0, sizeof(*e));
  snprintf(e->ip, sizeof(e->ip), "%.45s", ip);
  snprintf(e->domain, sizeof(e->domain), "%.159s", domain);
  e->shown = DUI_EXP_STEP;
}
static void dui_exp_more(const char *ip, const char *domain) {
  int i = dui_exp_find(ip, domain);
  if (i >= 0 && g_dec_exp[i].shown < ARBITER_OBS_EVENT_CAP)
    g_dec_exp[i].shown += DUI_EXP_STEP;
}
static int dui_exp_rows(int shown, int stored) {
  int rows = shown < stored ? shown : stored;
  return rows > 0 ? rows : 0;
}
static int dui_exp_detail_h(int stored, int shown, int hits) {
  int h = DUI_EXP_PAD + DUI_EXP_HEAD_H + dui_exp_rows(shown, stored) * DUI_EXP_LINE_H;
  if (shown < stored) h += 22;
  if (hits > stored)  h += 14;
  return h + DUI_EXP_PAD;
}
static Rectangle dui_exp_more_rect(int x, int row_y, int stored, int shown) {
  int dy = row_y + 24;
  int by = dy + DUI_EXP_PAD + DUI_EXP_HEAD_H +
           dui_exp_rows(shown, stored) * DUI_EXP_LINE_H;
  return (Rectangle){(float)(x + 10 + DUI_EXP_INDENT), (float)(by + 4),
                     148.0f, 17.0f};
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

static const char *dui_obs_method_label(ArbiterObsMethod m) {
  switch (m) {
    case ARBITER_OBS_METHOD_DNS:  return "DNS";
    case ARBITER_OBS_METHOD_QUIC: return "QUIC";
    case ARBITER_OBS_METHOD_SNI:
    default:                      return "TLS SNI";
  }
}

static Color dui_obs_method_color(ArbiterObsMethod m) {
  switch (m) {
    case ARBITER_OBS_METHOD_DNS:  return COLOR_SOFT_ORANGE;
    case ARBITER_OBS_METHOD_QUIC: return COLOR_ACCENT2;
    case ARBITER_OBS_METHOD_SNI:
    default:                      return COLOR_GREEN;
  }
}

static const char *dui_obs_kind_label(unsigned char kind) {
  switch (kind) {
    case DOMAIN_KIND_DNS:  return "DNS";
    case DOMAIN_KIND_QUIC: return "QUIC";
    case DOMAIN_KIND_HTTP: return "HTTP";
    case DOMAIN_KIND_SNI:  return "TLS SNI";
    default:               return "OBS";
  }
}

static Color dui_obs_kind_color(unsigned char kind) {
  switch (kind) {
    case DOMAIN_KIND_DNS:  return COLOR_SOFT_ORANGE;
    case DOMAIN_KIND_QUIC: return COLOR_ACCENT2;
    case DOMAIN_KIND_HTTP:
    case DOMAIN_KIND_SNI:  return COLOR_GREEN;
    default:               return COLOR_TEXT_DIM;
  }
}

/* ==================================================================
 *  SOL OMURGA: ARBITER MOTORU + PAYLASILAN HEDEF IP SECIMI
 * ================================================================== */
static void dui_draw_left_backbone(int x, int y, int w, int h) {
  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  int cx = x + 12;
  int cw = w - 24;
  int cy = y + 10;
  int mclick = IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
  int en = arbiter_is_enabled();

  /* Baslik + motor canli LED */
  DrawTextC("ARBITER", cx, cy, 12, COLOR_TEXT);
  {
    const char *st = en ? "AÇIK" : "KAPALI";
    Color sc = en ? COLOR_GREEN : COLOR_RED;
    int stw = ui_text_w(st, 7);
    int stx = x + w - 12 - stw;
    draw_led((float)(stx - 8), (float)(cy + 7), 2.8f, sc, en);
    DrawTextC(st, stx, cy + 3, 7, sc);
  }
  cy += 22;

  /* Global ac/kapa aksiyon butonu */
  if (ui_action_btn((Rectangle){(float)cx, (float)cy, (float)cw, 24.0f},
                    en ? "MOTORU KAPAT" : "MOTORU BAŞLAT",
                    en ? COLOR_RED : COLOR_GREEN, 1, 8)) {
    arbiter_set_enabled(!en);
    dui_status_set(en ? "Arbiter motoru kapatıldı." : "Arbiter motoru başlatıldı.");
  }
  cy += 32;

  /* --- 1. Motor Durumu & Telemetri (arbiter_get_stats) --- */
  {
    char khint[32];
    snprintf(khint, sizeof(khint), "%d kural", g_dec_snap_n);
    ui_section_header(cx, cy, cw, "MOTOR TELEMETRİSİ", COLOR_ACCENT, khint,
                      g_dec_snap_n > 0 ? COLOR_ACCENT2 : COLOR_TEXT_DIM);
  }
  cy += 14;

  {
    Rectangle mb = {(float)cx, (float)cy, (float)cw, 74.0f};
    DrawRectangleRounded(mb, 0.04f, 4, (Color){18, 18, 20, 255});
    DrawRectangleRoundedLinesEx(mb, 0.04f, 4, 1.0f, ui_alpha(COLOR_BORDER, 110));

    int colw = (cw - 20) / 2;
    int c1x = cx + 8;
    int c2x = cx + 12 + colw;

    /* Satir 1: RAW INJECT & IPTABLES durumu */
    draw_led((float)(c1x + 3), (float)(cy + 10), 2.5f,
             g_arb_stats.raw_ready ? COLOR_GREEN : COLOR_RED, 0);
    DrawTextC("RAW INJECT", c1x + 10, cy + 6, 7,
              g_arb_stats.raw_ready ? COLOR_GREEN : COLOR_RED);
    draw_led((float)(c2x + 3), (float)(cy + 10), 2.5f,
             g_arb_stats.fw_ready ? COLOR_GREEN : COLOR_RED, 0);
    DrawTextC("IPTABLES", c2x + 10, cy + 6, 7,
              g_arb_stats.fw_ready ? COLOR_GREEN : COLOR_RED);

    DrawRectangle(cx + 6, cy + 19, cw - 12, 1, ui_alpha(COLOR_BORDER, 70));

    char v1[24], v2[24], v3[24], v4[24], v5[24], v6[24];
    snprintf(v1, sizeof(v1), "%lu", g_arb_stats.sinkholed);
    snprintf(v2, sizeof(v2), "%lu", g_arb_stats.rst_sent);
    snprintf(v3, sizeof(v3), "%lu", g_arb_stats.icmp_sent);
    snprintf(v4, sizeof(v4), "%lu", g_arb_stats.fw_ip_rules);
    snprintf(v5, sizeof(v5), "%lu", g_arb_stats.fw_dns_rules);
    snprintf(v6, sizeof(v6), "%lu", g_arb_stats.observed);

    struct {
      const char *l1; const char *val1; Color col1;
      const char *l2; const char *val2; Color col2;
    } srows[3] = {
      { "Sinkhole",  v1, COLOR_SOFT_ORANGE, "TCP RST",  v2, COLOR_ACCENT },
      { "QUIC ICMP", v3, COLOR_ACCENT2,     "IP DROP",  v4, COLOR_RED },
      { "DNS DROP",  v5, COLOR_RED,         "Gözlem",   v6, COLOR_GREEN },
    };
    for (int i = 0; i < 3; i++) {
      int ry = cy + 24 + i * 16;
      DrawTextC(srows[i].l1, c1x, ry + 1, 7, COLOR_TEXT_DIM);
      DrawTextC(srows[i].val1, c1x + colw - ui_text_w(srows[i].val1, 8) - 4,
                ry, 8, srows[i].col1);
      DrawTextC(srows[i].l2, c2x, ry + 1, 7, COLOR_TEXT_DIM);
      DrawTextC(srows[i].val2, c2x + colw - ui_text_w(srows[i].val2, 8) - 2,
                ry, 8, srows[i].col2);
    }
  }
  cy += 84;

  /* --- 2. Ortak Hedef IP Listesi --- */
  int is_hist = (g_dec_subtab == 2);
  int nsel = dui_sel_count_cur();
  {
    char ihint[48];
    if (is_hist) {
      if (g_dec_hist_sel > 0 && g_dec_hist_sel <= g_mon_count)
        snprintf(ihint, sizeof(ihint), "%.20s", g_mon_ips[g_dec_hist_sel - 1]);
      else
        snprintf(ihint, sizeof(ihint), "Tümü (%d)", g_mon_count);
    } else {
      snprintf(ihint, sizeof(ihint), "%d / %d seçili", nsel, g_mon_count);
    }
    ui_section_header(cx, cy, cw,
                      is_hist ? "IP FİLTRESİ" : "HEDEF IP LİSTESİ",
                      COLOR_ACCENT2, ihint,
                      (is_hist ? (g_dec_hist_sel > 0 ? COLOR_GREEN : COLOR_TEXT_DIM)
                               : (nsel > 0 ? COLOR_ACCENT2 : COLOR_TEXT_DIM)));
  }
  cy += 14;

  /* Arama kutusu */
  {
    int has_f = (g_dec_ip_filter[0] != '\0');
    Rectangle clr = {(float)(cx + cw - 20), (float)cy, 20.0f, 22.0f};
    Rectangle sbox = {(float)cx, (float)cy, (float)(has_f ? cw - 24 : cw), 22.0f};
    if (mclick) {
      if (CheckCollisionPointRec(GetMousePosition(), sbox)) {
        dui_unfocus_all();
        g_dec_ip_filter_active = 1;
      } else {
        g_dec_ip_filter_active = 0;
      }
    }
    GuiTextBox(sbox, g_dec_ip_filter, (int)sizeof(g_dec_ip_filter),
               g_dec_ip_filter_active != 0);
    if (IsKeyPressed(KEY_ENTER) || IsKeyPressed(KEY_ESCAPE))
      g_dec_ip_filter_active = 0;
    if (!has_f && !g_dec_ip_filter_active)
      DrawTextC("IP ara...", cx + 7, cy + 7, 7, ui_alpha(COLOR_TEXT_DIM, 160));
    if (has_f && ui_action_btn(clr, "X", COLOR_RED, 1, 8)) {
      g_dec_ip_filter[0] = '\0';
      g_dec_ip_filter_active = 0;
      g_dec_scroll_ips = 0;
    }
  }
  cy += 27;

  /* Toplu secim veya Tum IP'ler cipi */
  if (is_hist) {
    if (ui_toggle_chip((Rectangle){(float)cx, (float)cy, (float)cw, 19.0f},
                       "TÜM İZLENEN IP'LER", g_dec_hist_sel == 0,
                       COLOR_GREEN, 1, 7)) {
      g_dec_hist_sel = 0;
      g_dec_hist_scroll = 0;
    }
  } else {
    int bw = (cw - 6) / 2;
    if (ui_action_btn((Rectangle){(float)cx, (float)cy, (float)bw, 19.0f},
                      "TÜMÜNÜ SEÇ", COLOR_ACCENT2, g_mon_count > 0, 7)) {
      g_dec_sel_count = 0;
      for (int i = 0; i < g_mon_count; i++) dui_sel_add(g_mon_ips[i]);
      dui_statusf("%d IP seçildi.", dui_sel_count_cur());
    }
    if (ui_action_btn((Rectangle){(float)(cx + bw + 6), (float)cy, (float)bw, 19.0f},
                      "SEÇİMİ TEMİZLE", COLOR_TEXT_DIM, g_dec_sel_count > 0, 7)) {
      g_dec_sel_count = 0;
      dui_status_set("Seçim temizlendi.");
    }
  }
  cy += 24;

  /* IP liste kutusu */
  int foot_h = 20;
  int list_h = (y + h - foot_h) - cy;
  if (list_h < 60) list_h = 60;
  Rectangle area = {(float)cx, (float)cy, (float)cw, (float)list_h};
  DrawRectangleRounded(area, 0.025f, 4, (Color){18, 18, 20, 255});
  DrawRectangleRoundedLinesEx(area, 0.025f, 4, 1.0f, ui_alpha(COLOR_BORDER, 115));

  int match_i[MON_LIST_MAX];
  int match_n = 0;
  for (int i = 0; i < g_mon_count; i++) {
    if (dui_ci_contains(g_mon_ips[i], g_dec_ip_filter)) match_i[match_n++] = i;
  }

  int row_h = 28;
  float content_h = (float)(match_n * row_h + 4);
  float max_sc = content_h - (float)list_h;
  if (max_sc < 0) max_sc = 0;
  if (g_dec_scroll_ips > max_sc) g_dec_scroll_ips = max_sc;
  if (g_dec_scroll_ips < 0) g_dec_scroll_ips = 0;
  if (CheckCollisionPointRec(GetMousePosition(), area) && max_sc > 0) {
    g_dec_scroll_ips -= GetMouseWheelMove() * 28.0f;
    if (g_dec_scroll_ips < 0) g_dec_scroll_ips = 0;
    if (g_dec_scroll_ips > max_sc) g_dec_scroll_ips = max_sc;
  }

  BeginScissorModeScaled(cx + 1, cy + 1, max_sc > 0 ? (cw - 8) : (cw - 2),
                         list_h - 2);
  if (g_mon_count == 0) {
    ui_clip_text(cx + 8, cy + 10, 8, COLOR_TEXT_DIM, cw - 16,
                 "İzleme listesi boş.");
    ui_clip_text(cx + 8, cy + 24, 7, ui_alpha(COLOR_TEXT_DIM, 160), cw - 16,
                 "Dashboard > TÜMÜNÜ EKLE ile doldurun.");
  } else if (match_n == 0) {
    ui_clip_text(cx + 8, cy + 10, 8, COLOR_TEXT_DIM, cw - 16,
                 "Aramayla eşleşen IP yok.");
  }

  for (int vi = 0; vi < match_n; vi++) {
    int idx = match_i[vi];
    const char *ip = g_mon_ips[idx];
    int ry = cy + 2 + vi * row_h - (int)g_dec_scroll_ips;
    if (ry + row_h < cy || ry > cy + list_h) continue;

    int rw_row = cw - (max_sc > 0 ? 12 : 6);
    Rectangle row = {(float)(cx + 3), (float)ry, (float)rw_row,
                     (float)(row_h - 2)};
    int hov = CheckCollisionPointRec(GetMousePosition(), row);
    int sel = is_hist ? (g_dec_hist_sel == idx + 1) : dui_sel_has(ip);

    if (sel) {
      Color sc = is_hist ? COLOR_GREEN : COLOR_ACCENT2;
      DrawRectangleRounded(row, 0.14f, 4, ui_alpha(sc, 26));
      DrawRectangleRoundedLinesEx(row, 0.14f, 4, 1.0f, ui_alpha(sc, 125));
      DrawRectangle((int)row.x + 1, ry + 4, 2, row_h - 10, sc);
    } else if (hov) {
      DrawRectangleRounded(row, 0.14f, 4, (Color){255, 255, 255, 10});
    } else if (vi & 1) {
      DrawRectangleRounded(row, 0.14f, 4, (Color){255, 255, 255, 3});
    }

    int text_x = (int)row.x + 24;
    if (is_hist) {
      DrawCircle((int)row.x + 11, ry + 13, 2.5f,
                 sel ? COLOR_GREEN : COLOR_TEXT_DIM);
      text_x = (int)row.x + 20;
      if (hov && mclick) {
        g_dec_hist_sel = sel ? 0 : (idx + 1);
        g_dec_hist_scroll = 0;
      }
    } else {
      Rectangle cb = {row.x + 6, row.y + 6, 13.0f, 13.0f};
      int over_cb = CheckCollisionPointRec(GetMousePosition(), cb);
      if (dui_check(cb, sel, COLOR_ACCENT2) || (hov && mclick && !over_cb)) {
        if (sel) dui_sel_del(ip);
        else     dui_sel_add(ip);
      }
    }

    /* Sag durum rozetleri: ban sayisi + hiz limiti */
    int right_lim = (int)(row.x + row.width) - 5;
    ArbiterRateLimitRule rl;
    if (dui_rl_find(ip, &rl) && (rl.error != 0 || rl.down_kbps > 0 || rl.up_kbps > 0)) {
      char rlb[24];
      Color rlc;
      if (rl.error != 0) {
        snprintf(rlb, sizeof(rlb), "HATA");
        rlc = COLOR_RED;
      } else {
        int limk = rl.down_kbps > 0 ? rl.down_kbps : rl.up_kbps;
        if (limk >= 1000) snprintf(rlb, sizeof(rlb), "%.0fM", limk / 1000.0);
        else              snprintf(rlb, sizeof(rlb), "%dk", limk);
        rlc = rl.applied ? COLOR_GREEN : COLOR_ACCENT2;
      }
      int pw = ui_text_w(rlb, 7) + 10;
      right_lim -= pw;
      ui_pill_badge(right_lim, ry + 7, rlb, 7, rlc);
      right_lim -= 4;
    }

    int bcnt = dui_ip_site_count(ip);
    if (bcnt > 0) {
      char bb[24];
      snprintf(bb, sizeof(bb), "%d ban", bcnt);
      int pw = ui_text_w(bb, 7) + 10;
      right_lim -= pw;
      ui_pill_badge(right_lim, ry + 7, bb, 7, COLOR_RED);
      right_lim -= 4;
    }

    ui_clip_text(text_x, ry + 8, 9, sel ? COLOR_TEXT : COLOR_TEXT_SEC,
                 right_lim - text_x, ip);
  }
  EndScissorMode();

  if (max_sc > 0)
    draw_custom_scrollbar((float)(cx + cw - 5), (float)cy, 5.0f, (float)list_h,
                          content_h, &g_dec_scroll_ips);

  /* Alt durum mesaji */
  const char *fmsg = g_dec_status[0]
                         ? g_dec_status
                         : "Kapsam: Dashboard İzleme Listesi";
  Color fcol = (g_dec_status[0] && (GetTime() - g_dec_status_ts < 8.0))
                   ? COLOR_ACCENT2
                   : COLOR_TEXT_DIM;
  ui_clip_text(cx, y + h - 14, 7, fcol, cw, fmsg);
}

/* ==================================================================
 *  ALT SEKME 0: BLOCKLIST (Kural Olusturma + Siteler/IP'ler Listesi)
 * ================================================================== */
static void dui_draw_blocklist_right(int x, int y, int w, int h) {
  int mclick = IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
  int nsel   = dui_sel_count_cur();

  /* --- Ust Kart: Kural Olusturma & Mod/Sinkhole Ayarlari --- */
  int job_on = g_dec_job.thread_live;
  int top_h  = job_on ? 124 : 98;
  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)top_h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  int cx = x + 12;
  int cw = w - 24;
  {
    char hint[48];
    snprintf(hint, sizeof(hint),
             nsel > 0 ? "%d seçili IP'ye uygulanır" : "soldan IP seçin", nsel);
    ui_section_header(cx, y + 10, cw, "SİTE ENGELLEME", COLOR_ACCENT, hint,
                      nsel > 0 ? COLOR_ACCENT2 : COLOR_TEXT_DIM);
  }

  /* Satir 1: Site / Wildcard + BANLA */
  int r1y = y + 28;
  int ban_w = 104;
  int lbl_w = 78;
  int in_x  = cx + lbl_w;
  int in_w  = cw - lbl_w - ban_w - 8;
  if (in_w < 100) in_w = 100;

  DrawTextC("Site / Kalıp:", cx, r1y + 7, 8, COLOR_TEXT_SEC);
  Rectangle in = {(float)in_x, (float)r1y, (float)in_w, 24.0f};
  if (mclick) {
    if (CheckCollisionPointRec(GetMousePosition(), in)) {
      dui_unfocus_all();
      g_dec_domain_active = 1;
    } else {
      g_dec_domain_active = 0;
    }
  }
  int entered = GuiTextBox(in, g_dec_domain, (int)sizeof(g_dec_domain),
                           g_dec_domain_active != 0);
  if (!g_dec_domain[0] && !g_dec_domain_active)
    ui_clip_text((int)in.x + 7, (int)in.y + 7, 8, ui_alpha(COLOR_TEXT_DIM, 155),
                 in_w - 14, "ör. instagram.com, *.youtube.com, *tiktok*");

  Rectangle bb = {(float)(in_x + in_w + 8), (float)r1y, (float)ban_w, 24.0f};
  if (ui_action_btn(bb, "BANLA", COLOR_RED,
                    !job_on && nsel > 0 && g_dec_domain[0] != '\0', 9))
    dui_do_ban();
  if (entered && g_dec_domain[0] && nsel > 0) dui_do_ban();

  /* Satir 2: Mod cipleri (DNS / RST / IKISI) + Sinkhole IP */
  int r2y = r1y + 32;
  DrawTextC("Mod:", cx, r2y + 6, 8, COLOR_TEXT_SEC);
  int modes[3]        = { ARB_MODE_SINKHOLE, ARB_MODE_RST, ARB_MODE_BOTH };
  const char *mlab[3] = { "DNS", "RST", "İKİSİ" };
  int mx = cx + lbl_w;
  for (int m = 0; m < 3; m++) {
    Rectangle r = {(float)(mx + m * 56), (float)r2y, 52.0f, 20.0f};
    if (ui_toggle_chip(r, mlab[m], g_dec_mode == modes[m], COLOR_ACCENT2, 1, 7))
      g_dec_mode = modes[m];
  }

  int sx = mx + 3 * 56 + 16;
  int slbl_w = ui_text_w("Sinkhole IP:", 8) + 8;
  if (sx + slbl_w + 110 <= x + w - 12) {
    DrawTextC("Sinkhole IP:", sx, r2y + 6, 8, COLOR_TEXT_SEC);
    Rectangle sbox = {(float)(sx + slbl_w), (float)r2y, 110.0f, 20.0f};
    if (mclick) {
      if (CheckCollisionPointRec(GetMousePosition(), sbox)) {
        dui_unfocus_all();
        g_dec_sinkhole_active = 1;
      } else {
        g_dec_sinkhole_active = 0;
      }
    }
    if (GuiTextBox(sbox, g_dec_sinkhole, (int)sizeof(g_dec_sinkhole),
                   g_dec_sinkhole_active != 0))
      arbiter_set_sinkhole_ip(g_dec_sinkhole);
  }

  /* Satir 3: Arka plan toplu islem cubugu */
  if (job_on) {
    int jy = r2y + 28;
    int processed = g_dec_job.processed;
    int total     = g_dec_job.total;
    float pct     = total > 0 ? (float)processed / (float)total : 0.0f;
    char cur[sizeof(g_dec_job.current)];
    pthread_mutex_lock(&g_dec_job.lock);
    snprintf(cur, sizeof(cur), "%s", g_dec_job.current);
    pthread_mutex_unlock(&g_dec_job.lock);

    char pb[280];
    snprintf(pb, sizeof(pb), "%d / %d  ·  %s", processed, total, cur);
    int cbtn_w = 58;
    ui_clip_text(cx, jy, 7, COLOR_TEXT_SEC, cw - cbtn_w - 10, pb);
    if (ui_action_btn((Rectangle){(float)(cx + cw - cbtn_w), (float)(jy - 2),
                                  (float)cbtn_w, 17.0f},
                      "İPTAL", COLOR_RED, 1, 7))
      g_dec_job.cancel = 1;
    dui_progress_bar((Rectangle){(float)cx, (float)(jy + 14),
                                 (float)(cw - cbtn_w - 10), 4.0f},
                     pct, COLOR_RED);
  }

  /* --- Alt Ana Panel: Aktif Kurallar (Siteler / IP'ler gecisli) --- */
  int ly = y + top_h + 10;
  int lh = h - top_h - 10;
  if (lh < 120) lh = 120;
  DrawRoundedPanel((Rectangle){(float)x, (float)ly, (float)w, (float)lh},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  /* Baslik + SİTELER / IP'LER gecisi + TÜMÜNÜ TEMİZLE */
  {
    int clr_w = ui_text_w("TÜMÜNÜ TEMİZLE", 7) + 16;
    Rectangle clr_btn = {(float)(x + w - 12 - clr_w), (float)(ly + 7),
                         (float)clr_w, 18.0f};
    if (ui_action_btn(clr_btn, "TÜMÜNÜ TEMİZLE", COLOR_RED,
                      !job_on && g_dec_snap_n > 0, 7)) {
      arbiter_clear_rules();
      g_blk_exp_n = 0;
      g_dec_open_dom[0] = '\0';
      g_dec_unb_count = 0;
      dui_status_set("Tüm engelleme kuralları temizlendi.");
    }

    int iw = ui_text_w("IP'LER", 7) + 16;
    int sw = ui_text_w("SİTELER", 7) + 16;
    Rectangle ib = {clr_btn.x - 8.0f - (float)iw, (float)(ly + 7), (float)iw, 18.0f};
    Rectangle sb = {ib.x - 4.0f - (float)sw, (float)(ly + 7), (float)sw, 18.0f};
    if (ui_toggle_chip(sb, "SİTELER", g_dec_blk_view == 0, COLOR_ACCENT2, 1, 7)) {
      g_dec_blk_view = 0;
      g_dec_scroll_doms = 0;
    }
    if (ui_toggle_chip(ib, "IP'LER", g_dec_blk_view == 1, COLOR_ACCENT2, 1, 7)) {
      g_dec_blk_view = 1;
      g_dec_scroll_doms = 0;
    }

    DrawRectangle(cx, ly + 11, 3, 9, COLOR_RED);
    DrawTextC("AKTİF KURALLAR", cx + 9, ly + 10, 9, COLOR_TEXT);
    int bx = cx + 9 + ui_text_w("AKTİF KURALLAR", 9) + 6;
    char cnt[24];
    snprintf(cnt, sizeof(cnt), "%d", g_dec_snap_n);
    if (bx + ui_text_w(cnt, 7) + 14 < (int)sb.x)
      ui_pill_badge(bx, ly + 8, cnt, 7,
                    g_dec_snap_n > 0 ? COLOR_RED : COLOR_TEXT_DIM);
  }

  DrawRectangle(x + 6, ly + 30, w - 12, 1, ui_alpha(COLOR_BORDER, 90));

  /* Kural arama kutusu */
  int sy = ly + 36;
  {
    int has_f = (g_dec_dom_filter[0] != '\0');
    Rectangle cl = {(float)(cx + cw - 20), (float)sy, 20.0f, 22.0f};
    Rectangle sr = {(float)cx, (float)sy, (float)(has_f ? cw - 24 : cw), 22.0f};
    if (mclick) {
      if (CheckCollisionPointRec(GetMousePosition(), sr)) {
        dui_unfocus_all();
        g_dec_dom_filter_active = 1;
      } else {
        g_dec_dom_filter_active = 0;
      }
    }
    GuiTextBox(sr, g_dec_dom_filter, (int)sizeof(g_dec_dom_filter),
               g_dec_dom_filter_active != 0);
    if (IsKeyPressed(KEY_ENTER) || IsKeyPressed(KEY_ESCAPE))
      g_dec_dom_filter_active = 0;
    if (!has_f && !g_dec_dom_filter_active)
      DrawTextC(g_dec_blk_view == 0 ? "Engelli site ara..."
                                    : "Engelli IP ara...",
                cx + 7, sy + 7, 7, ui_alpha(COLOR_TEXT_DIM, 160));
    if (has_f && ui_action_btn(cl, "X", COLOR_RED, 1, 8)) {
      g_dec_dom_filter[0] = '\0';
      g_dec_dom_filter_active = 0;
      g_dec_scroll_doms = 0;
    }
  }

  int list_top = sy + 28;
  int list_h   = (ly + lh - 10) - list_top;
  if (list_h < 40) list_h = 40;
  Rectangle area = {(float)cx, (float)list_top, (float)cw, (float)list_h};
  DrawRectangleRounded(area, 0.02f, 4, (Color){18, 18, 20, 255});
  DrawRectangleRoundedLinesEx(area, 0.02f, 4, 1.0f, ui_alpha(COLOR_BORDER, 100));

  if (g_dec_blk_view == 0) {
    /* ---- SİTELER görünümü (domain bazlı gruplama) ---- */
    int ndom = dui_dom_list_build();
    int content_h = 6;
    for (int i = 0; i < ndom; i++) {
      const char *d = g_dec_dom_list[i];
      if (!dui_ci_contains(d, g_dec_dom_filter)) continue;
      content_h += 30;
      if (dui_blk_dom_open(d)) {
        int c = dui_dom_ip_count(d);
        content_h += (c > 0 ? c : 1) * 26 + 32;
      }
    }
    float max_sc = (float)content_h - (float)list_h;
    if (max_sc < 0) max_sc = 0;
    if (g_dec_scroll_doms > max_sc) g_dec_scroll_doms = max_sc;
    if (g_dec_scroll_doms < 0) g_dec_scroll_doms = 0;
    if (CheckCollisionPointRec(GetMousePosition(), area) && max_sc > 0) {
      g_dec_scroll_doms -= GetMouseWheelMove() * 28.0f;
      if (g_dec_scroll_doms < 0) g_dec_scroll_doms = 0;
      if (g_dec_scroll_doms > max_sc) g_dec_scroll_doms = max_sc;
    }

    BeginScissorModeScaled(cx + 1, list_top + 1,
                           max_sc > 0 ? (cw - 8) : (cw - 2), list_h - 2);
    int yy = list_top + 3 - (int)g_dec_scroll_doms;
    if (ndom == 0) {
      ui_clip_text(cx + 10, list_top + 12, 8, COLOR_TEXT_DIM, cw - 20,
                   "Henüz kural yok. Soldan IP seçip yukarıdan site adı yazarak BANLA'ya basın.");
    }

    int row_w = cw - (max_sc > 0 ? 12 : 6);
    for (int i = 0; i < ndom; i++) {
      const char *d = g_dec_dom_list[i];
      if (!dui_ci_contains(d, g_dec_dom_filter)) continue;
      int open = dui_blk_dom_open(d);

      Rectangle row = {(float)(cx + 3), (float)yy, (float)row_w, 27.0f};
      int hov = CheckCollisionPointRec(GetMousePosition(), row);
      if (open) {
        DrawRectangleRounded(row, 0.14f, 4, ui_alpha(COLOR_RED, 22));
        DrawRectangleRoundedLinesEx(row, 0.14f, 4, 1.0f, ui_alpha(COLOR_RED, 110));
      } else if (hov) {
        DrawRectangleRounded(row, 0.14f, 4, (Color){255, 255, 255, 10});
      } else if (i & 1) {
        DrawRectangleRounded(row, 0.14f, 4, (Color){255, 255, 255, 3});
      }

      dui_chevron(row.x + 8.0f, (float)(yy + 10), open,
                  open ? COLOR_RED : COLOR_TEXT_DIM);

      int ipcnt = dui_dom_ip_count(d);
      unsigned long hsum = dui_dom_hit_sum(d);
      int rlim = (int)(row.x + row.width) - 8;

      char b[48];
      snprintf(b, sizeof(b), "%d IP", ipcnt);
      int ipw = ui_text_w(b, 7) + 10;
      rlim -= ipw;
      ui_pill_badge(rlim, yy + 7, b, 7, COLOR_TEXT_SEC);
      rlim -= 6;

      if (hsum > 0) {
        snprintf(b, sizeof(b), "%lu isabet", hsum);
        int hw = ui_text_w(b, 7) + 10;
        rlim -= hw;
        ui_pill_badge(rlim, yy + 7, b, 7, COLOR_ACCENT2);
        rlim -= 6;
      }

      ui_clip_text((int)row.x + 22, yy + 8, 9, open ? COLOR_RED : COLOR_TEXT,
                   rlim - ((int)row.x + 22), d);

      if (hov && mclick) {
        dui_blk_dom_toggle(d);
        if (open) {
          if (strcmp(g_dec_open_dom, d) == 0) {
            g_dec_open_dom[0] = '\0';
            g_dec_unb_count = 0;
          }
        } else {
          snprintf(g_dec_open_dom, sizeof(g_dec_open_dom), "%.159s", d);
          g_dec_unb_count = 0;
        }
      }
      yy += 30;
      if (!open) continue;

      /* Alt IP satirlari */
      int has_joker = 0;
      for (int k = 0; k < g_dec_snap_n; k++) {
        ArbiterRule r = g_dec_rules_snap[k];
        if (strcmp(r.domain, d) != 0) continue;
        if (strcmp(r.ip, "*") == 0) { has_joker = 1; continue; }

        Rectangle sr2 = {(float)(cx + 16), (float)yy, (float)(row_w - 16), 23.0f};
        int h2 = CheckCollisionPointRec(GetMousePosition(), sr2);
        if (h2) DrawRectangleRounded(sr2, 0.14f, 4, (Color){255, 255, 255, 8});
        DrawRectangle((int)sr2.x, (int)sr2.y + 3, 2, 17, ui_alpha(COLOR_RED, 140));

        Rectangle cb = {sr2.x + 8, sr2.y + 5, 13.0f, 13.0f};
        int on = (strcmp(g_dec_open_dom, d) == 0) && dui_unb_has(r.ip);
        int hit_cb = dui_check(cb, on, COLOR_ACCENT2);

        Rectangle kbtn = {sr2.x + sr2.width - 56, sr2.y + 3, 52.0f, 17.0f};
        int over_k = CheckCollisionPointRec(GetMousePosition(), kbtn);
        if (ui_action_btn(kbtn, "KALDIR", COLOR_RED, !job_on, 7)) {
          dui_remove_one(r.ip, r.domain);
          break;
        }

        int sub_lim = (int)kbtn.x - 6;
        /* Mod rozeti (DNS / RST / IKISI) */
        const char *ml = dui_mode_label(r.mode);
        int mlw = ui_text_w(ml, 7) + 10;
        sub_lim -= mlw;
        ui_pill_badge(sub_lim, (int)sr2.y + 5, ml, 7, dui_mode_color(r.mode));
        sub_lim -= 6;

        /* Isabet sayaci (hits) */
        snprintf(b, sizeof(b), "x%lu", r.hits);
        int htw = ui_text_w(b, 7) + 10;
        sub_lim -= htw;
        ui_pill_badge(sub_lim, (int)sr2.y + 5, b, 7,
                      r.hits > 0 ? COLOR_ACCENT2 : COLOR_TEXT_DIM);
        sub_lim -= 8;

        if (dui_in_monitor(r.ip) && sub_lim - ((int)sr2.x + 28) > 130) {
          int mw = ui_text_w("izleniyor", 7);
          sub_lim -= mw + 6;
          DrawTextC("izleniyor", sub_lim, (int)sr2.y + 7, 7,
                    ui_alpha(COLOR_GREEN, 170));
        }

        ui_clip_text((int)sr2.x + 28, (int)sr2.y + 6, 9, COLOR_TEXT,
                     sub_lim - ((int)sr2.x + 28), r.ip);

        int hit_row = h2 && mclick && !over_k &&
                      !CheckCollisionPointRec(GetMousePosition(), cb);
        if (hit_cb || hit_row) {
          if (strcmp(g_dec_open_dom, d) != 0) {
            snprintf(g_dec_open_dom, sizeof(g_dec_open_dom), "%.159s", d);
            g_dec_unb_count = 0;
          }
          dui_unb_toggle(r.ip);
        }
        yy += 26;
      }
      if (has_joker) {
        ui_clip_text(cx + 22, yy + 5, 8, COLOR_TEXT_DIM, row_w - 28,
                     "Tüm ağ (*) kuralı aktif.");
        yy += 26;
      }

      int dom_active = (strcmp(g_dec_open_dom, d) == 0);
      int usel = dom_active ? g_dec_unb_count : 0;
      char ulbl[80];
      snprintf(ulbl, sizeof(ulbl), "SEÇİLİ %d IP'NİN BANINI KALDIR", usel);
      int uw = ui_text_w(ulbl, 7) + 24;
      if (uw > row_w - 20) uw = row_w - 20;
      if (ui_action_btn((Rectangle){(float)(cx + 16), (float)(yy + 3),
                                    (float)uw, 21.0f},
                        ulbl, COLOR_ACCENT2, !job_on && usel > 0, 7))
        dui_do_unban();
      yy += 32;
    }
    EndScissorMode();
    if (max_sc > 0)
      draw_custom_scrollbar((float)(cx + cw - 5), (float)list_top, 5.0f,
                            (float)list_h, (float)content_h, &g_dec_scroll_doms);
  } else {
    /* ---- IP'LER görünümü (IP bazlı gruplama) ---- */
    int nrip = dui_rule_ip_list_build();
    int content_h = 6;
    for (int i = 0; i < nrip; i++) {
      const char *ip = g_dec_rule_ips[i];
      if (!dui_ci_contains(ip, g_dec_dom_filter)) continue;
      content_h += 30;
      if (dui_blk_ip_open(ip)) {
        int c = dui_ip_site_count(ip);
        content_h += (c > 0 ? c : 1) * 26 + 6;
      }
    }
    float max_sc = (float)content_h - (float)list_h;
    if (max_sc < 0) max_sc = 0;
    if (g_dec_scroll_doms > max_sc) g_dec_scroll_doms = max_sc;
    if (g_dec_scroll_doms < 0) g_dec_scroll_doms = 0;
    if (CheckCollisionPointRec(GetMousePosition(), area) && max_sc > 0) {
      g_dec_scroll_doms -= GetMouseWheelMove() * 28.0f;
      if (g_dec_scroll_doms < 0) g_dec_scroll_doms = 0;
      if (g_dec_scroll_doms > max_sc) g_dec_scroll_doms = max_sc;
    }

    BeginScissorModeScaled(cx + 1, list_top + 1,
                           max_sc > 0 ? (cw - 8) : (cw - 2), list_h - 2);
    int yy = list_top + 3 - (int)g_dec_scroll_doms;
    if (nrip == 0) {
      ui_clip_text(cx + 10, list_top + 12, 8, COLOR_TEXT_DIM, cw - 20,
                   "Herhangi bir IP üzerinde aktif kural yok.");
    }

    int row_w = cw - (max_sc > 0 ? 12 : 6);
    for (int i = 0; i < nrip; i++) {
      const char *ip = g_dec_rule_ips[i];
      if (!dui_ci_contains(ip, g_dec_dom_filter)) continue;
      int open = dui_blk_ip_open(ip);

      Rectangle row = {(float)(cx + 3), (float)yy, (float)row_w, 27.0f};
      int hov = CheckCollisionPointRec(GetMousePosition(), row);
      if (open) {
        DrawRectangleRounded(row, 0.14f, 4, ui_alpha(COLOR_ACCENT2, 22));
        DrawRectangleRoundedLinesEx(row, 0.14f, 4, 1.0f,
                                    ui_alpha(COLOR_ACCENT2, 110));
      } else if (hov) {
        DrawRectangleRounded(row, 0.14f, 4, (Color){255, 255, 255, 10});
      } else if (i & 1) {
        DrawRectangleRounded(row, 0.14f, 4, (Color){255, 255, 255, 3});
      }

      dui_chevron(row.x + 8.0f, (float)(yy + 10), open,
                  open ? COLOR_ACCENT2 : COLOR_TEXT_DIM);

      int scnt = dui_ip_site_count(ip);
      unsigned long hsum = dui_ip_hit_sum(ip);
      int rlim = (int)(row.x + row.width) - 8;

      char b[48];
      snprintf(b, sizeof(b), "%d site", scnt);
      int sw = ui_text_w(b, 7) + 10;
      rlim -= sw;
      ui_pill_badge(rlim, yy + 7, b, 7, COLOR_RED);
      rlim -= 6;

      if (hsum > 0) {
        snprintf(b, sizeof(b), "%lu isabet", hsum);
        int hw = ui_text_w(b, 7) + 10;
        rlim -= hw;
        ui_pill_badge(rlim, yy + 7, b, 7, COLOR_ACCENT2);
        rlim -= 6;
      }

      ui_clip_text((int)row.x + 22, yy + 8, 9, open ? COLOR_ACCENT2 : COLOR_TEXT,
                   rlim - ((int)row.x + 22), ip);

      if (hov && mclick) dui_blk_ip_toggle(ip);
      yy += 30;
      if (!open) continue;

      for (int k = 0; k < g_dec_snap_n; k++) {
        ArbiterRule r = g_dec_rules_snap[k];
        if (strcmp(r.ip, ip) != 0) continue;
        Rectangle sr2 = {(float)(cx + 16), (float)yy, (float)(row_w - 16), 23.0f};
        int h2 = CheckCollisionPointRec(GetMousePosition(), sr2);
        if (h2) DrawRectangleRounded(sr2, 0.14f, 4, (Color){255, 255, 255, 8});
        DrawRectangle((int)sr2.x, (int)sr2.y + 3, 2, 17, ui_alpha(COLOR_RED, 140));

        Rectangle kbtn = {sr2.x + sr2.width - 56, sr2.y + 3, 52.0f, 17.0f};
        if (ui_action_btn(kbtn, "KALDIR", COLOR_RED, !job_on, 7)) {
          dui_remove_one(r.ip, r.domain);
          break;
        }

        int sub_lim = (int)kbtn.x - 6;
        const char *ml = dui_mode_label(r.mode);
        int mlw = ui_text_w(ml, 7) + 10;
        sub_lim -= mlw;
        ui_pill_badge(sub_lim, (int)sr2.y + 5, ml, 7, dui_mode_color(r.mode));
        sub_lim -= 6;

        snprintf(b, sizeof(b), "x%lu", r.hits);
        int htw = ui_text_w(b, 7) + 10;
        sub_lim -= htw;
        ui_pill_badge(sub_lim, (int)sr2.y + 5, b, 7,
                      r.hits > 0 ? COLOR_ACCENT2 : COLOR_TEXT_DIM);
        sub_lim -= 8;

        ui_clip_text((int)sr2.x + 10, (int)sr2.y + 6, 9, COLOR_TEXT,
                     sub_lim - ((int)sr2.x + 10), r.domain);
        yy += 26;
      }
      yy += 6;
    }
    EndScissorMode();
    if (max_sc > 0)
      draw_custom_scrollbar((float)(cx + cw - 5), (float)list_top, 5.0f,
                            (float)list_h, (float)content_h, &g_dec_scroll_doms);
  }
}

/* ==================================================================
 *  ALT SEKME 1: RATE LIMITER (Hiz On-Ayarlari + tc/HTB Tablosu)
 * ================================================================== */
static void dui_draw_ratelimit_right(int x, int y, int w, int h) {
  int mclick = IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
  char b[128], r1[32], r2[32];

  int nsel = dui_sel_count_cur();
  int nlim = dui_rl_sel_limited();
  int dk   = dui_rl_input_kbps(g_dec_rl_down);
  int uk   = dui_rl_input_kbps(g_dec_rl_up);

  /* --- Ust Kart: Hiz Limiti Ayarlari & Hizli On-Ayarlar --- */
  int top_h = 112;
  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)top_h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  int cx = x + 12;
  int cw = w - 24;
  snprintf(b, sizeof(b), "%d seçili IP · %d aktif limit", nsel, g_dec_rl_total);
  ui_section_header(cx, y + 10, cw, "BANT GENİŞLİĞİ SINIRLAMA", COLOR_ACCENT2,
                    b, nsel > 0 ? COLOR_ACCENT2 : COLOR_TEXT_DIM);

  /* Satir 1: Indirme / Yukleme kutulari + UYGULA / KALDIR / TUMUNU SIFIRLA */
  int r1y = y + 29;
  DrawTextC("İndirme:", cx, r1y + 6, 8, COLOR_TEXT_SEC);
  Rectangle din = {(float)(cx + 48), (float)r1y, 58.0f, 22.0f};
  if (mclick) {
    if (CheckCollisionPointRec(GetMousePosition(), din)) {
      dui_unfocus_all();
      g_dec_rl_down_active = 1;
    } else {
      g_dec_rl_down_active = 0;
    }
  }
  GuiTextBox(din, g_dec_rl_down, (int)sizeof(g_dec_rl_down),
             g_dec_rl_down_active != 0);
  DrawTextC("Mbit", (int)(din.x + din.width) + 4, r1y + 7, 7, COLOR_TEXT_DIM);

  int ux = (int)(din.x + din.width) + 34;
  DrawTextC("Yükleme:", ux, r1y + 6, 8, COLOR_TEXT_SEC);
  Rectangle uin = {(float)(ux + 50), (float)r1y, 58.0f, 22.0f};
  if (mclick) {
    if (CheckCollisionPointRec(GetMousePosition(), uin)) {
      dui_unfocus_all();
      g_dec_rl_up_active = 1;
    } else {
      g_dec_rl_up_active = 0;
    }
  }
  GuiTextBox(uin, g_dec_rl_up, (int)sizeof(g_dec_rl_up),
             g_dec_rl_up_active != 0);
  DrawTextC("Mbit", (int)(uin.x + uin.width) + 4, r1y + 7, 7, COLOR_TEXT_DIM);

  int ax = (int)(uin.x + uin.width) + 36;
  char ulbl[32], klbl[32];
  snprintf(ulbl, sizeof(ulbl), "UYGULA (%d)", nsel);
  snprintf(klbl, sizeof(klbl), "KALDIR (%d)", nlim);
  int uw = ui_text_w(ulbl, 8) + 20;
  int kw = ui_text_w(klbl, 8) + 20;
  int sw = ui_text_w("TÜMÜNÜ SIFIRLA", 7) + 16;

  if (ui_action_btn((Rectangle){(float)ax, (float)r1y, (float)uw, 22.0f},
                    ulbl, COLOR_GREEN, nsel > 0 && (dk > 0 || uk > 0), 8))
    dui_rl_apply_selected();
  if (ui_action_btn((Rectangle){(float)(ax + uw + 6), (float)r1y, (float)kw, 22.0f},
                    klbl, COLOR_ACCENT2, nlim > 0, 8))
    dui_rl_remove_selected();
  if (ax + uw + 6 + kw + 8 + sw <= x + w - 12) {
    if (ui_action_btn((Rectangle){(float)(x + w - 12 - sw), (float)r1y,
                                  (float)sw, 22.0f},
                      "TÜMÜNÜ SIFIRLA", COLOR_RED, g_dec_rl_total > 0, 7)) {
      arbiter_ratelimit_clear_all();
      dui_status_set("Tüm bant genişliği limitleri kaldırıldı.");
    }
  }

  /* Satir 2: Hizli on-ayar cipleri (IND / YUK acikca gosterilir) */
  int r2y = r1y + 30;
  const char *plbl = "Ön-ayar (İND/YÜK):";
  DrawTextC(plbl, cx, r2y + 5, 7, COLOR_TEXT_DIM);
  static const struct { const char *lbl; const char *dn; const char *up; } presets[] = {
    { "1 / 0.5",   "1",   "0.5" },
    { "5 / 2",     "5",   "2"   },
    { "10 / 5",    "10",  "5"   },
    { "25 / 10",   "25",  "10"  },
    { "50 / 20",   "50",  "20"  },
    { "100 / 50",  "100", "50"  },
    { "200 / 100", "200", "100" },
  };
  int px = cx + ui_text_w(plbl, 7) + 8;
  int plim = x + w - 12;
  for (unsigned i = 0; i < sizeof(presets) / sizeof(presets[0]); i++) {
    int pw = ui_text_w(presets[i].lbl, 7) + 14;
    if (px + pw > plim) break;
    int act = (strcmp(g_dec_rl_down, presets[i].dn) == 0 &&
               strcmp(g_dec_rl_up, presets[i].up) == 0);
    if (ui_toggle_chip((Rectangle){(float)px, (float)r2y, (float)pw, 18.0f},
                       presets[i].lbl, act, COLOR_ACCENT2, 1, 7)) {
      snprintf(g_dec_rl_down, sizeof(g_dec_rl_down), "%s", presets[i].dn);
      snprintf(g_dec_rl_up, sizeof(g_dec_rl_up), "%s", presets[i].up);
    }
    px += pw + 4;
  }
  if (px + ui_text_w("Mbit", 7) + 4 <= plim)
    DrawTextC("Mbit", px + 2, r2y + 5, 7, COLOR_TEXT_DIM);

  ui_clip_text(cx, y + top_h - 17, 7, COLOR_TEXT_DIM, cw,
               "İndirme: gateway → istemci (tc/HTB egress) · Yükleme: istemci → gateway (ifb0 ingress) · 0 = sınırsız");

  /* --- Alt Ana Panel: Cihaz Limit Tablosu --- */
  int ly = y + top_h + 10;
  int lh = h - top_h - 10;
  if (lh < 120) lh = 120;
  DrawRoundedPanel((Rectangle){(float)x, (float)ly, (float)w, (float)lh},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  {
    DrawRectangle(cx, ly + 11, 3, 9, COLOR_GREEN);
    DrawTextC("CİHAZ LİMİT TABLOSU", cx + 9, ly + 10, 9, COLOR_TEXT);
    int bx = cx + 9 + ui_text_w("CİHAZ LİMİT TABLOSU", 9) + 6;
    snprintf(b, sizeof(b), "%d aktif", g_dec_rl_total);
    ui_pill_badge(bx, ly + 8, b, 7,
                  g_dec_rl_total > 0 ? COLOR_GREEN : COLOR_TEXT_DIM);
  }
  DrawRectangle(x + 6, ly + 30, w - 12, 1, ui_alpha(COLOR_BORDER, 90));

  /* Sutun basliklari */
  int hy = ly + 35;
  int c_ip  = cx + 6;
  int c_dn  = cx + 150;
  int c_up  = cx + 250;
  int c_st  = cx + 350;
  int c_act = x + w - 74;

  DrawTextC("HEDEF IP", c_ip, hy, 7, COLOR_TEXT_DIM);
  DrawTextC("İNDİRME", c_dn, hy, 7, COLOR_ACCENT2);
  DrawTextC("YÜKLEME", c_up, hy, 7, COLOR_SOFT_ORANGE);
  if (c_st + 60 < c_act) DrawTextC("ÇEKİRDEK DURUMU", c_st, hy, 7, COLOR_TEXT_DIM);
  DrawTextC("İŞLEM", c_act, hy, 7, COLOR_TEXT_DIM);
  DrawRectangle(x + 6, hy + 11, w - 12, 1, ui_alpha(COLOR_BORDER, 60));

  int list_top = hy + 15;
  int list_h   = (ly + lh - 8) - list_top;
  if (list_h < 32) list_h = 32;

  int row_h = 28;
  float content_h = (float)(g_mon_count * row_h + 4);
  float max_sc = content_h - (float)list_h;
  if (max_sc < 0) max_sc = 0;
  if (g_dec_rl_scroll > max_sc) g_dec_rl_scroll = max_sc;
  if (g_dec_rl_scroll < 0) g_dec_rl_scroll = 0;

  Rectangle area = {(float)x, (float)list_top, (float)w, (float)list_h};
  if (CheckCollisionPointRec(GetMousePosition(), area) && max_sc > 0) {
    g_dec_rl_scroll -= GetMouseWheelMove() * 28.0f;
    if (g_dec_rl_scroll < 0) g_dec_rl_scroll = 0;
    if (g_dec_rl_scroll > max_sc) g_dec_rl_scroll = max_sc;
  }

  BeginScissorModeScaled(x + 4, list_top, max_sc > 0 ? (w - 12) : (w - 8), list_h);
  if (g_mon_count == 0) {
    ui_clip_text(cx + 6, list_top + 10, 8, COLOR_TEXT_DIM, cw - 12,
                 "İzleme listesi boş — Dashboard'dan cihaz ekleyip soldan IP seçin.");
  }

  for (int i = 0; i < g_mon_count; i++) {
    const char *ip = g_mon_ips[i];
    int ry = list_top + 2 + i * row_h - (int)g_dec_rl_scroll;
    if (ry + row_h < list_top || ry > list_top + list_h) continue;

    int row_w = w - (max_sc > 0 ? 18 : 12);
    Rectangle row = {(float)(x + 6), (float)ry, (float)row_w, (float)(row_h - 2)};
    int hov = CheckCollisionPointRec(GetMousePosition(), row);
    int sel = dui_sel_has(ip);

    if (sel) {
      DrawRectangleRounded(row, 0.14f, 4, ui_alpha(COLOR_ACCENT2, 24));
      DrawRectangle((int)row.x + 1, ry + 4, 2, row_h - 10, COLOR_ACCENT2);
    } else if (hov) {
      DrawRectangleRounded(row, 0.14f, 4, (Color){255, 255, 255, 10});
    } else if (i & 1) {
      DrawRectangleRounded(row, 0.14f, 4, (Color){255, 255, 255, 3});
    }

    ArbiterRateLimitRule rl;
    int has = dui_rl_find(ip, &rl);
    int has_lim = has && (rl.down_kbps > 0 || rl.up_kbps > 0 || rl.error != 0);

    ui_clip_text(c_ip, ry + 8, 9, sel ? COLOR_TEXT : COLOR_TEXT_SEC,
                 c_dn - c_ip - 8, ip);

    if (has_lim) {
      dui_rl_fmt(r1, sizeof(r1), rl.down_kbps);
      dui_rl_fmt(r2, sizeof(r2), rl.up_kbps);
      ui_clip_text(c_dn, ry + 8, 8,
                   rl.down_kbps > 0 ? COLOR_ACCENT2 : COLOR_TEXT_DIM,
                   c_up - c_dn - 8, r1);
      ui_clip_text(c_up, ry + 8, 8,
                   rl.up_kbps > 0 ? COLOR_SOFT_ORANGE : COLOR_TEXT_DIM,
                   (c_st > c_up ? c_st - c_up - 8 : 80), r2);
    } else {
      DrawTextC("Sınırsız", c_dn, ry + 8, 8, COLOR_TEXT_DIM);
      DrawTextC("Sınırsız", c_up, ry + 8, 8, COLOR_TEXT_DIM);
    }

    if (c_st + 60 < c_act) {
      if (has && rl.error != 0)
        ui_pill_badge(c_st, ry + 7, dui_rl_err_short(rl.error), 7, COLOR_RED);
      else if (has && rl.applied)
        ui_pill_badge(c_st, ry + 7, "AKTİF (tc/HTB)", 7, COLOR_GREEN);
      else if (has_lim)
        ui_pill_badge(c_st, ry + 7, "BEKLEMEDE", 7, COLOR_ACCENT2);
      else
        DrawTextC("Limit yok", c_st, ry + 8, 7, COLOR_TEXT_DIM);
    }

    Rectangle kbtn = {(float)c_act, (float)(ry + 4), 56.0f, 18.0f};
    int over_k = CheckCollisionPointRec(GetMousePosition(), kbtn);
    if (ui_action_btn(kbtn, "KALDIR", COLOR_RED, has_lim, 7)) {
      arbiter_ratelimit_remove(ip);
      dui_statusf("%s hız limiti kaldırıldı.", ip);
    } else if (hov && !over_k && mclick) {
      if (sel) dui_sel_del(ip);
      else     dui_sel_add(ip);
    }
  }
  EndScissorMode();

  if (max_sc > 0)
    draw_custom_scrollbar((float)(x + w - 7), (float)list_top, 5.0f,
                          (float)list_h, content_h, &g_dec_rl_scroll);
}

/* ==================================================================
 *  ALT SEKME 2: HISTORY (Canli Ziyaret Gozlemleri & Olay Gecmisi)
 * ================================================================== */
static void dui_exp_draw(int x, int w, int row_y, const char *ip,
                         const char *domain) {
  int dy = row_y + 24;
  int shown = dui_exp_shown(ip, domain);
  int lim = shown < ARBITER_OBS_EVENT_CAP ? shown : ARBITER_OBS_EVENT_CAP;
  if (lim <= 0) lim = DUI_EXP_STEP;

  ArbiterObsEvent ev[ARBITER_OBS_EVENT_CAP];
  int stored = 0, hits = 0;
  arbiter_obs_events(ip, domain, ev, lim, &stored, &hits);
  int rows = dui_exp_rows(shown, stored);
  int dh = dui_exp_detail_h(stored, shown, hits);

  DrawRectangleRounded((Rectangle){(float)(x + 8), (float)dy, (float)(w - 16),
                                   (float)dh},
                       0.04f, 4, COLOR_TERMINAL_BG);
  DrawRectangle(x + 10, dy + 4, 2, dh - 8, ui_alpha(COLOR_GREEN, 130));

  int cx = x + 10 + DUI_EXP_INDENT;
  int hy = dy + DUI_EXP_PAD;
  DrawTextC("ZAMAN", cx, hy, 7, COLOR_TEXT_DIM);
  DrawTextC("HEDEF IP", cx + 74, hy, 7, COLOR_TEXT_DIM);
  DrawTextC("YÖNTEM", cx + 210, hy, 7, COLOR_TEXT_DIM);

  char tb[24];
  int ey = hy + DUI_EXP_HEAD_H;
  if (rows == 0)
    DrawTextC("Kayıtlı olay yok.", cx, ey + 1, 8, COLOR_TEXT_DIM);

  for (int k = 0; k < rows; k++) {
    int ly = ey + k * DUI_EXP_LINE_H + 2;
    dui_obs_time(tb, sizeof(tb), ev[k].ts);
    DrawTextC(tb, cx, ly, 8, COLOR_TEXT_SEC);
    ui_clip_text(cx + 74, ly, 8, COLOR_TEXT, 128,
                 ev[k].resolved_ip[0] ? ev[k].resolved_ip : "-");
    DrawTextC(dui_obs_method_label(ev[k].method), cx + 210, ly, 8,
              dui_obs_method_color(ev[k].method));
  }

  int by = ey + rows * DUI_EXP_LINE_H;
  if (shown < stored) {
    char lb[48];
    snprintf(lb, sizeof(lb), "Daha fazla yükle (%d)", stored - rows);
    ui_action_btn(dui_exp_more_rect(x, row_y, stored, shown), lb, COLOR_GREEN,
                  1, 7);
    by += 22;
  }
  if (hits > stored) {
    char nb[192];
    snprintf(nb, sizeof(nb),
             "Sadece son %d kayıt saklanıyor, toplam %d eşleşme oldu.",
             stored, hits);
    ui_clip_text(cx, by + 2, 7, COLOR_ACCENT2, (x + w - 16) - cx, nb);
  }
}

static int dui_obs_matches(const ArbiterObs *o) {
  if (g_dec_hist_sel > 0 && g_dec_hist_sel <= g_mon_count) {
    if (strcmp(o->ip, g_mon_ips[g_dec_hist_sel - 1]) != 0) return 0;
  }
  if (g_dec_hist_method == 1 && o->kind != DOMAIN_KIND_DNS) return 0;
  if (g_dec_hist_method == 2 &&
      o->kind != DOMAIN_KIND_SNI && o->kind != DOMAIN_KIND_HTTP) return 0;
  if (g_dec_hist_method == 3 && o->kind != DOMAIN_KIND_QUIC) return 0;
  if (g_dec_hist_method == 4 && !o->blocked) return 0;
  if (g_dec_vis_filter[0] &&
      !dui_ci_contains(o->domain, g_dec_vis_filter) &&
      !dui_ci_contains(o->ip, g_dec_vis_filter))
    return 0;
  return 1;
}

static void dui_draw_history_right(int x, int y, int w, int h) {
  DrawRoundedPanel((Rectangle){(float)x, (float)y, (float)w, (float)h},
                   COLOR_SURFACE, ui_alpha(COLOR_BORDER, 130));

  if (g_dec_hist_sel > g_mon_count) g_dec_hist_sel = 0;
  int mclick = IsMouseButtonPressed(MOUSE_BUTTON_LEFT);
  int cx = x + 12;
  int cw = w - 24;

  /* Filtre degisince eski genislemeleri kapat */
  {
    static char exp_prev_f[64] = {0};
    static int  exp_prev_s = -1;
    static int  exp_prev_m = -1;
    if (exp_prev_s != g_dec_hist_sel || exp_prev_m != g_dec_hist_method ||
        strcmp(exp_prev_f, g_dec_vis_filter) != 0) {
      dui_exp_clear();
      snprintf(exp_prev_f, sizeof(exp_prev_f), "%s", g_dec_vis_filter);
      exp_prev_s = g_dec_hist_sel;
      exp_prev_m = g_dec_hist_method;
    }
  }

  static ArbiterObs obs[ARB_OBS_MAX];
  int n = arbiter_observations(obs, ARB_OBS_MAX);

  /* Gecis 1: eslesen sayisi ve toplam yukseklik */
  int vis = 0;
  float content_h = 0.0f;
  for (int i = 0; i < n; i++) {
    if (!dui_obs_matches(&obs[i])) continue;
    vis++;
    int rh = 24;
    if (dui_exp_has(obs[i].ip, obs[i].domain)) {
      int stored = 0, hits = 0;
      arbiter_obs_events(obs[i].ip, obs[i].domain, NULL, 0, &stored, &hits);
      rh += dui_exp_detail_h(stored, dui_exp_shown(obs[i].ip, obs[i].domain), hits);
    }
    content_h += (float)rh;
  }

  /* Baslik + sayac + aktif IP rozeti + TEMIZLE */
  {
    int clrw = ui_text_w("GEÇMİŞİ TEMİZLE", 7) + 16;
    Rectangle cbtn = {(float)(x + w - 12 - clrw), (float)(y + 7),
                      (float)clrw, 18.0f};
    if (ui_action_btn(cbtn, "GEÇMİŞİ TEMİZLE", COLOR_RED, n > 0, 7)) {
      arbiter_clear_observations();
      dui_exp_clear();
      dui_status_set("Ziyaret gözlem geçmişi temizlendi.");
    }

    DrawRectangle(cx, y + 11, 3, 9, COLOR_GREEN);
    DrawTextC("ZİYARET GÖZLEMLERİ", cx + 9, y + 10, 9, COLOR_TEXT);
    int bx = cx + 9 + ui_text_w("ZİYARET GÖZLEMLERİ", 9) + 6;
    char cnt[32];
    snprintf(cnt, sizeof(cnt), "%d kayıt", vis);
    if (bx + ui_text_w(cnt, 7) + 14 < (int)cbtn.x)
      bx += ui_pill_badge(bx, y + 8, cnt, 7,
                          vis > 0 ? COLOR_GREEN : COLOR_TEXT_DIM) + 6;

    if (g_dec_hist_sel > 0 && g_dec_hist_sel <= g_mon_count) {
      char ib[64];
      snprintf(ib, sizeof(ib), "IP: %s  ×", g_mon_ips[g_dec_hist_sel - 1]);
      int iw = ui_text_w(ib, 7) + 14;
      if (bx + iw < (int)cbtn.x - 6) {
        if (ui_action_btn((Rectangle){(float)bx, (float)(y + 7), (float)iw, 18.0f},
                          ib, COLOR_ACCENT2, 1, 7)) {
          g_dec_hist_sel = 0;
          g_dec_hist_scroll = 0;
        }
      }
    }
  }
  DrawRectangle(x + 6, y + 30, w - 12, 1, ui_alpha(COLOR_BORDER, 90));

  /* Filtre cubugu: arama + yontem cipleri */
  int fy = y + 36;
  {
    static const struct { const char *lbl; Color col; } mchips[5] = {
      { "TÜMÜ",    COLOR_ACCENT2 },
      { "DNS",     COLOR_SOFT_ORANGE },
      { "TLS SNI", COLOR_GREEN },
      { "QUIC",    COLOR_ACCENT2 },
      { "ENGELLİ", COLOR_RED },
    };
    int qx = cx;
    for (int i = 0; i < 5; i++) {
      int qw = ui_text_w(mchips[i].lbl, 7) + 14;
      if (ui_toggle_chip((Rectangle){(float)qx, (float)(fy + 2), (float)qw, 18.0f},
                         mchips[i].lbl, g_dec_hist_method == i, mchips[i].col,
                         1, 7)) {
        g_dec_hist_method = i;
        g_dec_hist_scroll = 0;
      }
      qx += qw + 4;
    }

    int has_f = (g_dec_vis_filter[0] != '\0');
    int sx = qx + 8;
    int sw = (cx + cw) - sx - (has_f ? 24 : 0);
    if (sw > 100) {
      Rectangle sr = {(float)sx, (float)fy, (float)sw, 22.0f};
      if (mclick) {
        if (CheckCollisionPointRec(GetMousePosition(), sr)) {
          dui_unfocus_all();
          g_dec_vis_filter_active = 1;
        } else {
          g_dec_vis_filter_active = 0;
        }
      }
      GuiTextBox(sr, g_dec_vis_filter, (int)sizeof(g_dec_vis_filter),
                 g_dec_vis_filter_active != 0);
      if (IsKeyPressed(KEY_ENTER) || IsKeyPressed(KEY_ESCAPE))
        g_dec_vis_filter_active = 0;
      if (!has_f && !g_dec_vis_filter_active)
        DrawTextC("Site veya IP ara...", sx + 7, fy + 7, 7,
                  ui_alpha(COLOR_TEXT_DIM, 160));
      if (has_f && ui_action_btn((Rectangle){(float)(cx + cw - 20), (float)fy,
                                             20.0f, 22.0f},
                                 "X", COLOR_RED, 1, 8)) {
        g_dec_vis_filter[0] = '\0';
        g_dec_vis_filter_active = 0;
        g_dec_hist_scroll = 0;
      }
    }
  }

  /* Sutun basliklari */
  int hy = fy + 28;
  int c_ip  = cx + 18;
  int c_dom = cx + 132;
  int c_btn = x + w - 102;
  int c_cnt = c_btn - 52;
  int c_mth = c_cnt - 62;
  int dom_w = c_mth - c_dom - 8;
  if (dom_w < 60) dom_w = 60;

  DrawTextC("CİHAZ IP", c_ip, hy, 7, COLOR_TEXT_DIM);
  DrawTextC("ALAN ADI", c_dom, hy, 7, COLOR_ACCENT2);
  DrawTextC("YÖNTEM", c_mth, hy, 7, COLOR_TEXT_DIM);
  DrawTextC("SAYI", c_cnt, hy, 7, COLOR_TEXT_DIM);
  DrawTextC("İŞLEM", c_btn, hy, 7, COLOR_TEXT_DIM);
  DrawRectangle(x + 6, hy + 11, w - 12, 1, ui_alpha(COLOR_BORDER, 60));

  int list_top = hy + 14;
  int list_h   = (y + h - 8) - list_top;
  if (list_h < 40) list_h = 40;
  Rectangle area = {(float)x, (float)list_top, (float)w, (float)list_h};

  float max_sc = content_h - (float)list_h;
  if (max_sc < 0) max_sc = 0;
  if (g_dec_hist_scroll > max_sc) g_dec_hist_scroll = max_sc;
  if (g_dec_hist_scroll < 0) g_dec_hist_scroll = 0;
  if (CheckCollisionPointRec(GetMousePosition(), area) && max_sc > 0) {
    g_dec_hist_scroll -= GetMouseWheelMove() * 24.0f;
    if (g_dec_hist_scroll < 0) g_dec_hist_scroll = 0;
    if (g_dec_hist_scroll > max_sc) g_dec_hist_scroll = max_sc;
  }

  BeginScissorModeScaled(x + 4, list_top, max_sc > 0 ? (w - 12) : (w - 8), list_h);
  if (vis == 0) {
    ui_clip_text(cx + 4, list_top + 12, 8, COLOR_TEXT_DIM, cw - 8,
                 n == 0
                     ? "Henüz gözlem yok — üst panelden AĞI İZLE ile trafiği başlatın."
                     : "Seçili filtreyle eşleşen ziyaret yok.");
  }

  /* Gecis 2: yerlesim + tiklama */
  Vector2 mp = GetMousePosition();
  int in_list = CheckCollisionPointRec(mp, area);
  int yy = list_top - (int)g_dec_hist_scroll;
  float content_h2 = 0.0f;

  for (int i = 0; i < n; i++) {
    if (!dui_obs_matches(&obs[i])) continue;
    int ry = yy;
    int open = dui_exp_has(obs[i].ip, obs[i].domain);
    int stored = 0, hits = 0;
    if (open) arbiter_obs_events(obs[i].ip, obs[i].domain, NULL, 0, &stored, &hits);
    int rh = 24 + (open ? dui_exp_detail_h(stored,
                                           dui_exp_shown(obs[i].ip, obs[i].domain),
                                           hits)
                        : 0);

    if (mclick && in_list) {
      Rectangle head = {(float)(x + 8), (float)ry, (float)(w - 20), 24.0f};
      Rectangle bbtn = {(float)c_btn, (float)(ry + 3), 82.0f, 18.0f};
      if (CheckCollisionPointRec(mp, head) && !CheckCollisionPointRec(mp, bbtn)) {
        dui_exp_toggle(obs[i].ip, obs[i].domain);
        open = dui_exp_has(obs[i].ip, obs[i].domain);
        if (open)
          arbiter_obs_events(obs[i].ip, obs[i].domain, NULL, 0, &stored, &hits);
        rh = 24 + (open ? dui_exp_detail_h(stored,
                                           dui_exp_shown(obs[i].ip, obs[i].domain),
                                           hits)
                        : 0);
      } else if (open && dui_exp_shown(obs[i].ip, obs[i].domain) < stored) {
        Rectangle mr = dui_exp_more_rect(x, ry, stored,
                                         dui_exp_shown(obs[i].ip, obs[i].domain));
        if (CheckCollisionPointRec(mp, mr)) {
          dui_exp_more(obs[i].ip, obs[i].domain);
          rh = 24 + dui_exp_detail_h(stored,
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

  /* Gecis 3: cizim */
  char b[32];
  for (int i = 0; i < n; i++) {
    if (!dui_obs_matches(&obs[i])) continue;
    int ry = g_dec_hrow[i];
    int rh = g_dec_hrow_rh[i];
    if (ry + rh < list_top || ry > list_top + list_h) continue;

    int open = dui_exp_has(obs[i].ip, obs[i].domain);
    int row_w = w - (max_sc > 0 ? 18 : 12);
    Rectangle row = {(float)(x + 6), (float)ry, (float)row_w, 23.0f};
    int hov = CheckCollisionPointRec(mp, row);
    if (open)
      DrawRectangleRounded(row, 0.14f, 4, ui_alpha(COLOR_GREEN, 20));
    else if (hov)
      DrawRectangleRounded(row, 0.14f, 4, (Color){255, 255, 255, 10});
    else if (i & 1)
      DrawRectangleRounded(row, 0.14f, 4, (Color){255, 255, 255, 3});

    dui_chevron((float)(x + 12), (float)(ry + 8), open,
                open ? COLOR_GREEN : COLOR_TEXT_DIM);

    ui_clip_text(c_ip, ry + 7, 8, COLOR_TEXT_SEC, c_dom - c_ip - 8, obs[i].ip);
    ui_clip_text(c_dom, ry + 7, 9, obs[i].blocked ? COLOR_RED : COLOR_TEXT,
                 dom_w, obs[i].domain);

    ui_pill_badge(c_mth, ry + 5, dui_obs_kind_label(obs[i].kind), 7,
                  dui_obs_kind_color(obs[i].kind));

    snprintf(b, sizeof(b), "x%lu", obs[i].count);
    ui_clip_text(c_cnt, ry + 7, 8, COLOR_TEXT_SEC, 46, b);

    Rectangle bb = {(float)c_btn, (float)(ry + 3), 82.0f, 17.0f};
    int blocked = obs[i].blocked;
    if (ui_action_btn(bb, blocked ? "ENGELİ AÇ" : "BLOKLA",
                      blocked ? COLOR_ACCENT2 : COLOR_RED,
                      !g_dec_job.thread_live, 7)) {
      if (blocked) {
        arbiter_unblock_observed(obs[i].ip, obs[i].domain);
        dui_statusf("%s → %s engeli açıldı.", obs[i].domain, obs[i].ip);
      } else {
        arbiter_block_observed(obs[i].ip, obs[i].domain, g_dec_mode);
        dui_statusf("%s → %s bloklandı.", obs[i].domain, obs[i].ip);
      }
    }

    if (open) dui_exp_draw(x, row_w + 10, ry, obs[i].ip, obs[i].domain);
  }
  EndScissorMode();

  if (content_h2 > (float)list_h)
    draw_custom_scrollbar((float)(x + w - 7), (float)list_top, 5.0f,
                          (float)list_h, content_h2, &g_dec_hist_scroll);
}

/* ==================================================================
 *  ANA ARBITER PANELI
 * ================================================================== */
void draw_panel_arbiter(int W, int H) {
  dui_job_reap();
  dui_prune_sel();
  dui_snap_rules();

  /* Rate limit ve motor istatistiklerini guncelle */
  g_dec_rl_n = arbiter_ratelimit_list(g_dec_rl_snap, ARB_RL_MAX, &g_dec_rl_total);
  if (GetTime() - g_arb_stats_ts >= 0.5) {
    g_arb_stats_ts = GetTime();
    arbiter_get_stats(&g_arb_stats);
  }

  /* Yalin ust alt-sekme cubugu (SENTINEL ile birebir ayni) */
  int y0 = GUI_HEADER_H;
  const char *labels[3] = { "BLOCKLIST", "RATE LIMITER", "HISTORY" };
  Color cols[3]         = { COLOR_RED, COLOR_ACCENT2, COLOR_GREEN };
  int hit = subtab_bar(W, 18, y0, labels, cols, 3, g_dec_subtab);
  if (hit >= 0) {
    g_dec_subtab = hit;
    dui_unfocus_all();
  }

  int py  = y0 + GUI_SUBBAR_H + 8;
  int pad = 12;
  int gap = 10;
  int ph  = H - py - pad;
  if (ph < 220) ph = 220;

  /* Sol ortak omurga: ARBITER motoru + hedef IP secimi */
  int left_w = (W < 1020) ? 292 : 332;
  dui_draw_left_backbone(pad, py, left_w, ph);

  /* Sag calisma alani: aktif alt sekme */
  int rx = pad + left_w + gap;
  int rw = W - rx - pad;
  if (rw < 320) rw = 320;

  if (g_dec_subtab == 0)      dui_draw_blocklist_right(rx, py, rw, ph);
  else if (g_dec_subtab == 1) dui_draw_ratelimit_right(rx, py, rw, ph);
  else                        dui_draw_history_right(rx, py, rw, ph);
}
