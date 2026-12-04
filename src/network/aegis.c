/*
 * aegis.c — AEGIS Otonom Mudahale & Kural Motoru (Mini SOAR)
 *
 * Tum Ashwire sensorlerini (WARDEN, arp_scanner, ARBITER/SIPHON, SONAR,
 * SENTINEL, ATLAS) periyodik olarak degerlendirir; guvenli, geri alinabilir,
 * sureli (TTL) ve kalici (disk) kurallarla mudahale eder.
 */
#include "aegis.h"
#include "warden.h"
#include "sonar.h"
#include "arbiter.h"
#include "arbiter_ratelimit.h"
#include "arp_block.h"
#include "sentinel_discovery.h"
#include "atlas.h"

#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define AG_COOL_MAX    256
#define AG_SEEN_CAM    128

typedef struct {
    int    rule_id;
    char   target[96];
    double ts;
} AgCooldown;

static platform_mutex_t    g_ag_lock;
static int                 g_ag_inited = 0;

static AegisMode           g_ag_mode = AEGIS_MODE_DRYRUN;
static AegisRule           g_ag_rules[AEGIS_MAX_RULES];
static int                 g_ag_rule_n = 0;
static int                 g_ag_next_rule_id = 1;

static AegisEvent          g_ag_events[AEGIS_MAX_EVENTS];
static int                 g_ag_event_n = 0;
static int                 g_ag_next_ev_id = 1;

static AegisSafeEntry      g_ag_safe[AEGIS_MAX_SAFELIST];
static int                 g_ag_safe_n = 0;

static char                g_ag_base_macs[AEGIS_MAX_BASELINE][MAX_MAC_LEN];
static int                 g_ag_base_n = 0;
static int                 g_ag_base_ready = 0;

static char                g_ag_seen_cams[AG_SEEN_CAM][MAX_IP_LEN];
static int                 g_ag_seen_cam_n = 0;

static AgCooldown          g_ag_cools[AG_COOL_MAX];
static int                 g_ag_cool_n = 0;

static uint64_t            g_ag_stat_triggers = 0;
static uint64_t            g_ag_stat_applied  = 0;
static uint64_t            g_ag_stat_reverted = 0;
static uint64_t            g_ag_stat_expired  = 0;

static char                g_ag_cfg_path[256] = "";
static char                g_ag_gw_ip[MAX_IP_LEN] = "";
static char                g_ag_local_ip[MAX_IP_LEN] = "";

static AegisWatchlistHasFn g_ag_wl_has = NULL;
static AegisWatchlistFn    g_ag_wl_set = NULL;

/* ===== Yardimcilar ===== */
static double ag_now_mono(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int ag_sev_rank(const char *sev) {
    if (!sev) return 0;
    if (strcmp(sev, "KRITIK") == 0) return 4;
    if (strcmp(sev, "YUKSEK") == 0) return 3;
    if (strcmp(sev, "ORTA") == 0)   return 2;
    if (strcmp(sev, "DUSUK") == 0)  return 1;
    return 0;
}

static int ag_ci_contains(const char *hay, const char *needle) {
    if (!hay || !needle || !needle[0]) return 0;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return 1;
    }
    return 0;
}

static int ag_glob_ci(const char *pat, const char *str) {
    while (*pat) {
        if (*pat == '*') {
            while (*pat == '*') pat++;
            if (!*pat) return 1;
            while (*str) {
                if (ag_glob_ci(pat, str)) return 1;
                str++;
            }
            return 0;
        }
        if (!*str) return 0;
        if (*pat != '?' &&
            tolower((unsigned char)*pat) != tolower((unsigned char)*str))
            return 0;
        pat++;
        str++;
    }
    return *str == '\0';
}

/* Virgulle ayrilmis desen listesi eslesmesi: wildcard (*,?) varsa glob,
 * yoksa buyuk/kucuk harf duyarsiz alt-metin eslesmesi. Bos desen = hepsi. */
static int ag_pattern_matches(const char *pattern_csv, const char *text) {
    if (!pattern_csv || !pattern_csv[0]) return 1;
    if (!text || !text[0]) return 0;

    char buf[160];
    snprintf(buf, sizeof(buf), "%.159s", pattern_csv);
    char *save = NULL;
    for (char *tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        while (*tok == ' ' || *tok == '\t') tok++;
        size_t l = strlen(tok);
        while (l > 0 && (tok[l - 1] == ' ' || tok[l - 1] == '\t')) tok[--l] = '\0';
        if (l == 0) continue;
        if (strchr(tok, '*') || strchr(tok, '?')) {
            if (ag_glob_ci(tok, text)) return 1;
        } else {
            if (ag_ci_contains(text, tok)) return 1;
        }
    }
    return 0;
}

static int ag_port_in_csv(const char *csv, int port) {
    if (!csv || !csv[0] || port <= 0) return 0;
    char buf[160];
    snprintf(buf, sizeof(buf), "%.159s", csv);
    char *save = NULL;
    for (char *tok = strtok_r(buf, ", ", &save); tok; tok = strtok_r(NULL, ", ", &save)) {
        int p = atoi(tok);
        if (p > 0 && p == port) return 1;
    }
    return 0;
}

static void ag_resolve_cfg_path(void) {
    const char *home = getenv("HOME");
    if (home && home[0]) {
        char d1[220], d2[240];
        snprintf(d1, sizeof(d1), "%.200s/.config", home);
        mkdir(d1, 0755);
        snprintf(d2, sizeof(d2), "%.200s/.config/ashwire", home);
        mkdir(d2, 0755);
        snprintf(g_ag_cfg_path, sizeof(g_ag_cfg_path), "%.230s/aegis.conf", d2);
    } else {
        snprintf(g_ag_cfg_path, sizeof(g_ag_cfg_path), "/tmp/ashwire_aegis.conf");
    }
}

static void ag_sanitize_field(const char *in, char *out, size_t sz) {
    if (!out || sz == 0) return;
    size_t j = 0;
    for (size_t i = 0; in && in[i] && j + 1 < sz; i++) {
        char c = in[i];
        if (c == '\n' || c == '\r' || c == '|') c = ' ';
        out[j++] = c;
    }
    out[j] = '\0';
}

/* ===== Varsayilan Hazir Playbook Kurallari ===== */
static void ag_load_defaults_locked(void) {
    g_ag_rule_n = 0;
    g_ag_next_rule_id = 1;

    AegisRule r;

    /* 1. ARP Spoof / MITM Karantinasi */
    memset(&r, 0, sizeof(r));
    r.id = g_ag_next_rule_id++;
    snprintf(r.name, sizeof(r.name), "ARP Spoof / MITM Karantinası");
    r.enabled = 1;
    r.trigger = AEGIS_TRG_IDS_ALERT;
    r.min_sev = 4;
    r.min_conf = 70;
    snprintf(r.pattern, sizeof(r.pattern), "ARP,MITM,Spoof");
    r.actions = AEGIS_ACT_ARP_BLOCK | AEGIS_ACT_PCAP_REC;
    r.ttl_sec = 300;
    r.cooldown_sec = 90;
    g_ag_rules[g_ag_rule_n++] = r;

    /* 2. Brute Force & Port Tarama Freni */
    memset(&r, 0, sizeof(r));
    r.id = g_ag_next_rule_id++;
    snprintf(r.name, sizeof(r.name), "Port Tarama & Brute Force Freni");
    r.enabled = 1;
    r.trigger = AEGIS_TRG_IDS_ALERT;
    r.min_sev = 3;
    r.min_conf = 60;
    snprintf(r.pattern, sizeof(r.pattern), "Port,Tarama,Brute,Flood,SYN");
    r.actions = AEGIS_ACT_RATE_LIMIT | AEGIS_ACT_WATCHLIST;
    r.rl_down_kbps = 1000;
    r.rl_up_kbps = 500;
    r.ttl_sec = 300;
    r.cooldown_sec = 120;
    g_ag_rules[g_ag_rule_n++] = r;

    /* 3. Yeni / Bilinmeyen Cihaz Otonom Kesfi */
    memset(&r, 0, sizeof(r));
    r.id = g_ag_next_rule_id++;
    snprintf(r.name, sizeof(r.name), "Yeni Cihaz İzleme + SONAR");
    r.enabled = 1;
    r.trigger = AEGIS_TRG_NEW_DEVICE;
    r.min_sev = 1;
    r.min_conf = 0;
    r.actions = AEGIS_ACT_WATCHLIST | AEGIS_ACT_SONAR_SCAN;
    r.ttl_sec = 0;
    r.cooldown_sec = 300;
    g_ag_rules[g_ag_rule_n++] = r;

    /* 4. Kritik CVE & Riskli Port Uyarisi */
    memset(&r, 0, sizeof(r));
    r.id = g_ag_next_rule_id++;
    snprintf(r.name, sizeof(r.name), "Kritik CVE & Riskli Port");
    r.enabled = 1;
    r.trigger = AEGIS_TRG_SONAR_CVE;
    r.threshold_val = 8.0f;
    snprintf(r.pattern, sizeof(r.pattern), "23,445,3389,5900");
    r.actions = AEGIS_ACT_WATCHLIST | AEGIS_ACT_NOTIFY;
    r.ttl_sec = 0;
    r.cooldown_sec = 300;
    g_ag_rules[g_ag_rule_n++] = r;

    /* 5. Supheli / Yasakli Domain Engeli */
    memset(&r, 0, sizeof(r));
    r.id = g_ag_next_rule_id++;
    snprintf(r.name, sizeof(r.name), "Şüpheli Domain / Madenci Engeli");
    r.enabled = 1;
    r.trigger = AEGIS_TRG_DOMAIN;
    snprintf(r.pattern, sizeof(r.pattern), "*torproject*,*xmrig*,*coinhive*,*minexmr*,*pastebin*");
    r.actions = AEGIS_ACT_ARBITER_BLK;
    r.ttl_sec = 0;
    r.cooldown_sec = 60;
    g_ag_rules[g_ag_rule_n++] = r;

    /* 6. Bant Genisligi Somurusu Freni (varsayilan kapali, tek tik acilir) */
    memset(&r, 0, sizeof(r));
    r.id = g_ag_next_rule_id++;
    snprintf(r.name, sizeof(r.name), "Bant Genişliği Sömürüsü Freni");
    r.enabled = 0;
    r.trigger = AEGIS_TRG_TRAFFIC_SPIKE;
    r.threshold_val = 4096.0f; /* 4 MB/s */
    r.actions = AEGIS_ACT_RATE_LIMIT;
    r.rl_down_kbps = 5000;
    r.rl_up_kbps = 2000;
    r.ttl_sec = 300;
    r.cooldown_sec = 120;
    g_ag_rules[g_ag_rule_n++] = r;
}

/* ===== Beyaz Liste & Koruma Kontrolu (kilit icinden cagir) ===== */
static int ag_is_protected_locked(const char *ip, const char *mac,
                                  const char *gw_ip, const char *local_ip) {
    if (ip && ip[0]) {
        if (gw_ip && gw_ip[0] && strcmp(ip, gw_ip) == 0) return 1;
        if (local_ip && local_ip[0] && strcmp(ip, local_ip) == 0) return 1;
    }
    for (int i = 0; i < g_ag_safe_n; i++) {
        if (ip && ip[0] && strcasecmp(g_ag_safe[i].value, ip) == 0) return 1;
        if (mac && mac[0] && strcasecmp(g_ag_safe[i].value, mac) == 0) return 1;
    }
    return 0;
}

static int ag_cooldown_hit_locked(int rule_id, const char *target,
                                  int cooldown_sec, double now) {
    if (cooldown_sec <= 0) return 0;
    for (int i = 0; i < g_ag_cool_n; i++) {
        if (g_ag_cools[i].rule_id == rule_id &&
            strcmp(g_ag_cools[i].target, target) == 0) {
            return (now - g_ag_cools[i].ts) < (double)cooldown_sec;
        }
    }
    return 0;
}

static void ag_cooldown_mark_locked(int rule_id, const char *target, double now) {
    int oldest = 0;
    double ots = 1e30;
    for (int i = 0; i < g_ag_cool_n; i++) {
        if (g_ag_cools[i].rule_id == rule_id &&
            strcmp(g_ag_cools[i].target, target) == 0) {
            g_ag_cools[i].ts = now;
            return;
        }
        if (g_ag_cools[i].ts < ots) {
            ots = g_ag_cools[i].ts;
            oldest = i;
        }
    }
    int slot = (g_ag_cool_n < AG_COOL_MAX) ? g_ag_cool_n++ : oldest;
    g_ag_cools[slot].rule_id = rule_id;
    snprintf(g_ag_cools[slot].target, sizeof(g_ag_cools[slot].target), "%.95s", target);
    g_ag_cools[slot].ts = now;
}

static int ag_push_event_locked(const AegisEvent *ev) {
    if (g_ag_event_n >= AEGIS_MAX_EVENTS) {
        /* En eski pasif olayi dusur (aktif/bekleyenleri koru) */
        int drop = 0;
        for (int i = 0; i < g_ag_event_n; i++) {
            if (g_ag_events[i].status != AEGIS_EV_ACTIVE &&
                g_ag_events[i].status != AEGIS_EV_PENDING) {
                drop = i;
                break;
            }
        }
        for (int i = drop; i < g_ag_event_n - 1; i++)
            g_ag_events[i] = g_ag_events[i + 1];
        g_ag_event_n--;
    }
    g_ag_events[g_ag_event_n] = *ev;
    g_ag_events[g_ag_event_n].id = g_ag_next_ev_id++;
    int id = g_ag_events[g_ag_event_n].id;
    g_ag_event_n++;
    return id;
}

/* ===== Aksiyon Uygulayici & Geri Alici (KILIT DISINDA CAGIRILIR!) ===== */
static void ag_append_txt(char *dst, size_t sz, const char *part) {
    if (!dst || !part || !part[0]) return;
    size_t l = strlen(dst);
    if (l + 4 >= sz) return;
    if (l > 0) snprintf(dst + l, sz - l, " + %s", part);
    else       snprintf(dst, sz, "%s", part);
}

static void ag_execute_actions_unlocked(AegisEvent *ev) {
    unsigned applied = 0;
    int any_fail = 0;
    char out[128] = "";

    /* 1. Izleme listesi */
    if ((ev->actions & AEGIS_ACT_WATCHLIST) && ev->target_ip[0] && g_ag_wl_set) {
        int already = (g_ag_wl_has && g_ag_wl_has(ev->target_ip));
        if (!already) {
            if (g_ag_wl_set(ev->target_ip, 1) > 0) {
                ev->watchlist_added = 1;
                applied |= AEGIS_ACT_WATCHLIST;
                ag_append_txt(out, sizeof(out), "İzleme");
            }
        } else {
            applied |= AEGIS_ACT_WATCHLIST;
            ag_append_txt(out, sizeof(out), "İzlemede");
        }
    }

    /* 2. ARP KES (kara delik karantina) */
    if ((ev->actions & AEGIS_ACT_ARP_BLOCK) && ev->target_ip[0]) {
        int rc = arp_block_set(ev->target_ip, ev->target_mac, 1);
        if (rc >= 0) {
            applied |= AEGIS_ACT_ARP_BLOCK;
            ag_append_txt(out, sizeof(out), "ARP KES");
        } else {
            any_fail = 1;
            ag_append_txt(out, sizeof(out), "ARP hata");
        }
    }

    /* 3. Hiz limiti (tc/HTB) */
    if ((ev->actions & AEGIS_ACT_RATE_LIMIT) && ev->target_ip[0]) {
        int dn = ev->rl_down_kbps > 0 ? ev->rl_down_kbps : 1000;
        int up = ev->rl_up_kbps > 0 ? ev->rl_up_kbps : 500;
        int rc = arbiter_ratelimit_set(ev->target_ip, dn, up);
        if (rc == ARB_RL_OK) {
            applied |= AEGIS_ACT_RATE_LIMIT;
            char b[40];
            snprintf(b, sizeof(b), "Hız %d/%dk", dn, up);
            ag_append_txt(out, sizeof(out), b);
        } else {
            any_fail = 1;
            ag_append_txt(out, sizeof(out), "Hız hata");
        }
    }

    /* 4. ARBITER domain engeli */
    if ((ev->actions & AEGIS_ACT_ARBITER_BLK) && ev->target_ip[0] && ev->domain[0]) {
        arbiter_set_enabled(1);
        int rc = arbiter_add_rule(ev->target_ip, ev->domain, ARB_MODE_BOTH);
        if (rc >= 0) {
            applied |= AEGIS_ACT_ARBITER_BLK;
            ag_append_txt(out, sizeof(out), "ARBITER Blok");
        } else {
            any_fail = 1;
            ag_append_txt(out, sizeof(out), "ARBITER hata");
        }
    }

    /* 5. SONAR Top 100 tarama (baska tarama calismiyorsa) */
    if ((ev->actions & AEGIS_ACT_SONAR_SCAN) && ev->target_ip[0]) {
        if (!portscan_is_running()) {
            portscan_start_top(ev->target_ip, PS_SCAN_CONNECT);
            applied |= AEGIS_ACT_SONAR_SCAN;
            ag_append_txt(out, sizeof(out), "SONAR Top100");
        } else {
            ag_append_txt(out, sizeof(out), "SONAR meşgul");
        }
    }

    /* 6. Adli PCAP kaydi baslat */
    if (ev->actions & AEGIS_ACT_PCAP_REC) {
        if (!full_monitor_pcap_record_is_active()) {
            char ip_clean[48];
            size_t j = 0;
            for (size_t i = 0; ev->target_ip[i] && j + 1 < sizeof(ip_clean); i++) {
                char c = ev->target_ip[i];
                ip_clean[j++] = (isalnum((unsigned char)c) ? c : '_');
            }
            ip_clean[j] = '\0';
            time_t now = time(NULL);
            struct tm tm_s;
            localtime_r(&now, &tm_s);
            snprintf(ev->pcap_path, sizeof(ev->pcap_path),
                     "/tmp/aegis_%s_%02d%02d%02d.pcap",
                     ip_clean[0] ? ip_clean : "lan",
                     tm_s.tm_hour, tm_s.tm_min, tm_s.tm_sec);
            if (full_monitor_pcap_record_start(ev->pcap_path) == 0) {
                applied |= AEGIS_ACT_PCAP_REC;
                ag_append_txt(out, sizeof(out), "PCAP Kayıt");
            } else {
                ev->pcap_path[0] = '\0';
                any_fail = 1;
                ag_append_txt(out, sizeof(out), "PCAP hata");
            }
        } else {
            ag_append_txt(out, sizeof(out), "PCAP zaten açık");
        }
    }

    /* 7. Sadece bildirim */
    if ((ev->actions & AEGIS_ACT_NOTIFY) && !applied) {
        applied |= AEGIS_ACT_NOTIFY;
        ag_append_txt(out, sizeof(out), "Bildirildi");
    }

    ev->applied_actions = applied;
    if (applied == 0 && any_fail) {
        ev->status = AEGIS_EV_FAILED;
    } else {
        ev->status = AEGIS_EV_ACTIVE;
    }
    snprintf(ev->outcome, sizeof(ev->outcome), "%.127s",
             out[0] ? out : "İşlendi");
}

static void ag_revert_actions_unlocked(const AegisEvent *ev, char *out_msg, size_t out_sz) {
    out_msg[0] = '\0';
    if (ev->applied_actions & AEGIS_ACT_ARP_BLOCK) {
        arp_block_set(ev->target_ip, ev->target_mac, 0);
        ag_append_txt(out_msg, out_sz, "ARP açıldı");
    }
    if (ev->applied_actions & AEGIS_ACT_RATE_LIMIT) {
        arbiter_ratelimit_remove(ev->target_ip);
        ag_append_txt(out_msg, out_sz, "Hız limiti kaldırıldı");
    }
    if ((ev->applied_actions & AEGIS_ACT_ARBITER_BLK) && ev->domain[0]) {
        arbiter_unblock_observed(ev->target_ip, ev->domain);
        ag_append_txt(out_msg, out_sz, "ARBITER açıldı");
    }
    if ((ev->applied_actions & AEGIS_ACT_WATCHLIST) && ev->watchlist_added && g_ag_wl_set) {
        g_ag_wl_set(ev->target_ip, 0);
        ag_append_txt(out_msg, out_sz, "İzlemeden çıkarıldı");
    }
    if ((ev->applied_actions & AEGIS_ACT_PCAP_REC) && ev->pcap_path[0]) {
        if (full_monitor_pcap_record_is_active()) {
            full_monitor_pcap_record_stop();
            ag_append_txt(out_msg, out_sz, "PCAP durduruldu");
        }
    }
    if (!out_msg[0]) snprintf(out_msg, out_sz, "Geri alındı");
}

/* ===== Yasam Dongusu ===== */
void aegis_init(void) {
    if (g_ag_inited) return;
    platform_mutex_init(&g_ag_lock);
    g_ag_inited = 1;
    ag_resolve_cfg_path();

    platform_mutex_lock(&g_ag_lock);
    g_ag_mode = AEGIS_MODE_DRYRUN;
    ag_load_defaults_locked();
    platform_mutex_unlock(&g_ag_lock);

    /* Kayitli konfigurasyon varsa yukle (yoksa varsayilanlar kalir) */
    aegis_load_config();
}

void aegis_cleanup(void) {
    if (!g_ag_inited) return;
    aegis_save_config();
    platform_mutex_destroy(&g_ag_lock);
    g_ag_inited = 0;
}

void aegis_set_watchlist_hooks(AegisWatchlistHasFn has_fn, AegisWatchlistFn set_fn) {
    g_ag_wl_has = has_fn;
    g_ag_wl_set = set_fn;
}

/* ===== Mod & Disk Kaliciligi ===== */
void aegis_set_mode(AegisMode mode) {
    if (!g_ag_inited) aegis_init();
    if (mode < AEGIS_MODE_OFF || mode > AEGIS_MODE_AUTO) return;
    platform_mutex_lock(&g_ag_lock);
    g_ag_mode = mode;
    platform_mutex_unlock(&g_ag_lock);
    aegis_save_config();
}

AegisMode aegis_get_mode(void) {
    if (!g_ag_inited) return AEGIS_MODE_DRYRUN;
    platform_mutex_lock(&g_ag_lock);
    AegisMode m = g_ag_mode;
    platform_mutex_unlock(&g_ag_lock);
    return m;
}

int aegis_save_config(void) {
    if (!g_ag_inited || !g_ag_cfg_path[0]) return -1;
    char tmp_path[280];
    snprintf(tmp_path, sizeof(tmp_path), "%.255s.tmp", g_ag_cfg_path);

    FILE *fp = fopen(tmp_path, "w");
    if (!fp) return -1;

    platform_mutex_lock(&g_ag_lock);
    fprintf(fp, "# Ashwire AEGIS Configuration v1\n");
    fprintf(fp, "MODE|%d\n", (int)g_ag_mode);
    for (int i = 0; i < g_ag_rule_n; i++) {
        const AegisRule *r = &g_ag_rules[i];
        char nm[64], pt[128];
        ag_sanitize_field(r->name, nm, sizeof(nm));
        ag_sanitize_field(r->pattern, pt, sizeof(pt));
        fprintf(fp, "RULE|%d|%d|%d|%d|%d|%.2f|%u|%d|%d|%d|%d|%s|%s\n",
                r->id, r->enabled, (int)r->trigger, r->min_sev, r->min_conf,
                r->threshold_val, r->actions, r->rl_down_kbps, r->rl_up_kbps,
                r->ttl_sec, r->cooldown_sec, nm, pt);
    }
    for (int i = 0; i < g_ag_safe_n; i++) {
        char val[64], note[64];
        ag_sanitize_field(g_ag_safe[i].value, val, sizeof(val));
        ag_sanitize_field(g_ag_safe[i].note, note, sizeof(note));
        fprintf(fp, "SAFE|%s|%s\n", val, note);
    }
    platform_mutex_unlock(&g_ag_lock);

    fclose(fp);
    if (rename(tmp_path, g_ag_cfg_path) != 0) {
        unlink(tmp_path);
        return -1;
    }
    return 0;
}

int aegis_load_config(void) {
    if (!g_ag_inited || !g_ag_cfg_path[0]) return -1;
    FILE *fp = fopen(g_ag_cfg_path, "r");
    if (!fp) return -1;

    AegisRule loaded_rules[AEGIS_MAX_RULES];
    int rn = 0, max_id = 0;
    AegisSafeEntry loaded_safe[AEGIS_MAX_SAFELIST];
    int sn = 0;
    int loaded_mode = -1;

    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        size_t l = strlen(line);
        while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
        if (l == 0 || line[0] == '#') continue;

        if (strncmp(line, "MODE|", 5) == 0) {
            int m = atoi(line + 5);
            if (m >= AEGIS_MODE_OFF && m <= AEGIS_MODE_AUTO) loaded_mode = m;
        } else if (strncmp(line, "RULE|", 5) == 0 && rn < AEGIS_MAX_RULES) {
            /* 13 alan: id|en|trg|sev|conf|thr|act|dn|up|ttl|cd|name|pat */
            char *p = line + 5;
            char *fields[14];
            int nf = 0;
            while (nf < 13) {
                fields[nf++] = p;
                char *bar = strchr(p, '|');
                if (!bar) break;
                *bar = '\0';
                p = bar + 1;
            }
            if (nf >= 12) {
                AegisRule *r = &loaded_rules[rn];
                memset(r, 0, sizeof(*r));
                r->id            = atoi(fields[0]);
                r->enabled       = atoi(fields[1]) ? 1 : 0;
                int trg          = atoi(fields[2]);
                r->trigger       = (trg >= 0 && trg < AEGIS_TRG_COUNT) ? (AegisTriggerKind)trg : AEGIS_TRG_IDS_ALERT;
                r->min_sev       = atoi(fields[3]);
                r->min_conf      = atoi(fields[4]);
                r->threshold_val = (float)atof(fields[5]);
                r->actions       = (unsigned)strtoul(fields[6], NULL, 10);
                r->rl_down_kbps  = atoi(fields[7]);
                r->rl_up_kbps    = atoi(fields[8]);
                r->ttl_sec       = atoi(fields[9]);
                r->cooldown_sec  = atoi(fields[10]);
                snprintf(r->name, sizeof(r->name), "%.63s", fields[11]);
                if (nf >= 13) snprintf(r->pattern, sizeof(r->pattern), "%.127s", fields[12]);
                if (r->id <= 0) r->id = max_id + 1;
                if (r->id > max_id) max_id = r->id;
                rn++;
            }
        } else if (strncmp(line, "SAFE|", 5) == 0 && sn < AEGIS_MAX_SAFELIST) {
            char *p = line + 5;
            char *bar = strchr(p, '|');
            if (bar) {
                *bar = '\0';
                if (p[0]) {
                    snprintf(loaded_safe[sn].value, sizeof(loaded_safe[sn].value), "%.63s", p);
                    snprintf(loaded_safe[sn].note, sizeof(loaded_safe[sn].note), "%.63s", bar + 1);
                    sn++;
                }
            }
        }
    }
    fclose(fp);

    platform_mutex_lock(&g_ag_lock);
    if (loaded_mode >= 0) g_ag_mode = (AegisMode)loaded_mode;
    if (rn > 0) {
        memcpy(g_ag_rules, loaded_rules, (size_t)rn * sizeof(AegisRule));
        g_ag_rule_n = rn;
        g_ag_next_rule_id = max_id + 1;
    }
    if (sn > 0) {
        memcpy(g_ag_safe, loaded_safe, (size_t)sn * sizeof(AegisSafeEntry));
        g_ag_safe_n = sn;
    }
    platform_mutex_unlock(&g_ag_lock);
    return 0;
}

void aegis_reset_default_rules(void) {
    if (!g_ag_inited) aegis_init();
    platform_mutex_lock(&g_ag_lock);
    ag_load_defaults_locked();
    platform_mutex_unlock(&g_ag_lock);
    aegis_save_config();
}

/* ===== Kural CRUD ===== */
int aegis_get_rules(AegisRule *out, int max_count) {
    if (!g_ag_inited || !out || max_count <= 0) return 0;
    platform_mutex_lock(&g_ag_lock);
    int n = g_ag_rule_n < max_count ? g_ag_rule_n : max_count;
    if (n > 0) memcpy(out, g_ag_rules, (size_t)n * sizeof(AegisRule));
    platform_mutex_unlock(&g_ag_lock);
    return n;
}

int aegis_upsert_rule(const AegisRule *rule) {
    if (!g_ag_inited || !rule || !rule->name[0]) return -1;
    platform_mutex_lock(&g_ag_lock);
    int res_id = -1;
    if (rule->id > 0) {
        for (int i = 0; i < g_ag_rule_n; i++) {
            if (g_ag_rules[i].id == rule->id) {
                uint32_t old_cnt = g_ag_rules[i].trigger_count;
                double old_ts = g_ag_rules[i].last_triggered;
                g_ag_rules[i] = *rule;
                g_ag_rules[i].trigger_count = old_cnt;
                g_ag_rules[i].last_triggered = old_ts;
                res_id = rule->id;
                break;
            }
        }
    }
    if (res_id < 0 && g_ag_rule_n < AEGIS_MAX_RULES) {
        AegisRule nr = *rule;
        nr.id = g_ag_next_rule_id++;
        nr.trigger_count = 0;
        nr.last_triggered = 0.0;
        if (nr.actions == 0) nr.actions = AEGIS_ACT_NOTIFY;
        if (nr.cooldown_sec <= 0) nr.cooldown_sec = 60;
        g_ag_rules[g_ag_rule_n++] = nr;
        res_id = nr.id;
    }
    platform_mutex_unlock(&g_ag_lock);
    if (res_id > 0) aegis_save_config();
    return res_id;
}

int aegis_delete_rule(int rule_id) {
    if (!g_ag_inited || rule_id <= 0) return 0;
    int removed = 0;
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_rule_n; i++) {
        if (g_ag_rules[i].id == rule_id) {
            for (int k = i; k < g_ag_rule_n - 1; k++)
                g_ag_rules[k] = g_ag_rules[k + 1];
            g_ag_rule_n--;
            removed = 1;
            break;
        }
    }
    platform_mutex_unlock(&g_ag_lock);
    if (removed) aegis_save_config();
    return removed;
}

int aegis_toggle_rule(int rule_id) {
    if (!g_ag_inited || rule_id <= 0) return -1;
    int state = -1;
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_rule_n; i++) {
        if (g_ag_rules[i].id == rule_id) {
            g_ag_rules[i].enabled = !g_ag_rules[i].enabled;
            state = g_ag_rules[i].enabled;
            break;
        }
    }
    platform_mutex_unlock(&g_ag_lock);
    if (state >= 0) aegis_save_config();
    return state;
}

/* ===== Beyaz Liste & Baseline ===== */
int aegis_get_safelist(AegisSafeEntry *out, int max_count) {
    if (!g_ag_inited || !out || max_count <= 0) return 0;
    platform_mutex_lock(&g_ag_lock);
    int n = g_ag_safe_n < max_count ? g_ag_safe_n : max_count;
    if (n > 0) memcpy(out, g_ag_safe, (size_t)n * sizeof(AegisSafeEntry));
    platform_mutex_unlock(&g_ag_lock);
    return n;
}

int aegis_safelist_add(const char *ip_or_mac, const char *note) {
    if (!g_ag_inited || !ip_or_mac || !ip_or_mac[0]) return -1;
    while (*ip_or_mac == ' ') ip_or_mac++;
    if (!ip_or_mac[0]) return -1;

    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_safe_n; i++) {
        if (strcasecmp(g_ag_safe[i].value, ip_or_mac) == 0) {
            platform_mutex_unlock(&g_ag_lock);
            return 0;
        }
    }
    if (g_ag_safe_n >= AEGIS_MAX_SAFELIST) {
        platform_mutex_unlock(&g_ag_lock);
        return -1;
    }
    snprintf(g_ag_safe[g_ag_safe_n].value, sizeof(g_ag_safe[g_ag_safe_n].value),
             "%.63s", ip_or_mac);
    snprintf(g_ag_safe[g_ag_safe_n].note, sizeof(g_ag_safe[g_ag_safe_n].note),
             "%.63s", (note && note[0]) ? note : "Güvenilir Cihaz");
    g_ag_safe_n++;
    platform_mutex_unlock(&g_ag_lock);
    aegis_save_config();
    return 1;
}

int aegis_safelist_remove(int index) {
    if (!g_ag_inited) return 0;
    int removed = 0;
    platform_mutex_lock(&g_ag_lock);
    if (index >= 0 && index < g_ag_safe_n) {
        for (int k = index; k < g_ag_safe_n - 1; k++)
            g_ag_safe[k] = g_ag_safe[k + 1];
        g_ag_safe_n--;
        removed = 1;
    }
    platform_mutex_unlock(&g_ag_lock);
    if (removed) aegis_save_config();
    return removed;
}

int aegis_is_protected(const char *ip, const char *mac,
                       const char *gw_ip, const char *local_ip) {
    if (!g_ag_inited) return 0;
    platform_mutex_lock(&g_ag_lock);
    int p = ag_is_protected_locked(ip, mac, gw_ip, local_ip);
    platform_mutex_unlock(&g_ag_lock);
    return p;
}

void aegis_refresh_baseline(const ScanResults *scan) {
    if (!g_ag_inited || !scan) return;
    platform_mutex_lock(&g_ag_lock);
    g_ag_base_n = 0;
    for (int i = 0; i < scan->device_count && g_ag_base_n < AEGIS_MAX_BASELINE; i++) {
        if (scan->devices[i].mac[0]) {
            snprintf(g_ag_base_macs[g_ag_base_n++], MAX_MAC_LEN, "%.17s",
                     scan->devices[i].mac);
        }
    }
    g_ag_base_ready = (g_ag_base_n > 0) ? 1 : 0;
    platform_mutex_unlock(&g_ag_lock);
}

int aegis_get_baseline_macs(char out[][MAX_MAC_LEN], int max_count) {
    if (!g_ag_inited || !out || max_count <= 0) return 0;
    platform_mutex_lock(&g_ag_lock);
    int n = g_ag_base_n < max_count ? g_ag_base_n : max_count;
    for (int i = 0; i < n; i++)
        snprintf(out[i], MAX_MAC_LEN, "%.17s", g_ag_base_macs[i]);
    platform_mutex_unlock(&g_ag_lock);
    return n;
}

/* ===== Tetikleyici Isleme (Aday Olayi Mod'a Gore Yurutur) ===== */
static void ag_fire_candidate(const AegisRule *rule, const char *ip, const char *mac,
                              const char *domain, const char *detail,
                              const char *gw_ip, const char *local_ip,
                              double now_mono) {
    if (!rule || !ip || !ip[0]) return;

    char cool_key[96];
    if (domain && domain[0])
        snprintf(cool_key, sizeof(cool_key), "%.44s|%.48s", ip, domain);
    else
        snprintf(cool_key, sizeof(cool_key), "%.95s", ip);

    int blocked_safe = 0;
    AegisMode mode = AEGIS_MODE_OFF;
    AegisEvent ev;
    memset(&ev, 0, sizeof(ev));

    platform_mutex_lock(&g_ag_lock);
    mode = g_ag_mode;
    if (mode == AEGIS_MODE_OFF) {
        platform_mutex_unlock(&g_ag_lock);
        return;
    }
    if (ag_cooldown_hit_locked(rule->id, cool_key, rule->cooldown_sec, now_mono)) {
        platform_mutex_unlock(&g_ag_lock);
        return;
    }

    /* Sadece yikici/kisitlayici aksiyonlar beyaz listede korunur
     * (izleme/bildirim/SONAR yine de guvenle calisabilir; ARP KES / HIZ / ARBITER engellenir). */
    unsigned restrictive = AEGIS_ACT_ARP_BLOCK | AEGIS_ACT_RATE_LIMIT | AEGIS_ACT_ARBITER_BLK;
    if ((rule->actions & restrictive) &&
        ag_is_protected_locked(ip, mac, gw_ip, local_ip)) {
        blocked_safe = 1;
    }

    ag_cooldown_mark_locked(rule->id, cool_key, now_mono);
    for (int i = 0; i < g_ag_rule_n; i++) {
        if (g_ag_rules[i].id == rule->id) {
            g_ag_rules[i].trigger_count++;
            g_ag_rules[i].last_triggered = now_mono;
            break;
        }
    }
    g_ag_stat_triggers++;

    time_t wall = time(NULL);
    ev.created_ts   = wall;
    ev.expires_ts   = (rule->ttl_sec > 0 && !blocked_safe && mode == AEGIS_MODE_AUTO)
                          ? (wall + rule->ttl_sec) : 0;
    ev.rule_id      = rule->id;
    snprintf(ev.rule_name, sizeof(ev.rule_name), "%.63s", rule->name);
    ev.trigger      = rule->trigger;
    ev.actions      = rule->actions;
    ev.rl_down_kbps = rule->rl_down_kbps;
    ev.rl_up_kbps   = rule->rl_up_kbps;
    snprintf(ev.target_ip, sizeof(ev.target_ip), "%.45s", ip);
    if (mac && mac[0]) snprintf(ev.target_mac, sizeof(ev.target_mac), "%.17s", mac);
    if (domain && domain[0]) snprintf(ev.domain, sizeof(ev.domain), "%.159s", domain);
    snprintf(ev.detail, sizeof(ev.detail), "%.191s", detail ? detail : "");

    if (blocked_safe) {
        ev.status = AEGIS_EV_BLOCKED_SAFE;
        snprintf(ev.outcome, sizeof(ev.outcome), "Beyaz liste / GW / yerel koruma engelledi");
        ag_push_event_locked(&ev);
        platform_mutex_unlock(&g_ag_lock);
        return;
    }

    if (mode == AEGIS_MODE_DRYRUN) {
        ev.status = AEGIS_EV_SIMULATED;
        snprintf(ev.outcome, sizeof(ev.outcome), "Gözlem modu (simüle edildi)");
        ag_push_event_locked(&ev);
        platform_mutex_unlock(&g_ag_lock);
        return;
    }

    if (mode == AEGIS_MODE_APPROVAL) {
        ev.status = AEGIS_EV_PENDING;
        snprintf(ev.outcome, sizeof(ev.outcome), "Onay bekleniyor");
        ag_push_event_locked(&ev);
        platform_mutex_unlock(&g_ag_lock);
        return;
    }

    /* AEGIS_MODE_AUTO: kilidi birakip aksiyonu uygula, sonra sonucu kaydet */
    platform_mutex_unlock(&g_ag_lock);

    ag_execute_actions_unlocked(&ev);

    platform_mutex_lock(&g_ag_lock);
    if (ev.status == AEGIS_EV_ACTIVE) g_ag_stat_applied++;
    ag_push_event_locked(&ev);
    platform_mutex_unlock(&g_ag_lock);
}

/* ===== Yardimci: scan icinden IP->MAC bul ===== */
static void ag_find_mac(const ScanResults *scan, const char *ip, char *out, size_t sz) {
    out[0] = '\0';
    if (!scan || !ip || !ip[0]) return;
    for (int i = 0; i < scan->device_count; i++) {
        if (strcmp(scan->devices[i].ip, ip) == 0) {
            snprintf(out, sz, "%s", scan->devices[i].mac);
            return;
        }
    }
}

/* ===== Periyodik Degerlendirme & TTL Motoru ===== */
void aegis_tick(const ScanResults *scan) {
    if (!g_ag_inited) aegis_init();
    double now_mono = ag_now_mono();
    time_t wall = time(NULL);

    if (scan) {
        platform_mutex_lock(&g_ag_lock);
        if (scan->gateway_ip[0]) snprintf(g_ag_gw_ip, sizeof(g_ag_gw_ip), "%s", scan->gateway_ip);
        if (scan->local_ip[0])   snprintf(g_ag_local_ip, sizeof(g_ag_local_ip), "%s", scan->local_ip);
        platform_mutex_unlock(&g_ag_lock);
    }

    /* 1. Sureli karantina (TTL) bitis kontrolu — mod ne olursa olsun calisir! */
    AegisEvent expired_list[16];
    int exp_n = 0;
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_event_n && exp_n < 16; i++) {
        if (g_ag_events[i].status == AEGIS_EV_ACTIVE &&
            g_ag_events[i].expires_ts > 0 &&
            wall >= g_ag_events[i].expires_ts) {
            expired_list[exp_n++] = g_ag_events[i];
            g_ag_events[i].status = AEGIS_EV_EXPIRED;
            g_ag_stat_expired++;
        }
    }
    platform_mutex_unlock(&g_ag_lock);

    for (int i = 0; i < exp_n; i++) {
        char msg[128];
        ag_revert_actions_unlocked(&expired_list[i], msg, sizeof(msg));
        platform_mutex_lock(&g_ag_lock);
        for (int k = 0; k < g_ag_event_n; k++) {
            if (g_ag_events[k].id == expired_list[i].id) {
                snprintf(g_ag_events[k].outcome, sizeof(g_ag_events[k].outcome),
                         "Süre doldu: %.105s", msg);
                break;
            }
        }
        platform_mutex_unlock(&g_ag_lock);
    }

    /* 2. Baseline ilk kurulumu (ilk ARP taramasi tamamlaninca mevcut agi kaydet) */
    if (scan && scan->device_count > 0) {
        platform_mutex_lock(&g_ag_lock);
        if (!g_ag_base_ready) {
            g_ag_base_n = 0;
            for (int i = 0; i < scan->device_count && g_ag_base_n < AEGIS_MAX_BASELINE; i++) {
                if (scan->devices[i].mac[0]) {
                    snprintf(g_ag_base_macs[g_ag_base_n++], MAX_MAC_LEN, "%.17s",
                             scan->devices[i].mac);
                }
            }
            if (g_ag_base_n > 0) g_ag_base_ready = 1;
        }
        platform_mutex_unlock(&g_ag_lock);
    }

    /* 3. Mod KAPALI ise yeni kural degerlendirmesi yapma */
    AegisRule rules[AEGIS_MAX_RULES];
    int rn = 0;
    AegisMode mode = AEGIS_MODE_OFF;
    char gw_ip[MAX_IP_LEN], local_ip[MAX_IP_LEN];
    platform_mutex_lock(&g_ag_lock);
    mode = g_ag_mode;
    rn = g_ag_rule_n;
    if (rn > 0) memcpy(rules, g_ag_rules, (size_t)rn * sizeof(AegisRule));
    snprintf(gw_ip, sizeof(gw_ip), "%s", g_ag_gw_ip);
    snprintf(local_ip, sizeof(local_ip), "%s", g_ag_local_ip);
    platform_mutex_unlock(&g_ag_lock);

    if (mode == AEGIS_MODE_OFF || rn <= 0) return;

    /* Hangi tetikleyici turleri aktif kurallarda var? (yalnizca gerekenleri cek) */
    int need_ids = 0, need_dev = 0, need_dom = 0, need_cve = 0, need_trf = 0, need_cam = 0;
    for (int i = 0; i < rn; i++) {
        if (!rules[i].enabled) continue;
        switch (rules[i].trigger) {
        case AEGIS_TRG_IDS_ALERT:     need_ids = 1; break;
        case AEGIS_TRG_NEW_DEVICE:    need_dev = 1; break;
        case AEGIS_TRG_DOMAIN:        need_dom = 1; break;
        case AEGIS_TRG_SONAR_CVE:     need_cve = 1; break;
        case AEGIS_TRG_TRAFFIC_SPIKE: need_trf = 1; break;
        case AEGIS_TRG_NEW_CAMERA:    need_cam = 1; break;
        default: break;
        }
    }

    /* 4A. WARDEN IDS Alarmlari */
    if (need_ids) {
        static IdsGuiAlert alerts[IDS_MAX_GUI_ALERTS];
        int an = ids_get_alerts_snapshot(alerts, IDS_MAX_GUI_ALERTS);
        for (int a = 0; a < an; a++) {
            const IdsGuiAlert *al = &alerts[a];
            if (al->status == IDS_ALERT_STATUS_FALSEPOS) continue;
            int sev = ag_sev_rank(al->severity);
            const char *offender = al->src_ip[0] ? al->src_ip : al->dst_ip;
            if (!offender || !offender[0]) continue;
            char mac[MAX_MAC_LEN];
            ag_find_mac(scan, offender, mac, sizeof(mac));

            for (int r = 0; r < rn; r++) {
                if (!rules[r].enabled || rules[r].trigger != AEGIS_TRG_IDS_ALERT) continue;
                if (sev < rules[r].min_sev) continue;
                if ((int)al->confidence < rules[r].min_conf) continue;
                if (rules[r].pattern[0]) {
                    char hay[220];
                    snprintf(hay, sizeof(hay), "%.63s %.127s", al->sig_name, al->description);
                    if (!ag_pattern_matches(rules[r].pattern, hay)) continue;
                }
                char det[192];
                snprintf(det, sizeof(det), "%.56s (%.15s, %%%u) -> %.45s:%u",
                         al->sig_name, al->severity, al->confidence,
                         al->dst_ip[0] ? al->dst_ip : "-", al->dst_port);
                ag_fire_candidate(&rules[r], offender, mac, "", det, gw_ip, local_ip, now_mono);
            }
        }
    }

    /* 4B. Yeni / Bilinmeyen Cihaz (MAC) */
    if (need_dev && scan && g_ag_base_ready) {
        for (int d = 0; d < scan->device_count; d++) {
            const Device *dev = &scan->devices[d];
            if (!dev->ip[0] || !dev->mac[0] || dev->is_gateway || dev->is_local) continue;

            int known = 0;
            platform_mutex_lock(&g_ag_lock);
            for (int b = 0; b < g_ag_base_n; b++) {
                if (strcasecmp(g_ag_base_macs[b], dev->mac) == 0) { known = 1; break; }
            }
            if (!known && g_ag_base_n < AEGIS_MAX_BASELINE) {
                snprintf(g_ag_base_macs[g_ag_base_n++], MAX_MAC_LEN, "%.17s", dev->mac);
            }
            platform_mutex_unlock(&g_ag_lock);
            if (known) continue;

            char hay[200];
            snprintf(hay, sizeof(hay), "%.63s %.63s %.63s", dev->vendor, dev->type, dev->hostname);
            for (int r = 0; r < rn; r++) {
                if (!rules[r].enabled || rules[r].trigger != AEGIS_TRG_NEW_DEVICE) continue;
                if (rules[r].pattern[0] && !ag_pattern_matches(rules[r].pattern, hay)) continue;
                char det[192];
                snprintf(det, sizeof(det), "Yeni MAC: %s (%s)",
                         dev->mac, dev->vendor[0] ? dev->vendor : "Bilinmeyen üretici");
                ag_fire_candidate(&rules[r], dev->ip, dev->mac, "", det, gw_ip, local_ip, now_mono);
            }
        }
    }

    /* 4C. ARBITER / SIPHON Domain & SNI Gozlemleri */
    if (need_dom) {
        static ArbiterObs obs[256];
        int on = arbiter_observations(obs, 256);
        for (int o = 0; o < on; o++) {
            if (!obs[o].ip[0] || !obs[o].domain[0] || obs[o].blocked) continue;
            char mac[MAX_MAC_LEN];
            ag_find_mac(scan, obs[o].ip, mac, sizeof(mac));
            for (int r = 0; r < rn; r++) {
                if (!rules[r].enabled || rules[r].trigger != AEGIS_TRG_DOMAIN) continue;
                if (!rules[r].pattern[0]) continue;
                if (!ag_pattern_matches(rules[r].pattern, obs[o].domain)) continue;
                char det[192];
                snprintf(det, sizeof(det), "Domain eşleşti: %.120s (x%lu)",
                         obs[o].domain, obs[o].count);
                ag_fire_candidate(&rules[r], obs[o].ip, mac, obs[o].domain, det,
                                  gw_ip, local_ip, now_mono);
            }
        }
    }

    /* 4D. SONAR Kritik CVE & Riskli Portlar */
    if (need_cve) {
        static PortScanTargetSummary sums[64];
        int sn = portscan_get_all_results(sums, 64);
        for (int s = 0; s < sn; s++) {
            if (!sums[s].target_ip[0] || !sums[s].scan_complete) continue;
            char mac[MAX_MAC_LEN];
            ag_find_mac(scan, sums[s].target_ip, mac, sizeof(mac));

            for (int r = 0; r < rn; r++) {
                if (!rules[r].enabled || rules[r].trigger != AEGIS_TRG_SONAR_CVE) continue;
                int hit_cvss = (rules[r].threshold_val > 0.1f &&
                                sums[s].max_cvss >= rules[r].threshold_val);
                int hit_port = 0;
                int matched_port = 0;
                if (!hit_cvss && rules[r].pattern[0] && sums[s].open_count > 0) {
                    PortScanResults full;
                    memset(&full, 0, sizeof(full));
                    if (portscan_get_results(sums[s].target_ip, &full)) {
                        for (int p = 0; p < full.ports_count; p++) {
                            if (full.ports[p].status == PORT_OPEN &&
                                ag_port_in_csv(rules[r].pattern, full.ports[p].port)) {
                                hit_port = 1;
                                matched_port = full.ports[p].port;
                                break;
                            }
                        }
                        portscan_free_results(&full);
                    }
                }
                if (!hit_cvss && !hit_port) continue;
                char det[192];
                if (hit_cvss)
                    snprintf(det, sizeof(det), "SONAR CVSS %.1f (%d CVE, %d açık port)",
                             sums[s].max_cvss, sums[s].total_vulns_found, sums[s].open_count);
                else
                    snprintf(det, sizeof(det), "SONAR riskli açık port: %d (%d açık port)",
                             matched_port, sums[s].open_count);
                ag_fire_candidate(&rules[r], sums[s].target_ip, mac, "", det,
                                  gw_ip, local_ip, now_mono);
            }
        }
    }

    /* 4E. Canli Trafik Patlamasi (ATLAS hiz olceri) */
    if (need_trf) {
        static AtlasHostRate rates[128];
        int hrn = atlas_get_host_rates(rates, 128);
        for (int h = 0; h < hrn; h++) {
            float total_kbps = (rates[h].bps_out + rates[h].bps_in) / 1024.0f;
            if (total_kbps <= 1.0f) continue;
            char mac[MAX_MAC_LEN];
            ag_find_mac(scan, rates[h].ip, mac, sizeof(mac));
            for (int r = 0; r < rn; r++) {
                if (!rules[r].enabled || rules[r].trigger != AEGIS_TRG_TRAFFIC_SPIKE) continue;
                float lim = rules[r].threshold_val > 10.0f ? rules[r].threshold_val : 2048.0f;
                if (total_kbps < lim) continue;
                char det[192];
                snprintf(det, sizeof(det), "Trafik patlaması: %.0f KB/s (eşik %.0f KB/s, %.0f pkt/s)",
                         total_kbps, lim, rates[h].pps);
                ag_fire_candidate(&rules[r], rates[h].ip, mac, "", det,
                                  gw_ip, local_ip, now_mono);
            }
        }
    }

    /* 4F. SENTINEL Yeni IP Kamera Kesfi */
    if (need_cam) {
        static CameraDevice cams[64];
        int cn = sentinel_discovery_get_cameras(cams, 64);
        for (int c = 0; c < cn; c++) {
            if (!cams[c].ip[0]) continue;
            int seen = 0;
            platform_mutex_lock(&g_ag_lock);
            for (int k = 0; k < g_ag_seen_cam_n; k++) {
                if (strcmp(g_ag_seen_cams[k], cams[c].ip) == 0) { seen = 1; break; }
            }
            if (!seen && g_ag_seen_cam_n < AG_SEEN_CAM) {
                snprintf(g_ag_seen_cams[g_ag_seen_cam_n++], MAX_IP_LEN, "%.45s", cams[c].ip);
            }
            platform_mutex_unlock(&g_ag_lock);
            if (seen) continue;

            for (int r = 0; r < rn; r++) {
                if (!rules[r].enabled || rules[r].trigger != AEGIS_TRG_NEW_CAMERA) continue;
                if (cams[c].confidence < rules[r].min_conf) continue;
                char det[192];
                snprintf(det, sizeof(det), "Yeni IP Kamera (güven %%%d, %s)",
                         cams[c].confidence,
                         cams[c].manufacturer[0] ? cams[c].manufacturer :
                         (cams[c].vendor[0] ? cams[c].vendor : "Bilinmeyen"));
                ag_fire_candidate(&rules[r], cams[c].ip, cams[c].mac, "", det,
                                  gw_ip, local_ip, now_mono);
            }
        }
    }
}

/* ===== Olay / Onay / Geri Alma API ===== */
int aegis_get_events(AegisEvent *out, int max_count) {
    if (!g_ag_inited || !out || max_count <= 0) return 0;
    platform_mutex_lock(&g_ag_lock);
    int n = 0;
    /* En yeni ustte */
    for (int i = g_ag_event_n - 1; i >= 0 && n < max_count; i--) {
        out[n++] = g_ag_events[i];
    }
    platform_mutex_unlock(&g_ag_lock);
    return n;
}

int aegis_approve_event(int event_id) {
    if (!g_ag_inited || event_id <= 0) return 0;
    AegisEvent ev;
    int found = 0;
    int rule_ttl = 0;

    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_event_n; i++) {
        if (g_ag_events[i].id == event_id && g_ag_events[i].status == AEGIS_EV_PENDING) {
            ev = g_ag_events[i];
            found = 1;
            for (int r = 0; r < g_ag_rule_n; r++) {
                if (g_ag_rules[r].id == ev.rule_id) { rule_ttl = g_ag_rules[r].ttl_sec; break; }
            }
            break;
        }
    }
    platform_mutex_unlock(&g_ag_lock);
    if (!found) return 0;

    ag_execute_actions_unlocked(&ev);
    if (ev.status == AEGIS_EV_ACTIVE && rule_ttl > 0) {
        ev.expires_ts = time(NULL) + rule_ttl;
    }

    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_event_n; i++) {
        if (g_ag_events[i].id == event_id) {
            g_ag_events[i] = ev;
            if (ev.status == AEGIS_EV_ACTIVE) g_ag_stat_applied++;
            break;
        }
    }
    platform_mutex_unlock(&g_ag_lock);
    return 1;
}

int aegis_reject_event(int event_id) {
    if (!g_ag_inited || event_id <= 0) return 0;
    int ok = 0;
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_event_n; i++) {
        if (g_ag_events[i].id == event_id && g_ag_events[i].status == AEGIS_EV_PENDING) {
            g_ag_events[i].status = AEGIS_EV_REJECTED;
            snprintf(g_ag_events[i].outcome, sizeof(g_ag_events[i].outcome), "Analist reddetti");
            ok = 1;
            break;
        }
    }
    platform_mutex_unlock(&g_ag_lock);
    return ok;
}

int aegis_approve_all_pending(void) {
    int ids[AEGIS_MAX_EVENTS], n = 0;
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_event_n; i++)
        if (g_ag_events[i].status == AEGIS_EV_PENDING) ids[n++] = g_ag_events[i].id;
    platform_mutex_unlock(&g_ag_lock);
    int done = 0;
    for (int i = 0; i < n; i++) done += aegis_approve_event(ids[i]);
    return done;
}

int aegis_reject_all_pending(void) {
    int done = 0;
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_event_n; i++) {
        if (g_ag_events[i].status == AEGIS_EV_PENDING) {
            g_ag_events[i].status = AEGIS_EV_REJECTED;
            snprintf(g_ag_events[i].outcome, sizeof(g_ag_events[i].outcome), "Toplu reddedildi");
            done++;
        }
    }
    platform_mutex_unlock(&g_ag_lock);
    return done;
}

int aegis_revert_event(int event_id) {
    if (!g_ag_inited || event_id <= 0) return 0;
    AegisEvent ev;
    int found = 0;
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_event_n; i++) {
        if (g_ag_events[i].id == event_id && g_ag_events[i].status == AEGIS_EV_ACTIVE) {
            ev = g_ag_events[i];
            g_ag_events[i].status = AEGIS_EV_REVERTED;
            g_ag_events[i].expires_ts = 0;
            g_ag_stat_reverted++;
            found = 1;
            break;
        }
    }
    platform_mutex_unlock(&g_ag_lock);
    if (!found) return 0;

    char msg[128];
    ag_revert_actions_unlocked(&ev, msg, sizeof(msg));
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_event_n; i++) {
        if (g_ag_events[i].id == event_id) {
            snprintf(g_ag_events[i].outcome, sizeof(g_ag_events[i].outcome),
                     "Geri alındı: %.105s", msg);
            break;
        }
    }
    platform_mutex_unlock(&g_ag_lock);
    return 1;
}

int aegis_revert_all_active(void) {
    int ids[AEGIS_MAX_EVENTS], n = 0;
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_event_n; i++)
        if (g_ag_events[i].status == AEGIS_EV_ACTIVE) ids[n++] = g_ag_events[i].id;
    platform_mutex_unlock(&g_ag_lock);
    int done = 0;
    for (int i = 0; i < n; i++) done += aegis_revert_event(ids[i]);
    return done;
}

void aegis_clear_history(void) {
    if (!g_ag_inited) return;
    platform_mutex_lock(&g_ag_lock);
    int w = 0;
    for (int i = 0; i < g_ag_event_n; i++) {
        if (g_ag_events[i].status == AEGIS_EV_ACTIVE ||
            g_ag_events[i].status == AEGIS_EV_PENDING) {
            g_ag_events[w++] = g_ag_events[i];
        }
    }
    g_ag_event_n = w;
    platform_mutex_unlock(&g_ag_lock);
}

int aegis_test_rule_dryrun(int rule_id, const char *sample_ip) {
    if (!g_ag_inited || rule_id <= 0) return 0;
    AegisRule r;
    int found = 0;
    platform_mutex_lock(&g_ag_lock);
    for (int i = 0; i < g_ag_rule_n; i++) {
        if (g_ag_rules[i].id == rule_id) { r = g_ag_rules[i]; found = 1; break; }
    }
    if (!found) {
        platform_mutex_unlock(&g_ag_lock);
        return 0;
    }
    AegisEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.created_ts   = time(NULL);
    ev.status       = AEGIS_EV_SIMULATED;
    ev.rule_id      = r.id;
    snprintf(ev.rule_name, sizeof(ev.rule_name), "%.63s", r.name);
    ev.trigger      = r.trigger;
    ev.actions      = r.actions;
    ev.rl_down_kbps = r.rl_down_kbps;
    ev.rl_up_kbps   = r.rl_up_kbps;
    snprintf(ev.target_ip, sizeof(ev.target_ip), "%.45s",
             (sample_ip && sample_ip[0]) ? sample_ip : "192.168.0.99");
    snprintf(ev.detail, sizeof(ev.detail), "Manuel kuru test (%s)", aegis_trigger_name(r.trigger));
    snprintf(ev.outcome, sizeof(ev.outcome), "Simülasyon başarılı (ağa dokunulmadı)");
    ag_push_event_locked(&ev);
    platform_mutex_unlock(&g_ag_lock);
    return 1;
}

void aegis_get_stats(AegisStats *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!g_ag_inited) return;
    platform_mutex_lock(&g_ag_lock);
    out->mode               = g_ag_mode;
    out->rule_count         = g_ag_rule_n;
    out->safelist_count     = g_ag_safe_n;
    out->baseline_ready     = g_ag_base_ready;
    out->baseline_count     = g_ag_base_n;
    out->total_events       = g_ag_event_n;
    out->total_triggers     = g_ag_stat_triggers;
    out->total_auto_applied = g_ag_stat_applied;
    out->total_reverted     = g_ag_stat_reverted;
    out->total_expired      = g_ag_stat_expired;
    snprintf(out->config_path, sizeof(out->config_path), "%s", g_ag_cfg_path);
    for (int i = 0; i < g_ag_rule_n; i++)
        if (g_ag_rules[i].enabled) out->enabled_rules++;
    for (int i = 0; i < g_ag_event_n; i++) {
        if (g_ag_events[i].status == AEGIS_EV_PENDING) out->pending_count++;
        else if (g_ag_events[i].status == AEGIS_EV_ACTIVE) out->active_count++;
    }
    platform_mutex_unlock(&g_ag_lock);
}

const char *aegis_mode_name(AegisMode m) {
    switch (m) {
    case AEGIS_MODE_OFF:      return "KAPALI";
    case AEGIS_MODE_DRYRUN:   return "GÖZLEM";
    case AEGIS_MODE_APPROVAL: return "ONAY BEKLE";
    case AEGIS_MODE_AUTO:     return "TAM OTONOM";
    default:                  return "-";
    }
}

const char *aegis_trigger_name(AegisTriggerKind t) {
    switch (t) {
    case AEGIS_TRG_IDS_ALERT:     return "WARDEN Alarmı";
    case AEGIS_TRG_NEW_DEVICE:    return "Yeni Cihaz (MAC)";
    case AEGIS_TRG_DOMAIN:        return "Domain / SNI";
    case AEGIS_TRG_SONAR_CVE:     return "SONAR CVE / Port";
    case AEGIS_TRG_TRAFFIC_SPIKE: return "Trafik Patlaması";
    case AEGIS_TRG_NEW_CAMERA:    return "Yeni IP Kamera";
    default:                      return "Bilinmeyen";
    }
}

const char *aegis_status_name(AegisEventStatus s) {
    switch (s) {
    case AEGIS_EV_PENDING:      return "ONAY BEKLİYOR";
    case AEGIS_EV_SIMULATED:    return "SİMÜLE";
    case AEGIS_EV_ACTIVE:       return "AKTİF";
    case AEGIS_EV_REVERTED:     return "GERİ ALINDI";
    case AEGIS_EV_EXPIRED:      return "SÜRE DOLDU";
    case AEGIS_EV_REJECTED:     return "REDDEDİLDİ";
    case AEGIS_EV_BLOCKED_SAFE: return "KORUNDU";
    case AEGIS_EV_FAILED:       return "HATA";
    default:                    return "-";
    }
}
