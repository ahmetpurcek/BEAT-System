/*
 * decider.c — "Decider" motoru.
 *
 * network_monitor'un dissector'i her karede app_domain/domain_kind alanlarini
 * doldurur. Bu motor:
 *   1. Yabanci (kurticidan gelen) karelerdeki alan adlarini gozler
 *   2. Aktif kurallarla (IP + alan adi) eslestirir
 *   3. DNS sinkhole / TCP RST / QUIC ICMP unreachable enjekte eder
 *
 * Enjeksiyon raw_inject uzerinden yapilir; test sirasinda sink kancasi ile
 * gercek gonderim engellenir.
 */
#include "decider.h"
#include "decider_internal.h"
#include "raw_inject.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/wait.h>
#include <netdb.h>
#include <sys/socket.h>
#include <arpa/inet.h>

/* ==================================================================
 *   Durum
 * ================================================================== */

static int  dc_inited = 0;
static platform_mutex_t dc_lock;

static DeciderRule dc_rules[DEC_MAX_RULES];
static int  dc_rule_count = 0;

static DeciderObs  dc_obs[DEC_OBS_MAX];
static int  dc_obs_count = 0;

static DeciderStats dc_stats;

static char dc_scope[128][DEC_IP_LEN];
static int  dc_scope_count = 0;

static char dc_iface[64] = {0};
static unsigned char dc_own_mac[6];
static int  dc_own_mac_valid = 0;
static char dc_own_ip[DEC_IP_LEN] = {0};
static unsigned char dc_gw_mac[6];
static int  dc_gw_mac_valid = 0;

static RawInject dc_ri;
static int  dc_enabled = 1;
static char dc_sinkhole_ip[DEC_IP_LEN] = "0.0.0.0";

/* Test kancasi */
static RawInjectSink dc_test_sink = NULL;
static void *dc_test_sink_ud = NULL;
static int   dc_test_raw_ok = 0;

/* ==================================================================
 *   Cekirdek (iptables) deterministik katman — durum
 * ================================================================== */
#define DEC_FW_CHAIN "BEAT_SB"
#define DEC_FW_MAX   4096

enum { DEC_FW_KIND_IP = 0, DEC_FW_KIND_DNS = 1 };

typedef struct {
    char victim[DEC_IP_LEN];        /* somut kurban IP'si */
    char arg[DEC_DOMAIN_LEN];       /* bloklanan IP (IP) veya alan adi (DNS) */
    char owner_ip[DEC_IP_LEN];      /* bu kurali ureten DeciderRule.ip */
    char owner_domain[DEC_DOMAIN_LEN]; /* ureten DeciderRule.domain */
    int  kind;                     /* DEC_FW_KIND_* */
} DecFwEnt;

static DecFwEnt dc_fw[DEC_FW_MAX];
static int  dc_fw_count = 0;
static int  dc_fw_ready = 0;
static platform_mutex_t dc_fw_lock;
static const char *dc_ipt_bin = NULL;

/* Gozlem aninda cozumleme onbellegi: ayni (kurban,alan adi) cifti icin
 * tekrar getaddrinfo yapilmasini onler (paket yolunda bloklanma olmasin). */
#define DEC_PRIME_MAX 512
static char dc_primed_key[DEC_PRIME_MAX][DEC_IP_LEN + DEC_DOMAIN_LEN + 2];
static int  dc_primed_count = 0;

static double dc_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* ==================================================================
 *   Yasam dongusu
 * ================================================================== */

void decider_init(void) {
    if (dc_inited) return;
    memset(dc_rules, 0, sizeof(dc_rules));
    memset(dc_obs, 0, sizeof(dc_obs));
    memset(&dc_stats, 0, sizeof(dc_stats));
    memset(dc_scope, 0, sizeof(dc_scope));
    memset(dc_own_mac, 0, sizeof(dc_own_mac));
    memset(dc_gw_mac, 0, sizeof(dc_gw_mac));
    memset(&dc_ri, 0, sizeof(dc_ri));
    dc_ri.fd = -1;
    dc_rule_count = 0;
    dc_obs_count = 0;
    dc_scope_count = 0;
    dc_own_mac_valid = 0;
    dc_gw_mac_valid = 0;
    dc_own_ip[0] = '\0';
    dc_iface[0] = '\0';
    dc_enabled = 1;
    strncpy(dc_sinkhole_ip, "0.0.0.0", sizeof(dc_sinkhole_ip) - 1);
    memset(dc_fw, 0, sizeof(dc_fw));
    dc_fw_count = 0;
    dc_fw_ready = 0;
    dc_ipt_bin = NULL;
    memset(dc_primed_key, 0, sizeof(dc_primed_key));
    dc_primed_count = 0;
    platform_mutex_init(&dc_lock);
    platform_mutex_init(&dc_fw_lock);
    dc_inited = 1;
    /* Rate limiter alt sistemi (tc/htb) kendi mutex'ini burada kurar. */
    decider_ratelimit_init();
}

void decider_cleanup(void) {
    if (!dc_inited) return;
    /* Cekirdek kurallarini kaldir + zinciri temizle (yetim kural birakma) */
    decider_ratelimit_cleanup();
    decider_fw_cleanup();
    raw_inject_close(&dc_ri);
    platform_mutex_destroy(&dc_fw_lock);
    platform_mutex_destroy(&dc_lock);
    dc_inited = 0;
}

/* ==================================================================
 *   Ag baglami
 * ================================================================== */

static void dc_ensure_raw(void) {
    if (dc_ri.ok) return;
    if (!dc_iface[0]) return;
    if (raw_inject_init(&dc_ri, dc_iface) == 0) {
        if (!dc_own_mac_valid && dc_ri.own_mac[0] | dc_ri.own_mac[1] |
            dc_ri.own_mac[2] | dc_ri.own_mac[3] | dc_ri.own_mac[4] | dc_ri.own_mac[5]) {
            memcpy(dc_own_mac, dc_ri.own_mac, 6);
            dc_own_mac_valid = 1;
        }
        fprintf(stderr, "[DECIDER] Ham enjeksiyon soketi hazir: %s\n", dc_iface);
    } else {
        fprintf(stderr, "[DECIDER] Ham soket acilamadi (%s) — "
                        "Decider enjeksiyonu devre disi\n", dc_iface);
    }
    if (dc_test_sink) raw_inject_set_sink(&dc_ri, dc_test_sink, dc_test_sink_ud);
}

/* Aktif yakalama arayuzunun adini kopyalar (tc/htb bu arayuzde kurulur). */
int dc_get_iface(char *out, size_t outsz) {
    if (!out || outsz == 0) return -1;
    out[0] = '\0';
    if (!dc_inited) return -1;
    platform_mutex_lock(&dc_lock);
    if (dc_iface[0]) {
        strncpy(out, dc_iface, outsz - 1);
        out[outsz - 1] = '\0';
    }
    platform_mutex_unlock(&dc_lock);
    return out[0] ? 0 : -1;
}

void decider_set_iface(const char *iface) {
    if (!dc_inited) decider_init();
    if (!iface || !iface[0] || strcmp(iface, "any") == 0) return;
    platform_mutex_lock(&dc_lock);
    if (strcmp(dc_iface, iface) != 0) {
        if (dc_ri.ok) { raw_inject_close(&dc_ri); }
        strncpy(dc_iface, iface, sizeof(dc_iface) - 1);
        dc_iface[sizeof(dc_iface) - 1] = '\0';
        dc_ensure_raw();
    }
    platform_mutex_unlock(&dc_lock);
}

void decider_set_own_mac(const unsigned char mac[6]) {
    if (!dc_inited) decider_init();
    platform_mutex_lock(&dc_lock);
    memcpy(dc_own_mac, mac, 6);
    dc_own_mac_valid = 1;
    platform_mutex_unlock(&dc_lock);
}

void decider_set_own_ip(const char *ip) {
    if (!dc_inited) decider_init();
    platform_mutex_lock(&dc_lock);
    if (ip) { strncpy(dc_own_ip, ip, sizeof(dc_own_ip) - 1); dc_own_ip[sizeof(dc_own_ip) - 1] = '\0'; }
    else dc_own_ip[0] = '\0';
    platform_mutex_unlock(&dc_lock);
}

void decider_set_gateway_mac(const unsigned char mac[6]) {
    if (!dc_inited) decider_init();
    platform_mutex_lock(&dc_lock);
    memcpy(dc_gw_mac, mac, 6);
    dc_gw_mac_valid = 1;
    platform_mutex_unlock(&dc_lock);
}

int decider_raw_ready(void) {
    if (!dc_inited) return 0;
    if (dc_test_raw_ok) return 1;
    return dc_ri.ok ? 1 : 0;
}

/* ==================================================================
 *   Global kontrol
 * ================================================================== */

void decider_set_enabled(int on) {
    if (!dc_inited) decider_init();
    dc_enabled = on ? 1 : 0;
    /* Decider kapatilinca cekirdek kurallarini da kaldir: net erisim geri gelsin */
    if (!dc_enabled) decider_fw_clear();
}
int decider_is_enabled(void) {
    if (!dc_inited) return 0;
    return dc_enabled;
}

void decider_set_sinkhole_ip(const char *ip) {
    if (!dc_inited) decider_init();
    if (!ip || !ip[0]) return;
    platform_mutex_lock(&dc_lock);
    strncpy(dc_sinkhole_ip, ip, sizeof(dc_sinkhole_ip) - 1);
    dc_sinkhole_ip[sizeof(dc_sinkhole_ip) - 1] = '\0';
    platform_mutex_unlock(&dc_lock);
}
const char *decider_get_sinkhole_ip(void) { return dc_sinkhole_ip; }

/* ==================================================================
 *   Kapsam (izleme listesi)
 * ================================================================== */

void decider_set_scope(const char *ips[], int n) {
    if (!dc_inited) decider_init();
    platform_mutex_lock(&dc_lock);
    dc_scope_count = 0;
    if (ips) {
        for (int i = 0; i < n && dc_scope_count < 128; i++) {
            if (!ips[i] || !ips[i][0]) continue;
            strncpy(dc_scope[dc_scope_count], ips[i], DEC_IP_LEN - 1);
            dc_scope[dc_scope_count][DEC_IP_LEN - 1] = '\0';
            dc_scope_count++;
        }
    }
    platform_mutex_unlock(&dc_lock);
}

void decider_clear_scope(void) {
    if (!dc_inited) decider_init();
    platform_mutex_lock(&dc_lock);
    dc_scope_count = 0;
    platform_mutex_unlock(&dc_lock);
}

int decider_scope_contains(const char *ip) {
    if (!ip || !ip[0]) return 0;
    /* Kendi makinemizin IP'si her zaman kapsam icindedir: tek-makine
     * (managed-mode) senaryosunda kendi trafigimizi de bloklayabilmek icin. */
    if (dc_own_ip[0] && strcmp(ip, dc_own_ip) == 0) return 1;
    if (dc_scope_count == 0) return 1;         /* bos kapsam = tum ag */
    for (int i = 0; i < dc_scope_count; i++)
        if (strcmp(dc_scope[i], ip) == 0) return 1;
    return 0;
}

/* ==================================================================
 *   Kural yonetimi
 * ================================================================== */

static void dc_norm_domain(const char *in, char *out, int out_len) {
    if (!out || out_len <= 0) return;
    out[0] = '\0';
    if (!in) return;
    int k = 0;
    for (const char *p = in; *p && k < out_len - 1; p++) {
        char c = *p;
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        out[k++] = c;
    }
    out[k] = '\0';
    while (k > 0 && (out[k - 1] == '.' || out[k - 1] == ' ')) out[--k] = '\0';
}

static int dc_valid_mode(int mode) {
    return (mode == DEC_MODE_SINKHOLE || mode == DEC_MODE_RST || mode == DEC_MODE_BOTH) ? 1 : 0;
}

/* dc_lock tutulurken cagrilir; dc_domain_match kilit almaz (guvenli). */
static void dc_refresh_obs_blocked(void);

int decider_add_rule(const char *ip, const char *domain, int mode) {
    if (!dc_inited) decider_init();
    if (!domain || !domain[0]) return -1;
    if (!ip || !ip[0]) ip = "*";
    if (!dc_valid_mode(mode)) mode = DEC_MODE_BOTH;

    char ndom[DEC_DOMAIN_LEN];
    dc_norm_domain(domain, ndom, sizeof(ndom));
    if (!ndom[0]) return -1;

    platform_mutex_lock(&dc_lock);
    /* Ayni (ip, domain) varsa modunu guncelle */
    for (int i = 0; i < dc_rule_count; i++) {
        if (strcmp(dc_rules[i].ip, ip) == 0 && strcmp(dc_rules[i].domain, ndom) == 0) {
            dc_rules[i].mode = mode;
            dc_rules[i].enabled = 1;
            dc_refresh_obs_blocked();
            platform_mutex_unlock(&dc_lock);
            return i;
        }
    }
    if (dc_rule_count >= DEC_MAX_RULES) { platform_mutex_unlock(&dc_lock); return -1; }
    DeciderRule *r = &dc_rules[dc_rule_count];
    memset(r, 0, sizeof(*r));
    strncpy(r->ip, ip, DEC_IP_LEN - 1);
    strncpy(r->domain, ndom, DEC_DOMAIN_LEN - 1);
    r->mode = mode;
    r->enabled = 1;
    int idx = dc_rule_count++;
    platform_mutex_unlock(&dc_lock);

    /* Cekirdek katmanini ONLEYICI olarak kur: kural eklendigi andan itibaren
     * (kurban ilk paketi gondermese bile) engelleme aktif olur. */
    decider_fw_prime(ip, ndom);

    /* Gozlem kayitlarinin blocked bayraklarini tazele: yeni kural wildcard
     * (ornek "*" veya "*.x") ise eski gozlemler de kirmizi gostermeli. */
    platform_mutex_lock(&dc_lock);
    dc_refresh_obs_blocked();
    platform_mutex_unlock(&dc_lock);
    return idx;
}

int decider_remove_rule(int index) {
    if (!dc_inited) decider_init();
    platform_mutex_lock(&dc_lock);
    if (index < 0 || index >= dc_rule_count) { platform_mutex_unlock(&dc_lock); return -1; }
    char rip[DEC_IP_LEN], rdom[DEC_DOMAIN_LEN];
    strncpy(rip, dc_rules[index].ip, DEC_IP_LEN - 1); rip[DEC_IP_LEN - 1] = '\0';
    strncpy(rdom, dc_rules[index].domain, DEC_DOMAIN_LEN - 1); rdom[DEC_DOMAIN_LEN - 1] = '\0';
    for (int i = index; i < dc_rule_count - 1; i++) dc_rules[i] = dc_rules[i + 1];
    dc_rule_count--;
    platform_mutex_unlock(&dc_lock);
    /* Bu kuralin kurdugu cekirdek DROP kurallarini kaldir */
    decider_fw_unblock_domain(rip, rdom);
    /* Kural silindigi icin eslesen gozlemlerin blocked bayragini temizle */
    platform_mutex_lock(&dc_lock);
    dc_refresh_obs_blocked();
    platform_mutex_unlock(&dc_lock);
    return 0;
}

void decider_clear_rules(void) {
    if (!dc_inited) decider_init();
    platform_mutex_lock(&dc_lock);
    dc_rule_count = 0;
    platform_mutex_unlock(&dc_lock);
    /* Tum cekirdek kurallarini temizle */
    decider_fw_clear();
    /* Tum gozlemler artik engelsiz */
    platform_mutex_lock(&dc_lock);
    dc_refresh_obs_blocked();
    platform_mutex_unlock(&dc_lock);
}

int decider_rule_count(void) { return dc_inited ? dc_rule_count : 0; }

int decider_get_rule(int index, DeciderRule *out) {
    if (!dc_inited || !out) return -1;
    platform_mutex_lock(&dc_lock);
    if (index < 0 || index >= dc_rule_count) { platform_mutex_unlock(&dc_lock); return -1; }
    *out = dc_rules[index];
    platform_mutex_unlock(&dc_lock);
    return 0;
}

/* Genel joker (glob) eslesmesi: '*' sifir veya daha fazla karakterle eslesir.
 * Domain girdileri dc_norm_domain ile kucultulur; kural da kucultulmus saklanir
 * (bkz. decider_add_rule), bu yuzden ek kucultme gerekmez. */
static int dc_glob_match(const char *pat, const char *str) {
    while (*pat) {
        if (*pat == '*') {
            while (*pat == '*') pat++;            /* ardisik jokerleri yut */
            if (!*pat) return 1;                  /* son joker: geri kalan her sey */
            for (const char *s = str; ; s++) {
                if (dc_glob_match(pat, s)) return 1;
                if (!*s) break;
            }
            return 0;
        }
        if (*str != *pat) return 0;
        pat++; str++;
    }
    return *str == '\0';
}

/* Alan adi eslesmesi:
 *   "*"            -> tum alan adlari
 *   "*.youtube.com"-> youtube.com + alt alanlari (ozel; mevcut davranis)
 *   "*youtube.com" -> "youtube.com" ile bitenler (a.youtube.com, b.youtube.com)
 *   "*youtube*"    -> icinde "youtube" gecen her sey (youtube.com, myyoutube.net...)
 *   "youtube.com"  -> youtube.com + alt alanlari (joker yok) */
static int dc_domain_match(const char *rule, const char *domain) {
    if (!rule || !domain || !domain[0]) return 0;
    if (strcmp(rule, "*") == 0) return 1;

    if (strchr(rule, '*')) {
        /* "*.x" bicimi (x icinde baska joker yok): x + alt alanlari korunur */
        if (rule[0] == '*' && rule[1] == '.' && !strchr(rule + 2, '*'))
            return dc_domain_match(rule + 2, domain);
        return dc_glob_match(rule, domain);
    }

    /* Joker yok: tam eslesme veya alt alan */
    if (strcmp(domain, rule) == 0) return 1;
    size_t bl = strlen(rule);
    size_t dl = strlen(domain);
    if (dl > bl && strcmp(domain + (dl - bl), rule) == 0 && domain[dl - bl - 1] == '.')
        return 1;
    return 0;
}

/* dc_lock tutulurken cagrilir: tum gozlem kayitlarinin blocked bayragini
 * mevcut kurallara gore YENIDEN hesaplar. Kural ekleme/silme sonrasi eski
 * gozlemlerin kirmizi/kirmizi-degil durumu aninda dogru olur. */
static void dc_refresh_obs_blocked(void) {
    for (int i = 0; i < dc_obs_count; i++) {
        DeciderObs *o = &dc_obs[i];
        int blocked = 0;
        for (int j = 0; j < dc_rule_count && !blocked; j++) {
            DeciderRule *r = &dc_rules[j];
            if (!r->enabled) continue;
            if (strcmp(r->ip, "*") != 0 && strcmp(r->ip, o->ip) != 0) continue;
            if (!dc_domain_match(r->domain, o->domain)) continue;
            blocked = 1;
        }
        o->blocked = blocked;
    }
}

int decider_match(const char *ip, const char *domain, DeciderRule *out) {
    if (!dc_inited || !domain || !domain[0]) return 0;
    if (!ip || !ip[0]) ip = "";
    int found = 0;
    platform_mutex_lock(&dc_lock);
    for (int i = 0; i < dc_rule_count; i++) {
        DeciderRule *r = &dc_rules[i];
        if (!r->enabled) continue;
        if (strcmp(r->ip, "*") != 0 && strcmp(r->ip, ip) != 0) continue;
        if (!dc_domain_match(r->domain, domain)) continue;
        if (out) *out = *r;
        found = 1;
        break;
    }
    platform_mutex_unlock(&dc_lock);
    return found;
}

int decider_find_rule(const char *ip, const char *domain) {
    if (!dc_inited) return -1;
    char ndom[DEC_DOMAIN_LEN];
    dc_norm_domain(domain, ndom, sizeof(ndom));
    const char *qip = (ip && ip[0]) ? ip : "*";
    platform_mutex_lock(&dc_lock);
    int res = -1;
    for (int i = 0; i < dc_rule_count; i++) {
        if (strcmp(dc_rules[i].ip, qip) == 0 && strcmp(dc_rules[i].domain, ndom) == 0) {
            res = i;
            break;
        }
    }
    platform_mutex_unlock(&dc_lock);
    return res;
}

/* ==================================================================
 *   Gozlem kaydi
 * ================================================================== */

/* Dissector alan-adini nerede buldu -> olay yontemi. domain_kind zaten
 * decider_observe() icindeki switch'in ayirt edicisidir; tahmin yok. */
static DeciderObsMethod dc_obs_method_from_kind(unsigned char kind) {
    switch (kind) {
    case DOMAIN_KIND_DNS:  return DECIDER_OBS_METHOD_DNS;
    case DOMAIN_KIND_QUIC: return DECIDER_OBS_METHOD_QUIC;
    case DOMAIN_KIND_SNI:
    case DOMAIN_KIND_HTTP:
    default:               return DECIDER_OBS_METHOD_SNI;
    }
}

/* Ring buffer'a bir olay yazar. dc_lock tutulurken cagrilir.
 * Yalnizca YAZILACAK (en eski, artik gerek olmayan) slot sifirlanir; canli
 * bir ozet kaydin kendisi memset edilmez. */
static void dc_obs_push_event(DeciderObs *o, time_t ts, const char *resolved_ip,
                              DeciderObsMethod method) {
    int idx = o->event_head;
    if (idx < 0 || idx >= DECIDER_OBS_EVENT_CAP) idx = 0;
    DeciderObsEvent *ev = &o->events[idx];
    memset(ev, 0, sizeof(*ev));          /* uzerine yazilan eski slot */
    ev->ts = ts;
    ev->method = method;
    if (resolved_ip && resolved_ip[0]) {
        strncpy(ev->resolved_ip, resolved_ip, sizeof(ev->resolved_ip) - 1);
        ev->resolved_ip[sizeof(ev->resolved_ip) - 1] = '\0';
    }
    o->event_head = (idx + 1) % DECIDER_OBS_EVENT_CAP;
    if (o->event_count < DECIDER_OBS_EVENT_CAP) o->event_count++;
}

static void dc_note_obs(const char *ip, const char *domain, unsigned char kind,
                        int blocked, const char *resolved_ip,
                        DeciderObsMethod method) {
    /* dc_lock tutulurken cagrilir */
    time_t wall = time(NULL);
    for (int i = 0; i < dc_obs_count; i++) {
        if (strcmp(dc_obs[i].ip, ip) == 0 && strcmp(dc_obs[i].domain, domain) == 0) {
            dc_obs[i].count++;
            dc_obs[i].last_seen = dc_now();
            dc_obs[i].kind = kind;
            dc_obs[i].blocked = blocked;
            dc_obs_push_event(&dc_obs[i], wall, resolved_ip, method);
            return;
        }
    }
    int slot;
    if (dc_obs_count < DEC_OBS_MAX) {
        slot = dc_obs_count++;
    } else {
        /* en eski (last_seen en kucuk) kaydin yerine koy */
        slot = 0;
        for (int i = 1; i < DEC_OBS_MAX; i++)
            if (dc_obs[i].last_seen < dc_obs[slot].last_seen) slot = i;
    }
    DeciderObs *o = &dc_obs[slot];
    memset(o, 0, sizeof(*o));            /* yeni/geri donusturulen slot */
    strncpy(o->ip, ip, DEC_IP_LEN - 1);
    strncpy(o->domain, domain, DEC_DOMAIN_LEN - 1);
    o->kind = kind;
    o->count = 1;
    o->last_seen = dc_now();
    o->blocked = blocked;
    dc_obs_push_event(o, wall, resolved_ip, method);
}

int decider_observations(DeciderObs *out, int max) {
    if (!dc_inited || !out || max <= 0) return 0;
    platform_mutex_lock(&dc_lock);
    int n = dc_obs_count < max ? dc_obs_count : max;
    /* Alan alan kopyala: events[] (CAP*~64 B/kayit) KOPYALANMAZ, yoksa her
     * karede megabaytlar tasinir. Olaylar icin decider_obs_events(). */
    for (int i = 0; i < n; i++) {
        out[i].ip[0] = '\0';
        strncpy(out[i].ip, dc_obs[i].ip, DEC_IP_LEN - 1);
        out[i].ip[DEC_IP_LEN - 1] = '\0';
        strncpy(out[i].domain, dc_obs[i].domain, DEC_DOMAIN_LEN - 1);
        out[i].domain[DEC_DOMAIN_LEN - 1] = '\0';
        out[i].kind = dc_obs[i].kind;
        out[i].count = dc_obs[i].count;
        out[i].last_seen = dc_obs[i].last_seen;
        out[i].blocked = dc_obs[i].blocked;
        out[i].event_head = 0;
        out[i].event_count = 0;
    }
    platform_mutex_unlock(&dc_lock);
    return n;
}

void decider_clear_observations(void) {
    if (!dc_inited) decider_init();
    platform_mutex_lock(&dc_lock);
    /* Once sayaci sifirla: asagidaki slotlar artik CANLI kayit degil, o
     * yuzden ring alanlarini temizlemek yaris yaratmaz. */
    int was = dc_obs_count;
    dc_obs_count = 0;
    for (int i = 0; i < was; i++) {
        dc_obs[i].event_head = 0;
        dc_obs[i].event_count = 0;
    }
    platform_mutex_unlock(&dc_lock);
}

int decider_obs_events(const char *ip, const char *domain,
                       DeciderObsEvent *out, int max_out,
                       int *returned, int *total_hits) {
    if (returned) *returned = 0;
    if (total_hits) *total_hits = 0;
    if (!dc_inited || !ip || !domain) return 0;

    int found = 0;
    platform_mutex_lock(&dc_lock);
    for (int i = 0; i < dc_obs_count; i++) {
        DeciderObs *o = &dc_obs[i];
        if (strcmp(o->ip, ip) != 0 || strcmp(o->domain, domain) != 0) continue;

        found = 1;
        if (total_hits)
            *total_hits = (o->count > 2147483647UL) ? 2147483647 : (int)o->count;
        int stored = o->event_count;
        if (stored < 0) stored = 0;
        if (stored > DECIDER_OBS_EVENT_CAP) stored = DECIDER_OBS_EVENT_CAP;
        if (returned) *returned = stored;

        if (out && max_out > 0) {
            int n = stored < max_out ? stored : max_out;
            /* event_head bir sonraki yazma yeri = en eski kayit; geriye
             * dogru yuruyerek en yeniden en eskiye dondur. */
            int idx = o->event_head;
            if (idx < 0 || idx >= DECIDER_OBS_EVENT_CAP) idx = 0;
            for (int k = 0; k < n; k++) {
                idx = (idx - 1 + DECIDER_OBS_EVENT_CAP) % DECIDER_OBS_EVENT_CAP;
                out[k] = o->events[idx];
            }
        }
        break;
    }
    platform_mutex_unlock(&dc_lock);
    return found;
}

int decider_block_observed(const char *ip, const char *domain, int mode) {
    int r = decider_add_rule(ip, domain, mode);
    if (r >= 0) {
        /* add_rule zaten dc_refresh_obs_blocked() cagirdi; wildcard kurallar
         * dahil tum eslesen gozlemler kirmizi isaretlenir. */
    }
    return r;
}

/* Bir gozlem satirinin "Ac" (engeli kaldir) islemi: (ip, domain) ile
 * ESLEMEN tum kurallari kaldirir — wildcard kurallar ("*", "*.x", "*x.com", "*x*") dahil.
 * Baska cihazlarin ayni alan adi kurallarina dokunmaz. Kaldirilan her kuralin
 * cekirdek (iptables) girdileri de temizlenir ve gozlem bayraklari tazelenir.
 * Kaldirilan kural sayisini dondurur (0 = eslesen kural yoktu). */
int decider_unblock_observed(const char *ip, const char *domain) {
    if (!dc_inited) decider_init();
    if (!domain || !domain[0]) return -1;
    char ndom[DEC_DOMAIN_LEN];
    dc_norm_domain(domain, ndom, sizeof(ndom));
    if (!ndom[0]) return -1;
    const char *qip = (ip && ip[0]) ? ip : "*";

    char rip[DEC_MAX_RULES][DEC_IP_LEN];
    char rdom[DEC_MAX_RULES][DEC_DOMAIN_LEN];
    int nrem = 0;

    platform_mutex_lock(&dc_lock);
    for (int i = 0; i < dc_rule_count; ) {
        DeciderRule *r = &dc_rules[i];
        int match = r->enabled &&
                    (strcmp(r->ip, "*") == 0 || strcmp(r->ip, qip) == 0) &&
                    dc_domain_match(r->domain, ndom);
        if (!match) { i++; continue; }
        if (nrem < DEC_MAX_RULES) {
            strncpy(rip[nrem], r->ip, DEC_IP_LEN - 1);
            rip[nrem][DEC_IP_LEN - 1] = '\0';
            strncpy(rdom[nrem], r->domain, DEC_DOMAIN_LEN - 1);
            rdom[nrem][DEC_DOMAIN_LEN - 1] = '\0';
            nrem++;
        }
        for (int k = i; k < dc_rule_count - 1; k++) dc_rules[k] = dc_rules[k + 1];
        dc_rule_count--;
        /* i'yi artirma: kaydirilan kural ayni indekse geldi */
    }
    dc_refresh_obs_blocked();
    platform_mutex_unlock(&dc_lock);

    for (int j = 0; j < nrem; j++)
        decider_fw_unblock_domain(rip[j], rdom[j]);
    return nrem;
}

void decider_get_stats(DeciderStats *s) {
    if (!s) return;
    if (!dc_inited) { memset(s, 0, sizeof(*s)); return; }
    *s = dc_stats;
    s->enabled = dc_enabled;
    s->raw_ready = decider_raw_ready();
    s->scope_count = dc_scope_count;
    s->fw_ready = dc_fw_ready;
    /* Aktif cekirdek kural sayilarini (tur bazli) gercek listeden hesapla */
    unsigned long nip = 0, ndns = 0;
    platform_mutex_lock(&dc_fw_lock);
    for (int i = 0; i < dc_fw_count; i++) {
        if (dc_fw[i].kind == DEC_FW_KIND_IP) nip++; else ndns++;
    }
    platform_mutex_unlock(&dc_fw_lock);
    s->fw_ip_rules = nip;
    s->fw_dns_rules = ndns;
}

/* ==================================================================
 *   Enjeksiyon yardimcilari
 * ================================================================== */

static int dc_parse_mac(const char *s, unsigned char mac[6]) {
    if (!s || strlen(s) < 17) return -1;
    unsigned int m[6];
    if (sscanf(s, "%x:%x:%x:%x:%x:%x",
               &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6) return -1;
    for (int i = 0; i < 6; i++) mac[i] = (unsigned char)(m[i] & 0xFF);
    return 0;
}

static int dc_pkt_has_layer(const PacketRecord *pkt, PduLayerType t) {
    for (int i = 0; i < pkt->layer_count; i++)
        if (pkt->layers[i].type == t) return 1;
    return 0;
}

/* Kurban IP'si bu makinenin kendi IP'si mi? (tek-makine senaryosu) */
static int dc_is_own_ip(const char *ip) {
    return ip && ip[0] && dc_own_ip[0] && strcmp(ip, dc_own_ip) == 0;
}

/* ---- DNS sinkhole: sahte yanit uret ve kurban'a gonder ---- */
static int dc_enforce_dns_sinkhole(const PacketRecord *pkt, int local) {
    if (pkt->dns_msg_len < 12 || pkt->dns_msg_len > DNS_MSG_MAX) return -1;
    if (!local && (!pkt->src_mac[0] || !dc_own_mac_valid)) return -1;

    unsigned char resp[DNS_MSG_MAX + 32];
    int qlen = pkt->dns_msg_len;
    memcpy(resp, pkt->dns_msg, (size_t)qlen);

    resp[2] = 0x81; resp[3] = 0x80;    /* QR=1, RD=1, RA=1, NOERROR */
    resp[4] = 0x00; resp[5] = 0x01;    /* QDCOUNT = 1 */
    resp[6] = 0x00; resp[7] = 0x01;    /* ANCOUNT = 1 */
    resp[8] = 0x00; resp[9] = 0x00;    /* NSCOUNT = 0 */
    resp[10] = 0x00; resp[11] = 0x00;  /* ARCOUNT = 0 */

    int p = qlen;
    resp[p++] = 0xC0; resp[p++] = 0x0C;          /* name ptr -> soru adi */
    resp[p++] = 0x00; resp[p++] = 0x01;          /* TYPE A */
    resp[p++] = 0x00; resp[p++] = 0x01;          /* CLASS IN */
    resp[p++] = 0x00; resp[p++] = 0x00;
    resp[p++] = 0x00; resp[p++] = 0x3C;          /* TTL 60 */
    resp[p++] = 0x00; resp[p++] = 0x04;          /* RDLENGTH 4 */
    unsigned int a = 0, b = 0, c = 0, d = 0;
    if (sscanf(dc_sinkhole_ip, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) { a = b = c = d = 0; }
    resp[p++] = (unsigned char)(a & 0xFF);
    resp[p++] = (unsigned char)(b & 0xFF);
    resp[p++] = (unsigned char)(c & 0xFF);
    resp[p++] = (unsigned char)(d & 0xFF);

    unsigned short sport = (unsigned short)atoi(pkt->dst_port);  /* 53 */
    unsigned short dport = (unsigned short)atoi(pkt->src_port);  /* ephemeral */
    if (sport == 0) sport = 53;
    if (dport == 0) return -1;

    /* Yanit: sunucu (pkt->dst_ip:53) -> istemci (pkt->src_ip:ephemeral) */
    int r;
    if (local) {
        /* Yerel teslim: Ethernet yok; cekirdek loopback'e birakir. */
        unsigned char l4[4096];
        int n = ri_build_udp(l4, (int)sizeof(l4), pkt->dst_ip, pkt->src_ip,
                             sport, dport, resp, p);
        r = (n < 0) ? -1
                    : raw_inject_send_ip(&dc_ri, pkt->dst_ip, pkt->src_ip, 17, l4, n);
    } else {
        unsigned char dst_mac[6];
        if (dc_parse_mac(pkt->src_mac, dst_mac) != 0) return -1;
        r = raw_inject_udp(&dc_ri, dst_mac, dc_own_mac,
                           pkt->dst_ip, pkt->src_ip, sport, dport, resp, p);
    }
    if (r == 0) { dc_stats.sinkholed++; dc_stats.sent_total++; }
    return r;
}

/* ---- TCP RST: kurbanin baglantisini dusur ---- */
static int dc_enforce_rst(const PacketRecord *pkt, int local) {
    if (!local && (!pkt->src_mac[0] || !dc_own_mac_valid)) return -1;

    unsigned short sport = (unsigned short)atoi(pkt->dst_port);
    unsigned short dport = (unsigned short)atoi(pkt->src_port);
    if (sport == 0 || dport == 0) return -1;

    /* Sunucu -> istemci RST (istemcinin soketini dusurur) */
    int r;
    if (local) {
        unsigned char l4[4096];
        int n = ri_build_tcp(l4, (int)sizeof(l4), pkt->dst_ip, pkt->src_ip,
                             sport, dport, pkt->tcp_ack, pkt->tcp_seq,
                             0x14 /* RST|ACK */, NULL, 0);
        r = (n < 0) ? -1
                    : raw_inject_send_ip(&dc_ri, pkt->dst_ip, pkt->src_ip, 6, l4, n);
    } else {
        unsigned char dst_mac[6];
        if (dc_parse_mac(pkt->src_mac, dst_mac) != 0) return -1;
        r = raw_inject_tcp(&dc_ri, dst_mac, dc_own_mac,
                           pkt->dst_ip, pkt->src_ip, sport, dport,
                           pkt->tcp_ack, pkt->tcp_seq, 0x14 /* RST|ACK */,
                           NULL, 0);
    }
    if (r == 0) { dc_stats.rst_sent++; dc_stats.sent_total++; }

    /* Istege bagli: istemci -> sunucu RST (gateway MAC'i biliniyorsa; yerel modda gerek yok) */
    if (!local && dc_gw_mac_valid) {
        unsigned char dst_mac[6];
        if (dc_parse_mac(pkt->src_mac, dst_mac) == 0) {
            int r2 = raw_inject_tcp(&dc_ri, dc_gw_mac, dc_own_mac,
                                    pkt->src_ip, pkt->dst_ip, dport, sport,
                                    pkt->tcp_seq, pkt->tcp_ack, 0x04 /* RST */,
                                    NULL, 0);
            if (r2 == 0) { dc_stats.rst_sent++; dc_stats.sent_total++; }
        }
    }
    return r;
}

/* ---- QUIC: ICMP port unreachable ile istemciyi TCP/TLS'e zorla ---- */
static int dc_enforce_quic_icmp(const PacketRecord *pkt, int local) {
    if (!local && (!pkt->src_mac[0] || !dc_own_mac_valid)) return -1;

    unsigned short sport = (unsigned short)atoi(pkt->src_port);
    unsigned short dport = (unsigned short)atoi(pkt->dst_port);
    if (sport == 0 || dport == 0) return -1;

    /* Gonderilen orijinal UDP basligi (8 bayt) */
    unsigned char udp8[8];
    udp8[0] = (unsigned char)(sport >> 8); udp8[1] = (unsigned char)(sport & 0xFF);
    udp8[2] = (unsigned char)(dport >> 8); udp8[3] = (unsigned char)(dport & 0xFF);
    udp8[4] = 0x00; udp8[5] = 0x08;
    udp8[6] = 0x00; udp8[7] = 0x00;

    /* ICMP payload icindeki orijinal IP datagram: baslik + ilk 8 bayt */
    unsigned char orig[20 + 8];
    int ol = ri_build_ipv4(orig, (int)sizeof(orig), pkt->src_ip, pkt->dst_ip,
                           17, udp8, 8);
    if (ol < 0) return -1;

    unsigned char icmp[8 + sizeof(orig)];
    icmp[0] = 3;   /* Destination Unreachable */
    icmp[1] = 3;   /* Port Unreachable */
    icmp[2] = 0x00; icmp[3] = 0x00;
    icmp[4] = 0x00; icmp[5] = 0x00; icmp[6] = 0x00; icmp[7] = 0x00;  /* unused/MTU */
    memcpy(icmp + 8, orig, (size_t)ol);

    /* Sunucu -> istemci ICMP */
    int r;
    if (local) {
        r = raw_inject_send_ip(&dc_ri, pkt->dst_ip, pkt->src_ip, 1 /* ICMP */,
                               icmp, 8 + ol);
    } else {
        unsigned char dst_mac[6];
        if (dc_parse_mac(pkt->src_mac, dst_mac) != 0) return -1;
        r = raw_inject_ip(&dc_ri, dst_mac, dc_own_mac,
                          pkt->dst_ip, pkt->src_ip, 1 /* ICMP */,
                          icmp, 8 + ol);
    }
    if (r == 0) { dc_stats.icmp_sent++; dc_stats.sent_total++; }
    return r;
}

/* ==================================================================
 *   Cekirdek (iptables) deterministik katman
 * ==================================================================
 *
 * Reaktif enjeksiyon "forward" ile YARISA girer: sahte DNS yaniti / RST
 * kurban paketi yola ciktiktan SONRA uretilir, bu yuzden gercek yanit
 * cogu zaman kazanir -> aralikli engelleme. Bu katman cekirdekte DROP
 * kurarak yarisi tamamen ortadan kaldirir:
 *
 *   - DNS (udp/tcp 53) : kurbanin ilgili alan adi sorgusu dusurulur;
 *                        boylece gercek yanit hic uretilmez -> sinkhole
 *                        her zaman kazanir.
 *   - SNI/HTTP/QUIC    : kurban <-> sunucu IP cifti (iki yon) dusurulur;
 *                        TLS/QUIC akisi hic gecmez.
 *
 * Tek kullanici zinciri (BEAT_SB) FORWARD + INPUT + OUTPUT'a takilir:
 *   - FORWARD : ARP-spoof MITM altindaki kurban trafigi (victim != kendi IP)
 *   - OUTPUT  : kendi makinemiz hedef oldugunda giden trafik
 *   - INPUT   : kendi makinemiz hedef oldugunda gelen trafik
 */

const char *dc_ipt_path(void) {
    if (dc_ipt_bin) return dc_ipt_bin;
    static const char *cand[] = {
        "/usr/sbin/iptables", "/sbin/iptables",
        "/usr/bin/iptables",  "/bin/iptables",
        "iptables", NULL
    };
    for (int i = 0; cand[i]; i++) {
        if (strchr(cand[i], '/')) {
            if (access(cand[i], X_OK) == 0) { dc_ipt_bin = cand[i]; return dc_ipt_bin; }
        } else {
            /* PATH uzerinden: execvp cozer */
            dc_ipt_bin = cand[i];
            return dc_ipt_bin;
        }
    }
    return "iptables";
}

/* Harici komutu calistir (fork+exec; kabuk yok -> injection yok).
 * Tum alt sistemler (iptables, tc, ip, modprobe) bu tek yolu kullanir. */
int dc_exec(char *const argv[]) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) { dup2(dn, 1); dup2(dn, 2); if (dn > 2) close(dn); }
        execv(argv[0], argv);
        _exit(127);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return -1;
    if (!WIFEXITED(st)) return -1;
    return WEXITSTATUS(st);
}

/* dc_exec ile AYNI fork+exec yolunun cikti yakalayan varyanti: komutun
 * stdout'u out'a (en fazla outsz-1 bayt) kopyalanir. Yalnizca "tc qdisc show"
 * gibi kisa durum sorgularinda kullanilir; paket yolunda cagrilmaz. */
int dc_exec_out(char *const argv[], char *out, size_t outsz) {
    if (out && outsz) out[0] = '\0';
    int pfd[2];
    if (pipe(pfd) != 0) return -1;

    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return -1; }
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], 1);
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) { dup2(dn, 2); if (dn > 2) close(dn); }
        close(pfd[1]);
        execv(argv[0], argv);
        _exit(127);
    }

    close(pfd[1]);
    size_t used = 0;
    char buf[512];
    ssize_t n;
    /* out dolu olsa bile boru sonuna kadar bosaltilir (cocuk bloklanmasin). */
    while ((n = read(pfd[0], buf, sizeof(buf))) > 0) {
        if (out && used + 1 < outsz) {
            size_t take = (size_t)n;
            if (take > outsz - 1 - used) take = outsz - 1 - used;
            memcpy(out + used, buf, take);
            used += take;
            out[used] = '\0';
        }
    }
    close(pfd[0]);

    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return -1;
    if (!WIFEXITED(st)) return -1;
    return WEXITSTATUS(st);
}

/* argv[0] yerine cozumlenen iptables yolunu koyan yardimci kurucular */

int decider_fw_init(void) {
    if (!dc_inited) decider_init();
    const char *bin = dc_ipt_path();

    platform_mutex_lock(&dc_fw_lock);

    /* Zincir olustur (varsa hata yok), sonra temizle: yetim kurallari sil */
    { char *a[] = {(char*)bin, "-N", DEC_FW_CHAIN, NULL}; dc_exec(a); }
    { char *a[] = {(char*)bin, "-F", DEC_FW_CHAIN, NULL}; dc_exec(a); }

    /* Atlamalar: FORWARD/INPUT/OUTPUT (yoksa ekle) */
    const char *parents[] = { "FORWARD", "INPUT", "OUTPUT" };
    for (int i = 0; i < 3; i++) {
        char *chk[] = {(char*)bin, "-C", (char*)parents[i], "-j", DEC_FW_CHAIN, NULL};
        if (dc_exec(chk) != 0) {
            char *add[] = {(char*)bin, "-I", (char*)parents[i], "1", "-j", DEC_FW_CHAIN, NULL};
            dc_exec(add);
        }
    }

    dc_fw_count = 0;
    dc_fw_ready = 1;
    dc_stats.fw_ready = 1;
    platform_mutex_unlock(&dc_fw_lock);
    fprintf(stderr, "[DECIDER] Cekirdek katman hazir (%s, zincir %s)\n", bin, DEC_FW_CHAIN);
    return 0;
}

void decider_fw_cleanup(void) {
    if (!dc_inited) return;
    const char *bin = dc_ipt_path();

    platform_mutex_lock(&dc_fw_lock);
    const char *parents[] = { "FORWARD", "INPUT", "OUTPUT" };
    for (int i = 0; i < 3; i++) {
        char *a[] = {(char*)bin, "-D", (char*)parents[i], "-j", DEC_FW_CHAIN, NULL};
        dc_exec(a);
    }
    { char *a[] = {(char*)bin, "-F", DEC_FW_CHAIN, NULL}; dc_exec(a); }
    { char *a[] = {(char*)bin, "-X", DEC_FW_CHAIN, NULL}; dc_exec(a); }
    dc_fw_count = 0;
    dc_fw_ready = 0;
    dc_stats.fw_ready = 0;
    platform_mutex_unlock(&dc_fw_lock);
}

/* dc_fw_lock tutulurken cagrilir */
static int dc_fw_find(const char *victim, const char *arg, int kind) {
    for (int i = 0; i < dc_fw_count; i++) {
        if (dc_fw[i].kind == kind &&
            strcmp(dc_fw[i].victim, victim) == 0 &&
            strcmp(dc_fw[i].arg, arg) == 0)
            return i;
    }
    return -1;
}

static void dc_fw_store(const char *victim, const char *arg, int kind,
                        const char *owner_ip, const char *owner_domain) {
    if (dc_fw_count >= DEC_FW_MAX) return;
    DecFwEnt *e = &dc_fw[dc_fw_count++];
    memset(e, 0, sizeof(*e));
    strncpy(e->victim, victim, DEC_IP_LEN - 1);
    strncpy(e->arg, arg, DEC_DOMAIN_LEN - 1);
    strncpy(e->owner_ip, owner_ip ? owner_ip : "*", DEC_IP_LEN - 1);
    strncpy(e->owner_domain, owner_domain ? owner_domain : "*", DEC_DOMAIN_LEN - 1);
    e->kind = kind;
}

int decider_fw_block_ip(const char *victim, const char *ip,
                           const char *owner_ip, const char *owner_domain) {
    if (!victim || !victim[0] || !ip || !ip[0]) return -1;
    if (!dc_inited) decider_init();
    const char *bin = dc_ipt_path();

    platform_mutex_lock(&dc_fw_lock);
    if (!dc_fw_ready) { platform_mutex_unlock(&dc_fw_lock); decider_fw_init(); platform_mutex_lock(&dc_fw_lock); }
    if (dc_fw_find(victim, ip, DEC_FW_KIND_IP) >= 0) { platform_mutex_unlock(&dc_fw_lock); return 0; }

    char *a[] = {(char*)bin, "-A", DEC_FW_CHAIN, "-s", (char*)victim, "-d", (char*)ip,
                 "-j", "DROP", NULL};
    if (dc_exec(a) != 0) { platform_mutex_unlock(&dc_fw_lock); return -1; }

    char *b[] = {(char*)bin, "-A", DEC_FW_CHAIN, "-s", (char*)ip, "-d", (char*)victim,
                 "-j", "DROP", NULL};
    if (dc_exec(b) != 0) {
        char *roll[] = {(char*)bin, "-D", DEC_FW_CHAIN, "-s", (char*)victim, "-d", (char*)ip,
                        "-j", "DROP", NULL};
        dc_exec(roll);
        platform_mutex_unlock(&dc_fw_lock);
        return -1;
    }

    dc_fw_store(victim, ip, DEC_FW_KIND_IP, owner_ip, owner_domain);
    dc_stats.fw_ip_rules = (unsigned long)dc_fw_count;
    __sync_fetch_and_add(&dc_stats.fw_events, 1);
    platform_mutex_unlock(&dc_fw_lock);
    return 0;
}

/* DNS tel formati (wire) etiketleri uzunluk-onekli kodlar: "example.com"
 * telde '\x07example\x03com' seklinde gorunur; nokta KARAKTERI yoktur. Bu yuzden
 * duz '--string "example.com"' hicbir sorguya uymaz. Asagidaki yardimci, alan adini
 * '|07|example|03|com|00|' biciminde hex-string desenine cevirir. */
static int dc_dns_hexpattern(const char *domain, char *out, size_t outsz) {
    if (!domain || !domain[0] || !out || outsz < 16) return -1;
    size_t o = 0;
    const char *p = domain;
    while (*p == '*' || *p == '.') p++;   /* bastaki joker/kok nokta temizligi */
    int truncated = 0;                     /* icte/sonda joker: |00| eklenmez */
    while (*p) {
        if (*p == '*') { truncated = 1; break; }
        const char *dot  = strchr(p, '.');
        const char *star = strchr(p, '*');
        size_t len;
        if (star && (!dot || star < dot)) { len = (size_t)(star - p); truncated = 1; }
        else if (dot) len = (size_t)(dot - p);
        else          len = strlen(p);
        if (len == 0) { if (truncated) break; p = dot ? dot + 1 : p + 1; continue; }
        if (len > 63) return -1;          /* gecersiz DNS etiketi */
        int n = snprintf(out + o, outsz - o, "|%02x|", (unsigned)len);
        if (n < 0 || (size_t)n >= outsz - o) return -1;
        o += (size_t)n;
        for (size_t k = 0; k < len; k++) {
            unsigned char c = (unsigned char)p[k];
            if (c >= 'A' && c <= 'Z') c = (unsigned char)(c - 'A' + 'a');
            if (o + 1 >= outsz) return -1;
            out[o++] = (char)c;
        }
        if (truncated) break;
        if (!dot) break;
        p = dot + 1;
    }
    if (!truncated) {
        if (o + 4 >= outsz) return -1;
        memcpy(out + o, "|00|", 4); o += 4;
    }
    out[o] = '\0';
    return 0;
}

int decider_fw_block_dns(const char *victim, const char *domain,
                            const char *owner_ip, const char *owner_domain) {
    if (!victim || !victim[0] || !domain || !domain[0]) return -1;
    if (strcmp(domain, "*") == 0) return -1;   /* joker: string eslesmesi yok */
    if (strcmp(victim, "*") == 0) return -1;   /* kaynak-bazli kural gerekir */
    if (!dc_inited) decider_init();
    const char *bin = dc_ipt_path();

    platform_mutex_lock(&dc_fw_lock);
    if (!dc_fw_ready) { platform_mutex_unlock(&dc_fw_lock); decider_fw_init(); platform_mutex_lock(&dc_fw_lock); }
    if (dc_fw_find(victim, domain, DEC_FW_KIND_DNS) >= 0) { platform_mutex_unlock(&dc_fw_lock); return 0; }

    char pat[1024];
    if (dc_dns_hexpattern(domain, pat, sizeof(pat)) != 0) {
        platform_mutex_unlock(&dc_fw_lock);
        return -1;
    }

    const char *protos[] = { "udp", "tcp" };
    int ok = 0;
    for (int i = 0; i < 2; i++) {
        char *a[] = {(char*)bin, "-A", DEC_FW_CHAIN, "-s", (char*)victim, "-p", (char*)protos[i],
                     "--dport", "53", "-m", "string", "--hex-string", pat,
                     "--algo", "bm", "-j", "DROP", NULL};
        if (dc_exec(a) == 0) ok = i + 1;
    }
    if (!ok) { platform_mutex_unlock(&dc_fw_lock); return -1; }

    dc_fw_store(victim, domain, DEC_FW_KIND_DNS, owner_ip, owner_domain);
    dc_stats.fw_dns_rules = (unsigned long)dc_fw_count;
    __sync_fetch_and_add(&dc_stats.fw_events, 1);
    platform_mutex_unlock(&dc_fw_lock);
    return 0;
}

/* dc_fw_lock tutulurken cagrilir; i'inci girdiyi cekirdekten ve listeden sil */
static void dc_fw_del_at(int i) {
    const char *bin = dc_ipt_path();
    DecFwEnt *e = &dc_fw[i];
    if (e->kind == DEC_FW_KIND_IP) {
        char *a[] = {(char*)bin, "-D", DEC_FW_CHAIN, "-s", e->victim, "-d", e->arg,
                     "-j", "DROP", NULL};
        dc_exec(a);
        char *b[] = {(char*)bin, "-D", DEC_FW_CHAIN, "-s", e->arg, "-d", e->victim,
                     "-j", "DROP", NULL};
        dc_exec(b);
    } else {
        const char *protos[] = { "udp", "tcp" };
        char pat[1024];
        if (dc_dns_hexpattern(e->arg, pat, sizeof(pat)) != 0) pat[0] = '\0';
        for (int j = 0; j < 2 && pat[0]; j++) {
            char *a[] = {(char*)bin, "-D", DEC_FW_CHAIN, "-s", e->victim, "-p", (char*)protos[j],
                         "--dport", "53", "-m", "string", "--hex-string", pat,
                         "--algo", "bm", "-j", "DROP", NULL};
            dc_exec(a);
        }
    }
    for (int k = i; k < dc_fw_count - 1; k++) dc_fw[k] = dc_fw[k + 1];
    dc_fw_count--;
}

void decider_fw_unblock_domain(const char *owner_ip, const char *owner_domain) {
    if (!dc_inited || !dc_fw_ready) return;
    const char *oip = (owner_ip && owner_ip[0]) ? owner_ip : "*";
    platform_mutex_lock(&dc_fw_lock);
    for (int i = dc_fw_count - 1; i >= 0; i--) {
        if (strcmp(dc_fw[i].owner_ip, oip) == 0 &&
            strcmp(dc_fw[i].owner_domain, owner_domain ? owner_domain : "*") == 0)
            dc_fw_del_at(i);
    }
    dc_stats.fw_ip_rules = (unsigned long)dc_fw_count;
    dc_stats.fw_dns_rules = (unsigned long)dc_fw_count;
    platform_mutex_unlock(&dc_fw_lock);
}

void decider_fw_clear(void) {
    if (!dc_inited || !dc_fw_ready) return;
    platform_mutex_lock(&dc_fw_lock);
    for (int i = dc_fw_count - 1; i >= 0; i--) dc_fw_del_at(i);
    platform_mutex_unlock(&dc_fw_lock);
}

/* Kural olusturulur olusturulmaz cekirdek kurallarini KUR (onleyici):
 *   1. Alan adini KENDIMIZ cozumleriz (getaddrinfo) -> kurbanin ilk
 *      baglantisi dahi engellenir (onceden cozulmus/cached IP dahil).
 *   2. DNS string DROP: kurbanin bundan sonraki sorgusu cekirdekte duser,
 *      boylece gercek yanit hic uretilmez (yaris yok).
 * Joker: "*.x"/"*x.com" tabani somut koke indirilip cozumlenir; yalnizca
 * "*" veya icte jokerli ("*x*") hedefler onleyici IP kurulumundan muaftir.
 * Boyle durumlarda gozlem yolu somut kurban gordukce kurallari kurar. */
void decider_fw_prime(const char *owner_ip, const char *domain) {
    if (!dc_inited) decider_init();
    if (!owner_ip || !owner_ip[0] || strcmp(owner_ip, "*") == 0) return;
    if (!domain || !domain[0] || strcmp(domain, "*") == 0) return;

    /* Bastaki joker/kok noktalari soy:
     *   "*.youtube.com" -> "youtube.com",  "*youtube.com" -> "youtube.com" */
    const char *base = domain;
    while (*base == '*' || *base == '.') base++;
    if (!base[0]) return;

    /* 1) Alan adini kendimiz cozumle (DNS kuralindan ONCE: kendi sorgumuz
     *    engellenmesin) ve IP DROP kurallarini kur. Icte kalan joker
     *    ("*youtube*") cozumlenemez; bu durumda IP katmani atlanir ve DNS
     *    deseni + gozlem yolu devreye girer. */
    if (!strchr(base, '*')) {
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family   = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(base, NULL, &hints, &res) == 0) {
            for (struct addrinfo *p = res; p; p = p->ai_next) {
                char ipbuf[INET_ADDRSTRLEN];
                struct sockaddr_in *sin = (struct sockaddr_in *)p->ai_addr;
                if (sin && inet_ntop(AF_INET, &sin->sin_addr, ipbuf, sizeof(ipbuf)))
                    decider_fw_block_ip(owner_ip, ipbuf, owner_ip, domain);
            }
            freeaddrinfo(res);
        }
    }

    /* 2) DNS string DROP (udp/tcp 53) - jokerli taban da desene cevrilir */
    decider_fw_block_dns(owner_ip, base, owner_ip, domain);
}

int decider_fw_active(void) { return dc_fw_ready ? 1 : 0; }

/* Gozlem aninda bir alan adini KENDIMIZ cozumler ve A kayitlarinin TAMAMINI
 * kurban icin IP DROP olarak kurar.
 *
 * Neden gerekli: bazi uygulamalar (or. Instagram) DNS sorgusu engellense bile
 * onbellekteki/jeton IP'lere ya da SNI gondermeyen dogrudan IP baglantilarla
 * erisir. Somut alan adini (or. DNS sorgu adi "graph.instagram.com" veya SNI
 * "i.instagram.com") cozumleyip IP katmanini ONCEDEN doldurunca, uygulama
 * SNI gostermeden o IP'ye baglansa dahi trafik duser.
 *
 * Ayni (kurban,alan adi) cifti icin tekrar getaddrinfo yapmamak uzere
 * onbelleklenir. dc_fw_lock, fw_block_ip cagrisindan ONCE birakilir. */
static void dc_prime_resolve(const char *victim, const char *domain,
                             const char *owner_ip, const char *owner_domain) {
    if (!victim || !victim[0] || !domain || !domain[0]) return;
    if (strcmp(domain, "*") == 0 || strcmp(victim, "*") == 0) return;

    /* Cozumleme onbellegi: bu cift icin zaten calistiysak cik. */
    char key[DEC_IP_LEN + DEC_DOMAIN_LEN + 2];
    snprintf(key, sizeof(key), "%s|%s", victim, domain);
    platform_mutex_lock(&dc_fw_lock);
    for (int i = 0; i < dc_primed_count; i++) {
        if (strcmp(dc_primed_key[i], key) == 0) {
            platform_mutex_unlock(&dc_fw_lock);
            return;
        }
    }
    if (dc_primed_count < DEC_PRIME_MAX)
        strncpy(dc_primed_key[dc_primed_count++], key, sizeof(dc_primed_key[0]) - 1);
    platform_mutex_unlock(&dc_fw_lock);

    /* Bastaki joker/kok noktalari soy; icte kalan joker cozumlenemez. */
    const char *base = domain;
    while (*base == '*' || *base == '.') base++;
    if (!base[0] || strchr(base, '*')) return;

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(base, NULL, &hints, &res) == 0) {
        for (struct addrinfo *p = res; p; p = p->ai_next) {
            char ipbuf[INET_ADDRSTRLEN];
            struct sockaddr_in *sin = (struct sockaddr_in *)p->ai_addr;
            if (sin && inet_ntop(AF_INET, &sin->sin_addr, ipbuf, sizeof(ipbuf)))
                decider_fw_block_ip(victim, ipbuf, owner_ip, owner_domain);
        }
        freeaddrinfo(res);
    }
}

/* ==================================================================
 *   Gozle + uygula
 * ================================================================== */

void decider_observe(const PacketRecord *pkt) {
    if (!dc_inited) decider_init();
    if (!pkt) return;
    if (pkt->app_domain[0] == '\0') return;
    const char *victim = pkt->src_ip;
    if (!victim || !victim[0]) return;

    /* Kapsam disi cihazlari tamamen yoksay */
    if (!decider_scope_contains(victim)) return;

    int is_tcp = dc_pkt_has_layer(pkt, LAYER_TCP);
    int is_udp = dc_pkt_has_layer(pkt, LAYER_UDP);

    /* Kural var mi? (gozlem kaydinda "blocked" bayragi icin) */
    DeciderRule rule;
    int matched = decider_match(victim, pkt->app_domain, &rule);

    /* Gozlem kaydi */
    platform_mutex_lock(&dc_lock);
    dc_note_obs(victim, pkt->app_domain, pkt->domain_kind, matched, pkt->dst_ip,
                dc_obs_method_from_kind(pkt->domain_kind));
    platform_mutex_unlock(&dc_lock);

    __sync_fetch_and_add(&dc_stats.observed, 1);

    if (!dc_enabled || !matched) return;

    /* Kurban bu makinenin kendi IP'si mi? Oyleyse Ethernet yerine yerel
     * (AF_INET/IP_HDRINCL) teslim kullanilir. */
    int local = dc_is_own_ip(victim);

    /* --- Cekirdek (iptables) deterministik katman ---
     * Enjeksiyondan BAGIMSIZ calisir: ham soket hazir olmasa bile kural
     * kurulur, boylece yaris ortadan kalkar. */
    {
        const char *dstip = pkt->dst_ip;
        if (pkt->domain_kind == DOMAIN_KIND_DNS) {
            /* Gozlemlenen sorgu adini HEM desen olarak duser HEM de cozumleyip
             * elde edilen IP'leri kurariz (uygulama SNI gondermeden o IP'lere
             * baglansa bile engellensin). */
            dc_prime_resolve(victim, pkt->app_domain, rule.ip, rule.domain);
            if (is_udp)
                decider_fw_block_dns(victim, pkt->app_domain, rule.ip, rule.domain);
        } else if (dstip && dstip[0] && strcmp(dstip, victim) != 0) {
            decider_fw_block_ip(victim, dstip, rule.ip, rule.domain);
            /* SNI/QUIC/HTTP alan adinin tum A kayitlarini da kapat (ek IP'ler
             * ayni uygulama tarafindan kullaniliyor olabilir). */
            dc_prime_resolve(victim, pkt->app_domain, rule.ip, rule.domain);
        }
    }

    /* Ham enjeksiyon gerekli. Yerel (kendi IP) modda AF_PACKET olmasa bile
     * AF_INET ham soketi yeterlidir -> inited kontrolu de kabul edilir. */
    if (!dc_ri.ok && !dc_ri.inited && !dc_test_sink) {
        platform_mutex_lock(&dc_lock);
        dc_ensure_raw();
        platform_mutex_unlock(&dc_lock);
    }
    if (!dc_ri.ok && !dc_ri.inited && !dc_test_sink) return;

    int mode = rule.mode;
    int did = 0;

    switch (pkt->domain_kind) {
    case DOMAIN_KIND_DNS:
        if ((mode & DEC_MODE_SINKHOLE) && is_udp) {
            if (dc_enforce_dns_sinkhole(pkt, local) == 0) did = 1;
        } else if ((mode & DEC_MODE_RST) && is_tcp) {
            if (dc_enforce_rst(pkt, local) == 0) did = 1;
        }
        break;
    case DOMAIN_KIND_SNI:
    case DOMAIN_KIND_HTTP:
        if ((mode & DEC_MODE_RST) && is_tcp) {
            if (dc_enforce_rst(pkt, local) == 0) did = 1;
        }
        break;
    case DOMAIN_KIND_QUIC:
        /* RST ve BOTH modlari ICMP unreachable uretir; SINKHOLE tek basina uretmez */
        if (mode & DEC_MODE_RST) {
            if (dc_enforce_quic_icmp(pkt, local) == 0) did = 1;
        }
        break;
    default:
        break;
    }

    if (did) {
        platform_mutex_lock(&dc_lock);
        for (int i = 0; i < dc_rule_count; i++) {
            if (strcmp(dc_rules[i].ip, rule.ip) == 0 &&
                strcmp(dc_rules[i].domain, rule.domain) == 0) {
                dc_rules[i].hits++;
                dc_rules[i].last_hit = dc_now();
                break;
            }
        }
        platform_mutex_unlock(&dc_lock);
    }
}

/* ==================================================================
 *   Test kancalari
 * ================================================================== */

void decider_set_test_sink(RawInjectSink fn, void *ud) {
    if (!dc_inited) decider_init();
    dc_test_sink = fn;
    dc_test_sink_ud = ud;
    raw_inject_set_sink(&dc_ri, fn, ud);
}

void decider_set_test_iface_ok(int ok) {
    dc_test_raw_ok = ok ? 1 : 0;
}
