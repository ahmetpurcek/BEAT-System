/*
 * atlas.c — ATLAS Canli 3D Ag Topolojisi & Trafik Graf Motoru
 *
 * Paket yakalama (siphon), ARP tarayici, WARDEN IDS, SONAR, ARBITER,
 * ARP kara delik ve SENTINEL kamera kesfi verilerini birlestirerek
 * gercek zamanli 3D topoloji grafi uretir.
 */
#include "atlas.h"
#include "warden.h"
#include "sonar.h"
#include "arbiter.h"
#include "arbiter_ratelimit.h"
#include "arp_block.h"
#include "sentinel_discovery.h"

#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

/* ===== Dahili gercek zamanli trafik depolama (siphon kancasindan) ===== */
#define AT_HOST_CAP   256
#define AT_FLOW_CAP   512
#define AT_EXT_CAP    128
#define AT_QPULSE_CAP 128
#define AT_POS_CAP    256

typedef struct {
    char     ip[MAX_IP_LEN];
    uint64_t tx_bytes;
    uint64_t rx_bytes;
    uint64_t tx_pkts;
    uint64_t rx_pkts;
    uint64_t win_tx_bytes;
    uint64_t win_rx_bytes;
    uint32_t win_pkts;
    float    bps_out;
    float    bps_in;
    float    pps;
    char     dominant_proto[16];
    double   last_ts;
} AtHostTraffic;

typedef struct {
    char     a[MAX_IP_LEN];
    char     b[MAX_IP_LEN];
    uint64_t bytes;
    uint64_t pkts;
    uint64_t win_bytes;
    uint32_t win_pkts;
    float    bps;
    float    pps;
    char     proto[16];
    double   last_ts;
} AtFlowEntry;

typedef struct {
    char     key[96];       /* alan adi (varsa) veya dis IP */
    char     ip[MAX_IP_LEN];
    char     domain[96];
    char     last_lan_ip[MAX_IP_LEN];
    uint64_t bytes;
    uint64_t pkts;
    uint64_t win_bytes;
    uint32_t win_pkts;
    float    bps;
    float    pps;
    char     proto[16];
    int      blocked;
    double   last_ts;
} AtExtEntry;

typedef struct {
    char  src_key[96];
    char  dst_key[96];
    char  proto[16];
    float size;
    int   is_threat;
} AtQueuedPulse;

typedef struct {
    char  key[128];
    float x, y, z;
    float vx, vy, vz;
    int   valid;
} AtPosCache;

static platform_mutex_t g_at_lock;
static int              g_at_inited = 0;

static AtHostTraffic g_at_hosts[AT_HOST_CAP];
static int           g_at_host_n = 0;

static AtFlowEntry   g_at_flows[AT_FLOW_CAP];
static int           g_at_flow_n = 0;

static AtExtEntry    g_at_exts[AT_EXT_CAP];
static int           g_at_ext_n = 0;

static AtQueuedPulse g_at_qpulses[AT_QPULSE_CAP];
static int           g_at_qpulse_head = 0;
static int           g_at_qpulse_tail = 0;

static double        g_at_last_rate_ts = 0.0;

/* Kalici 3D pozisyon & aktif nabiz listesi (GUI thread'i kullanir) */
static AtPosCache    g_pos_cache[AT_POS_CAP];
static int           g_pos_count = 0;
static AtlasPulse    g_live_pulses[ATLAS_MAX_PULSES];
static double        g_ambient_ts = 0.0;

/* ===== Yardimcilar ===== */
static double at_now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int at_is_private_ipv4(const char *ip) {
    unsigned a = 0, b = 0, c = 0, d = 0;
    if (!ip || sscanf(ip, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return 0;
    if (a > 255 || b > 255 || c > 255 || d > 255) return 0;
    if (a == 10) return 1;
    if (a == 172 && b >= 16 && b <= 31) return 1;
    if (a == 192 && b == 168) return 1;
    if (a == 169 && b == 254) return 1;
    if (a == 127) return 1;
    return 0;
}

static int at_is_multicast_or_bcast(const char *ip) {
    unsigned a = 0, b = 0, c = 0, d = 0;
    if (!ip || sscanf(ip, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return 1;
    if (a == 0 || a >= 224) return 1;
    if (d == 255 || (a == 255 && b == 255 && c == 255 && d == 255)) return 1;
    return 0;
}

static int at_ci_contains(const char *hay, const char *needle) {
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

static AtlasNodeKind at_classify_kind(const Device *d, int is_cam) {
    if (d->is_gateway) return ATLAS_NODE_GATEWAY;
    if (d->is_local)   return ATLAS_NODE_LOCAL;
    if (is_cam)        return ATLAS_NODE_CAMERA;

    if (at_ci_contains(d->type, "kamera") || at_ci_contains(d->type, "cam") ||
        at_ci_contains(d->vendor, "hikvision") || at_ci_contains(d->vendor, "dahua") ||
        at_ci_contains(d->vendor, "reolink") || at_ci_contains(d->vendor, "axis") ||
        at_ci_contains(d->vendor, "foscam") || at_ci_contains(d->vendor, "ezviz"))
        return ATLAS_NODE_CAMERA;

    if (at_ci_contains(d->type, "mobil") || at_ci_contains(d->type, "telefon") ||
        at_ci_contains(d->type, "phone") || at_ci_contains(d->type, "tablet") ||
        at_ci_contains(d->vendor, "apple") || at_ci_contains(d->vendor, "samsung") ||
        at_ci_contains(d->vendor, "xiaomi") || at_ci_contains(d->vendor, "oppo") ||
        at_ci_contains(d->vendor, "huawei") || at_ci_contains(d->vendor, "oneplus"))
        return ATLAS_NODE_MOBILE;

    if (at_ci_contains(d->type, "bilgisayar") || at_ci_contains(d->type, "pc") ||
        at_ci_contains(d->type, "sunucu") || at_ci_contains(d->type, "server") ||
        at_ci_contains(d->type, "laptop") || at_ci_contains(d->type, "workstation") ||
        at_ci_contains(d->vendor, "intel") || at_ci_contains(d->vendor, "dell") ||
        at_ci_contains(d->vendor, "lenovo") || at_ci_contains(d->vendor, "asus") ||
        at_ci_contains(d->vendor, "hp") || at_ci_contains(d->vendor, "msi") ||
        at_ci_contains(d->vendor, "realtek") || at_ci_contains(d->vendor, "vmware"))
        return ATLAS_NODE_PC;

    if (at_ci_contains(d->type, "router") || at_ci_contains(d->type, "modem"))
        return ATLAS_NODE_GATEWAY;

    return ATLAS_NODE_IOT;
}

static AtHostTraffic *at_host_get_or_add(const char *ip, double now) {
    if (!ip || !ip[0]) return NULL;
    int oldest = 0;
    double oldest_ts = 1e30;
    for (int i = 0; i < g_at_host_n; i++) {
        if (strcmp(g_at_hosts[i].ip, ip) == 0) return &g_at_hosts[i];
        if (g_at_hosts[i].last_ts < oldest_ts) {
            oldest_ts = g_at_hosts[i].last_ts;
            oldest = i;
        }
    }
    int slot = (g_at_host_n < AT_HOST_CAP) ? g_at_host_n++ : oldest;
    memset(&g_at_hosts[slot], 0, sizeof(g_at_hosts[slot]));
    snprintf(g_at_hosts[slot].ip, sizeof(g_at_hosts[slot].ip), "%s", ip);
    g_at_hosts[slot].last_ts = now;
    return &g_at_hosts[slot];
}

static AtFlowEntry *at_flow_get_or_add(const char *ip1, const char *ip2, double now) {
    const char *a = ip1, *b = ip2;
    if (strcmp(a, b) > 0) { const char *t = a; a = b; b = t; }
    int oldest = 0;
    double oldest_ts = 1e30;
    for (int i = 0; i < g_at_flow_n; i++) {
        if (strcmp(g_at_flows[i].a, a) == 0 && strcmp(g_at_flows[i].b, b) == 0)
            return &g_at_flows[i];
        if (g_at_flows[i].last_ts < oldest_ts) {
            oldest_ts = g_at_flows[i].last_ts;
            oldest = i;
        }
    }
    int slot = (g_at_flow_n < AT_FLOW_CAP) ? g_at_flow_n++ : oldest;
    memset(&g_at_flows[slot], 0, sizeof(g_at_flows[slot]));
    snprintf(g_at_flows[slot].a, sizeof(g_at_flows[slot].a), "%s", a);
    snprintf(g_at_flows[slot].b, sizeof(g_at_flows[slot].b), "%s", b);
    g_at_flows[slot].last_ts = now;
    return &g_at_flows[slot];
}

static int at_is_local_dns_noise(const char *dom) {
    if (!dom || !dom[0]) return 0;
    return at_ci_contains(dom, ".in-addr.arpa") ||
           at_ci_contains(dom, ".ip6.arpa") ||
           at_ci_contains(dom, ".local");
}

static AtExtEntry *at_ext_get_or_add(const char *key, const char *ip,
                                     const char *domain, double now) {
    if (!key || !key[0]) return NULL;
    int oldest = 0;
    double oldest_ts = 1e30;
    for (int i = 0; i < g_at_ext_n; i++) {
        if (strcmp(g_at_exts[i].key, key) == 0) {
            if (ip && ip[0] && !g_at_exts[i].ip[0])
                snprintf(g_at_exts[i].ip, sizeof(g_at_exts[i].ip), "%s", ip);
            return &g_at_exts[i];
        }
        if (g_at_exts[i].last_ts < oldest_ts) {
            oldest_ts = g_at_exts[i].last_ts;
            oldest = i;
        }
    }
    int slot = (g_at_ext_n < AT_EXT_CAP) ? g_at_ext_n++ : oldest;
    memset(&g_at_exts[slot], 0, sizeof(g_at_exts[slot]));
    snprintf(g_at_exts[slot].key, sizeof(g_at_exts[slot].key), "%s", key);
    if (ip && ip[0])
        snprintf(g_at_exts[slot].ip, sizeof(g_at_exts[slot].ip), "%s", ip);
    if (domain && domain[0])
        snprintf(g_at_exts[slot].domain, sizeof(g_at_exts[slot].domain), "%s", domain);
    g_at_exts[slot].last_ts = now;
    return &g_at_exts[slot];
}

static void at_queue_pulse_locked(const char *src_k, const char *dst_k,
                                  const char *proto, int pkt_len, int is_threat) {
    int next = (g_at_qpulse_head + 1) % AT_QPULSE_CAP;
    if (next == g_at_qpulse_tail) return; /* dolu -> dusur */
    AtQueuedPulse *qp = &g_at_qpulses[g_at_qpulse_head];
    snprintf(qp->src_key, sizeof(qp->src_key), "%s", src_k ? src_k : "");
    snprintf(qp->dst_key, sizeof(qp->dst_key), "%s", dst_k ? dst_k : "");
    snprintf(qp->proto, sizeof(qp->proto), "%s", (proto && proto[0]) ? proto : "TCP");
    float s = (float)pkt_len / 1500.0f;
    if (s < 0.25f) s = 0.25f;
    if (s > 1.0f)  s = 1.0f;
    qp->size = s;
    qp->is_threat = is_threat;
    g_at_qpulse_head = next;
}

/* ===== Public API: yasam dongusu ===== */
void atlas_init(void) {
    if (g_at_inited) return;
    platform_mutex_init(&g_at_lock);
    g_at_inited = 1;
    g_at_last_rate_ts = at_now_sec();
    memset(g_live_pulses, 0, sizeof(g_live_pulses));
    g_pos_count = 0;
}

void atlas_cleanup(void) {
    if (!g_at_inited) return;
    platform_mutex_destroy(&g_at_lock);
    g_at_inited = 0;
}

void atlas_reset_traffic(void) {
    if (!g_at_inited) return;
    platform_mutex_lock(&g_at_lock);
    g_at_host_n = 0;
    g_at_flow_n = 0;
    g_at_ext_n = 0;
    g_at_qpulse_head = 0;
    g_at_qpulse_tail = 0;
    platform_mutex_unlock(&g_at_lock);
    memset(g_live_pulses, 0, sizeof(g_live_pulses));
}

/* ===== Canli paket kancasi ===== */
void atlas_ingest_packet(const PacketRecord *pkt) {
    if (!g_at_inited || !pkt) return;
    if (!pkt->src_ip[0] || !pkt->dst_ip[0]) return;
    if (strcmp(pkt->src_ip, pkt->dst_ip) == 0) return;

    int src_priv = at_is_private_ipv4(pkt->src_ip);
    int dst_priv = at_is_private_ipv4(pkt->dst_ip);
    int src_mc   = at_is_multicast_or_bcast(pkt->src_ip);
    int dst_mc   = at_is_multicast_or_bcast(pkt->dst_ip);
    if (src_mc || dst_mc) return;

    double now = at_now_sec();
    uint64_t plen = (pkt->length > 0) ? (uint64_t)pkt->length : 64;
    const char *proto = pkt->protocol[0] ? pkt->protocol : "TCP";

    platform_mutex_lock(&g_at_lock);

    if (src_priv) {
        AtHostTraffic *h = at_host_get_or_add(pkt->src_ip, now);
        if (h) {
            h->tx_bytes += plen;
            h->tx_pkts++;
            h->win_tx_bytes += plen;
            h->win_pkts++;
            snprintf(h->dominant_proto, sizeof(h->dominant_proto), "%.15s", proto);
            h->last_ts = now;
        }
    }
    if (dst_priv) {
        AtHostTraffic *h = at_host_get_or_add(pkt->dst_ip, now);
        if (h) {
            h->rx_bytes += plen;
            h->rx_pkts++;
            h->win_rx_bytes += plen;
            h->win_pkts++;
            snprintf(h->dominant_proto, sizeof(h->dominant_proto), "%.15s", proto);
            h->last_ts = now;
        }
    }

    if (src_priv && dst_priv) {
        /* LAN <-> LAN akisi */
        AtFlowEntry *f = at_flow_get_or_add(pkt->src_ip, pkt->dst_ip, now);
        if (f) {
            f->bytes += plen;
            f->pkts++;
            f->win_bytes += plen;
            f->win_pkts++;
            snprintf(f->proto, sizeof(f->proto), "%.15s", proto);
            f->last_ts = now;
        }
        at_queue_pulse_locked(pkt->src_ip, pkt->dst_ip, proto, (int)plen, 0);
    } else if (src_priv && !dst_priv) {
        /* LAN -> WAN / Dis hedef */
        const char *dom = at_is_local_dns_noise(pkt->app_domain) ? "" : pkt->app_domain;
        char ext_key[96];
        if (dom[0])
            snprintf(ext_key, sizeof(ext_key), "EXT:%.88s", dom);
        else
            snprintf(ext_key, sizeof(ext_key), "EXT:%.88s", pkt->dst_ip);

        AtExtEntry *e = at_ext_get_or_add(ext_key, pkt->dst_ip, dom, now);
        if (e) {
            e->bytes += plen;
            e->pkts++;
            e->win_bytes += plen;
            e->win_pkts++;
            snprintf(e->proto, sizeof(e->proto), "%.15s", proto);
            snprintf(e->last_lan_ip, sizeof(e->last_lan_ip), "%s", pkt->src_ip);
            e->last_ts = now;
        }
        at_queue_pulse_locked(pkt->src_ip, "WAN", proto, (int)plen, 0);
        at_queue_pulse_locked("WAN", ext_key, proto, (int)plen, 0);
    } else if (!src_priv && dst_priv) {
        /* WAN -> LAN */
        const char *dom = at_is_local_dns_noise(pkt->app_domain) ? "" : pkt->app_domain;
        char ext_key[96];
        if (dom[0])
            snprintf(ext_key, sizeof(ext_key), "EXT:%.88s", dom);
        else
            snprintf(ext_key, sizeof(ext_key), "EXT:%.88s", pkt->src_ip);

        AtExtEntry *e = at_ext_get_or_add(ext_key, pkt->src_ip, dom, now);
        if (e) {
            e->bytes += plen;
            e->pkts++;
            e->win_bytes += plen;
            e->win_pkts++;
            snprintf(e->proto, sizeof(e->proto), "%.15s", proto);
            snprintf(e->last_lan_ip, sizeof(e->last_lan_ip), "%s", pkt->dst_ip);
            e->last_ts = now;
        }
        at_queue_pulse_locked("WAN", pkt->dst_ip, proto, (int)plen, 0);
    }

    platform_mutex_unlock(&g_at_lock);
}

/* ===== Pozisyon onbellegi ===== */
static AtPosCache *at_pos_find_or_add(const char *key, float init_x,
                                      float init_y, float init_z) {
    for (int i = 0; i < g_pos_count; i++) {
        if (strcmp(g_pos_cache[i].key, key) == 0) return &g_pos_cache[i];
    }
    if (g_pos_count >= AT_POS_CAP) return NULL;
    AtPosCache *p = &g_pos_cache[g_pos_count++];
    memset(p, 0, sizeof(*p));
    snprintf(p->key, sizeof(p->key), "%s", key);
    p->x = init_x;
    p->y = init_y;
    p->z = init_z;
    p->valid = 1;
    return p;
}

static int at_find_node(const AtlasGraph *g, const char *key) {
    for (int i = 0; i < g->node_count; i++) {
        if (strcmp(g->nodes[i].key, key) == 0) return i;
    }
    return -1;
}

static int at_find_edge(const AtlasGraph *g, int a, int b) {
    for (int i = 0; i < g->edge_count; i++) {
        if ((g->edges[i].src == a && g->edges[i].dst == b) ||
            (g->edges[i].src == b && g->edges[i].dst == a))
            return i;
    }
    return -1;
}

static int at_add_edge(AtlasGraph *g, int src, int dst, int is_struct) {
    if (src < 0 || dst < 0 || src == dst) return -1;
    int ex = at_find_edge(g, src, dst);
    if (ex >= 0) {
        if (is_struct) g->edges[ex].is_structural = 1;
        return ex;
    }
    if (g->edge_count >= ATLAS_MAX_EDGES) return -1;
    AtlasEdge *e = &g->edges[g->edge_count++];
    memset(e, 0, sizeof(*e));
    e->src = src;
    e->dst = dst;
    e->is_structural = is_struct;
    snprintf(e->dominant_proto, sizeof(e->dominant_proto), "TCP");
    return g->edge_count - 1;
}

static int at_sev_rank(const char *sev) {
    if (!sev) return 0;
    if (strcmp(sev, "KRITIK") == 0) return 4;
    if (strcmp(sev, "YUKSEK") == 0) return 3;
    if (strcmp(sev, "ORTA") == 0)   return 2;
    if (strcmp(sev, "DUSUK") == 0)  return 1;
    return 0;
}

static int at_ext_cmp_desc(const void *pa, const void *pb) {
    const AtExtEntry *a = (const AtExtEntry *)pa;
    const AtExtEntry *b = (const AtExtEntry *)pb;
    double sa = (double)a->bps * 2.0 + (double)a->bytes * 0.01 + a->last_ts;
    double sb = (double)b->bps * 2.0 + (double)b->bytes * 0.01 + b->last_ts;
    if (sb > sa) return 1;
    if (sb < sa) return -1;
    return 0;
}

/* ===== Ana guncelleme & tum motorlarin fuzyonu ===== */
void atlas_update(const ScanResults *scan,
                  const char mon_ips[][MAX_IP_LEN], int mon_count,
                  int capture_all, const char *capture_ip,
                  int show_external, AtlasLayoutMode layout,
                  float dt, AtlasGraph *out) {
    if (!out) return;
    if (!g_at_inited) atlas_init();
    if (dt < 0.001f) dt = 0.016f;
    if (dt > 0.12f)  dt = 0.12f;

    memset(out, 0, sizeof(*out));
    out->gw_idx = -1;
    out->local_idx = -1;
    out->wan_idx = -1;

    double now = at_now_sec();

    /* 1. Kilitli anlik goruntu: trafik sayaclari + hiz penceresi + kuyruk nabizlari */
    static AtHostTraffic hsnap[AT_HOST_CAP];
    static AtFlowEntry   fsnap[AT_FLOW_CAP];
    static AtExtEntry    esnap[AT_EXT_CAP];
    static AtQueuedPulse qsnap[AT_QPULSE_CAP];
    int hn = 0, fn = 0, en = 0, qn = 0;

    platform_mutex_lock(&g_at_lock);
    double rdt = now - g_at_last_rate_ts;
    if (rdt >= 0.8) {
        float inv = (float)(1.0 / rdt);
        for (int i = 0; i < g_at_host_n; i++) {
            g_at_hosts[i].bps_out = g_at_hosts[i].bps_out * 0.45f +
                                    ((float)g_at_hosts[i].win_tx_bytes * inv) * 0.55f;
            g_at_hosts[i].bps_in  = g_at_hosts[i].bps_in * 0.45f +
                                    ((float)g_at_hosts[i].win_rx_bytes * inv) * 0.55f;
            g_at_hosts[i].pps     = g_at_hosts[i].pps * 0.45f +
                                    ((float)g_at_hosts[i].win_pkts * inv) * 0.55f;
            g_at_hosts[i].win_tx_bytes = 0;
            g_at_hosts[i].win_rx_bytes = 0;
            g_at_hosts[i].win_pkts = 0;
        }
        for (int i = 0; i < g_at_flow_n; i++) {
            g_at_flows[i].bps = g_at_flows[i].bps * 0.45f +
                                ((float)g_at_flows[i].win_bytes * inv) * 0.55f;
            g_at_flows[i].pps = g_at_flows[i].pps * 0.45f +
                                ((float)g_at_flows[i].win_pkts * inv) * 0.55f;
            g_at_flows[i].win_bytes = 0;
            g_at_flows[i].win_pkts = 0;
        }
        for (int i = 0; i < g_at_ext_n; i++) {
            g_at_exts[i].bps = g_at_exts[i].bps * 0.45f +
                               ((float)g_at_exts[i].win_bytes * inv) * 0.55f;
            g_at_exts[i].pps = g_at_exts[i].pps * 0.45f +
                               ((float)g_at_exts[i].win_pkts * inv) * 0.55f;
            g_at_exts[i].win_bytes = 0;
            g_at_exts[i].win_pkts = 0;
        }
        g_at_last_rate_ts = now;
    }

    hn = g_at_host_n;
    if (hn > 0) memcpy(hsnap, g_at_hosts, (size_t)hn * sizeof(AtHostTraffic));
    fn = g_at_flow_n;
    if (fn > 0) memcpy(fsnap, g_at_flows, (size_t)fn * sizeof(AtFlowEntry));
    en = g_at_ext_n;
    if (en > 0) memcpy(esnap, g_at_exts, (size_t)en * sizeof(AtExtEntry));
    while (g_at_qpulse_tail != g_at_qpulse_head && qn < AT_QPULSE_CAP) {
        qsnap[qn++] = g_at_qpulses[g_at_qpulse_tail];
        g_at_qpulse_tail = (g_at_qpulse_tail + 1) % AT_QPULSE_CAP;
    }
    platform_mutex_unlock(&g_at_lock);

    /* 2. Diger motorlardan anlik goruntuler (periyodik olarak hafif kopya) */
    static IdsHostThreatSnapshot ids_hosts;
    static IdsGuiAlert           ids_alerts[IDS_MAX_GUI_ALERTS];
    static PortScanTargetSummary ps_sums[64];
    static ArbiterObs            arb_obs[256];
    static ArbiterRateLimitRule  rl_rules[ARB_RL_MAX];
    static CameraDevice          cams[64];
    static double                last_aux_ts = -10.0;
    static int                   ids_alert_n = 0;
    static int                   ps_n = 0;
    static int                   obs_n = 0;
    static int                   rl_n = 0;
    static int                   cam_n = 0;
    static int                   rule_n = 0;
    static ArbiterRule           arb_rules[256];

    if (now - last_aux_ts >= 0.45) {
        ids_get_host_threat_snapshot(&ids_hosts);
        ids_alert_n = ids_get_alerts_snapshot(ids_alerts, IDS_MAX_GUI_ALERTS);
        ps_n = portscan_get_all_results(ps_sums, 64);
        obs_n = arbiter_observations(arb_obs, 256);
        rl_n = 0;
        arbiter_ratelimit_list(rl_rules, ARB_RL_MAX, &rl_n);
        cam_n = sentinel_discovery_get_cameras(cams, 64);
        int rc = arbiter_rule_count();
        if (rc > 256) rc = 256;
        rule_n = 0;
        for (int i = 0; i < rc; i++) {
            if (arbiter_get_rule(i, &arb_rules[rule_n])) rule_n++;
        }
        last_aux_ts = now;
    }

    int spoof_running = arp_spoof_is_running();
    out->mitm_active = spoof_running;

    /* 3. WAN / INTERNET sanal dugumu (her zaman index 0) */
    {
        AtlasNode *wan = &out->nodes[out->node_count];
        out->wan_idx = out->node_count++;
        snprintf(wan->key, sizeof(wan->key), "WAN");
        snprintf(wan->ip, sizeof(wan->ip), "0.0.0.0/0");
        snprintf(wan->label, sizeof(wan->label), "İNTERNET / WAN");
        snprintf(wan->device_type, sizeof(wan->device_type), "Dış Ağ / Uplink");
        wan->kind = ATLAS_NODE_WAN;
        wan->radius = 1.05f;
        snprintf(wan->dominant_proto, sizeof(wan->dominant_proto), "TLS");
    }

    /* 4. LAN cihaz dugumleri (arp_scanner'dan) */
    int dev_count = scan ? scan->device_count : 0;
    for (int i = 0; i < dev_count && out->node_count < ATLAS_MAX_NODES - ATLAS_MAX_EXT; i++) {
        const Device *d = &scan->devices[i];
        if (!d->ip[0]) continue;
        if (at_find_node(out, d->ip) >= 0) continue;

        /* Kamera tespiti (SENTINEL'den) */
        int cam_idx = -1;
        for (int c = 0; c < cam_n; c++) {
            if (strcmp(cams[c].ip, d->ip) == 0) { cam_idx = c; break; }
        }

        AtlasNode *nd = &out->nodes[out->node_count];
        int ni = out->node_count++;
        out->lan_count++;

        snprintf(nd->key, sizeof(nd->key), "%s", d->ip);
        snprintf(nd->ip, sizeof(nd->ip), "%s", d->ip);
        snprintf(nd->mac, sizeof(nd->mac), "%s", d->mac);
        snprintf(nd->vendor, sizeof(nd->vendor), "%s", d->vendor);
        snprintf(nd->hostname, sizeof(nd->hostname), "%s", d->hostname);
        snprintf(nd->device_type, sizeof(nd->device_type), "%s",
                 (cam_idx >= 0) ? "IP Kamera" : (d->type[0] ? d->type : "Ağ Cihazı"));
        nd->is_gateway = d->is_gateway;
        nd->is_local   = d->is_local;
        nd->is_camera  = (cam_idx >= 0);
        nd->kind       = at_classify_kind(d, cam_idx >= 0);

        if (d->is_gateway) {
            out->gw_idx = ni;
            nd->radius = 1.05f;
        } else if (d->is_local) {
            out->local_idx = ni;
            nd->radius = 0.92f;
        } else {
            nd->radius = 0.78f;
        }

        /* Kisa etiket */
        if (d->hostname[0] && strcmp(d->hostname, d->ip) != 0 &&
            strcmp(d->hostname, "Bilinmiyor") != 0) {
            snprintf(nd->label, sizeof(nd->label), "%.24s", d->hostname);
        } else {
            snprintf(nd->label, sizeof(nd->label), "%s", d->ip);
        }

        /* Izleme / MITM / ARP kara delik durumlari */
        for (int m = 0; m < mon_count; m++) {
            if (strcmp(mon_ips[m], d->ip) == 0) { nd->is_monitored = 1; break; }
        }
        if (spoof_running && !d->is_gateway && !d->is_local) {
            if (capture_all && nd->is_monitored) nd->is_mitm_target = 1;
            else if (capture_ip && capture_ip[0] && strcmp(capture_ip, d->ip) == 0)
                nd->is_mitm_target = 1;
        }
        nd->is_blocked = arp_block_is_blocked(d->ip);
        if (nd->is_blocked) out->blocked_nodes++;

        /* Trafik fuzyonu */
        for (int h = 0; h < hn; h++) {
            if (strcmp(hsnap[h].ip, d->ip) == 0) {
                nd->tx_bytes = hsnap[h].tx_bytes;
                nd->rx_bytes = hsnap[h].rx_bytes;
                nd->tx_pkts  = hsnap[h].tx_pkts;
                nd->rx_pkts  = hsnap[h].rx_pkts;
                nd->bps_out  = hsnap[h].bps_out;
                nd->bps_in   = hsnap[h].bps_in;
                nd->pps      = hsnap[h].pps;
                snprintf(nd->dominant_proto, sizeof(nd->dominant_proto), "%s",
                         hsnap[h].dominant_proto);
                nd->last_pkt_ts = hsnap[h].last_ts;
                out->total_bps += nd->bps_in + nd->bps_out;
                out->total_pps += nd->pps;
                break;
            }
        }

        /* WARDEN fuzyonu */
        for (int ih = 0; ih < ids_hosts.count; ih++) {
            if (strcmp(ids_hosts.hosts[ih].ip, d->ip) == 0) {
                nd->attack_score = ids_hosts.hosts[ih].attack_score;
                nd->victim_score = ids_hosts.hosts[ih].victim_score;
                nd->ids_flags    = ids_hosts.hosts[ih].flags;
                snprintf(nd->ids_status, sizeof(nd->ids_status), "%s",
                         ids_hosts.hosts[ih].status);
                break;
            }
        }
        for (int ia = 0; ia < ids_alert_n; ia++) {
            if (ids_alerts[ia].status == IDS_ALERT_STATUS_FALSEPOS) continue;
            if (strcmp(ids_alerts[ia].src_ip, d->ip) == 0 ||
                strcmp(ids_alerts[ia].dst_ip, d->ip) == 0) {
                nd->alert_count++;
                int sr = at_sev_rank(ids_alerts[ia].severity);
                if (sr > nd->max_sev) nd->max_sev = sr;
            }
        }

        /* SONAR fuzyonu */
        for (int p = 0; p < ps_n; p++) {
            if (strcmp(ps_sums[p].target_ip, d->ip) == 0) {
                nd->open_ports     = ps_sums[p].open_count;
                nd->vuln_count     = ps_sums[p].total_vulns_found;
                nd->crit_vulns     = ps_sums[p].crit_vuln_count;
                nd->max_cvss       = ps_sums[p].max_cvss;
                nd->sonar_scanning = ps_sums[p].is_scanning;
                break;
            }
        }

        /* ARBITER kurallar + rate limit + gozlemler */
        for (int r = 0; r < rule_n; r++) {
            if (!arb_rules[r].enabled) continue;
            if (strcmp(arb_rules[r].ip, d->ip) == 0 || strcmp(arb_rules[r].ip, "*") == 0) {
                nd->arb_rule_count++;
                nd->arb_hits += arb_rules[r].hits;
            }
        }
        for (int r = 0; r < rl_n; r++) {
            if (rl_rules[r].enabled && rl_rules[r].applied &&
                strcmp(rl_rules[r].target_ip, d->ip) == 0) {
                nd->is_rate_limited = 1;
                nd->rl_down_kbps = rl_rules[r].down_eff_kbps > 0
                                       ? rl_rules[r].down_eff_kbps : rl_rules[r].down_kbps;
                nd->rl_up_kbps   = rl_rules[r].up_eff_kbps > 0
                                       ? rl_rules[r].up_eff_kbps : rl_rules[r].up_kbps;
                break;
            }
        }
        for (int o = 0; o < obs_n && nd->top_domain_count < ATLAS_TOP_DOMAINS; o++) {
            if (strcmp(arb_obs[o].ip, d->ip) == 0 && arb_obs[o].domain[0]) {
                snprintf(nd->top_domains[nd->top_domain_count++], 64, "%.63s",
                         arb_obs[o].domain);
            }
        }

        /* SENTINEL fuzyonu */
        if (cam_idx >= 0) {
            nd->cam_confidence = cams[cam_idx].confidence;
            nd->cam_rtsp_port  = cams[cam_idx].rtsp_port;
            nd->cam_has_onvif  = cams[cam_idx].has_onvif;
        }

        /* Birlesik 0-100 risk skoru */
        int rs = (int)nd->attack_score;
        if ((int)nd->victim_score / 2 > rs) rs = (int)nd->victim_score / 2;
        if (nd->max_sev == 4 && rs < 88) rs = 88;
        else if (nd->max_sev == 3 && rs < 68) rs = 68;
        else if (nd->max_sev == 2 && rs < 45) rs = 45;
        if (nd->crit_vulns > 0 && rs < 75) rs = 75;
        else if (nd->vuln_count > 0 && rs < 35 + nd->vuln_count * 6)
            rs = 35 + nd->vuln_count * 6;
        if (nd->is_blocked && rs < 60) rs = 60;
        if (d->risk == RISK_HIGH && rs < 50) rs = 50;
        else if (d->risk == RISK_MEDIUM && rs < 25) rs = 25;
        if (rs > 100) rs = 100;
        nd->risk_score = rs;

        if (nd->max_sev >= 3 || nd->attack_score >= 45 || nd->crit_vulns > 0)
            out->threat_nodes++;
    }

    /* Gateway cihaz listesinde henuz yoksa (tarama ilk saniyede) sanal GW olustur */
    if (out->gw_idx < 0 && scan && scan->gateway_ip[0] &&
        out->node_count < ATLAS_MAX_NODES - ATLAS_MAX_EXT) {
        AtlasNode *gw = &out->nodes[out->node_count];
        out->gw_idx = out->node_count++;
        out->lan_count++;
        snprintf(gw->key, sizeof(gw->key), "%s", scan->gateway_ip);
        snprintf(gw->ip, sizeof(gw->ip), "%s", scan->gateway_ip);
        snprintf(gw->mac, sizeof(gw->mac), "%s", scan->gateway_mac);
        snprintf(gw->label, sizeof(gw->label), "GATEWAY");
        snprintf(gw->device_type, sizeof(gw->device_type), "Router / Ağ Geçidi");
        gw->is_gateway = 1;
        gw->kind = ATLAS_NODE_GATEWAY;
        gw->radius = 1.05f;
    }

    /* 5. Dis hedefler (istege bagli uydu dugumler: siphon + arbiter gozlemleri) */
    if (show_external) {
        /* Arbiter gozlemlerinden de dis domain ekle (henuz esnap'te yoksa) */
        for (int o = 0; o < obs_n && en < AT_EXT_CAP; o++) {
            if (!arb_obs[o].domain[0] || at_is_local_dns_noise(arb_obs[o].domain))
                continue;
            char k[96];
            snprintf(k, sizeof(k), "EXT:%.88s", arb_obs[o].domain);
            int found = 0;
            for (int e = 0; e < en; e++) {
                if (strcmp(esnap[e].key, k) == 0) {
                    if (arb_obs[o].blocked) esnap[e].blocked = 1;
                    found = 1;
                    break;
                }
            }
            if (!found) {
                memset(&esnap[en], 0, sizeof(esnap[en]));
                snprintf(esnap[en].key, sizeof(esnap[en].key), "%s", k);
                snprintf(esnap[en].domain, sizeof(esnap[en].domain), "%.95s", arb_obs[o].domain);
                snprintf(esnap[en].last_lan_ip, sizeof(esnap[en].last_lan_ip), "%.45s", arb_obs[o].ip);
                esnap[en].pkts = arb_obs[o].count;
                esnap[en].bytes = arb_obs[o].count * 512;
                esnap[en].blocked = arb_obs[o].blocked;
                esnap[en].last_ts = arb_obs[o].last_seen;
                snprintf(esnap[en].proto, sizeof(esnap[en].proto),
                         arb_obs[o].kind == DOMAIN_KIND_DNS ? "DNS" :
                         (arb_obs[o].kind == DOMAIN_KIND_HTTP ? "HTTP" :
                          (arb_obs[o].kind == DOMAIN_KIND_QUIC ? "QUIC" : "TLS")));
                en++;
            }
        }
        if (en > 1) qsort(esnap, (size_t)en, sizeof(AtExtEntry), at_ext_cmp_desc);

        int take = en < ATLAS_MAX_EXT ? en : ATLAS_MAX_EXT;
        for (int i = 0; i < take && out->node_count < ATLAS_MAX_NODES; i++) {
            AtlasNode *nd = &out->nodes[out->node_count];
            int ni = out->node_count++;
            out->ext_count++;
            snprintf(nd->key, sizeof(nd->key), "%s", esnap[i].key);
            snprintf(nd->ip, sizeof(nd->ip), "%s",
                     esnap[i].ip[0] ? esnap[i].ip : esnap[i].domain);
            snprintf(nd->label, sizeof(nd->label), "%.28s",
                     esnap[i].domain[0] ? esnap[i].domain : esnap[i].ip);
            snprintf(nd->device_type, sizeof(nd->device_type), "Dış Hedef / Servis");
            nd->kind = ATLAS_NODE_EXTERNAL;
            nd->rx_bytes = esnap[i].bytes;
            nd->rx_pkts = esnap[i].pkts;
            nd->bps_in = esnap[i].bps;
            nd->pps = esnap[i].pps;
            nd->is_blocked = esnap[i].blocked;
            snprintf(nd->dominant_proto, sizeof(nd->dominant_proto), "%s",
                     esnap[i].proto[0] ? esnap[i].proto : "TLS");
            nd->radius = 0.52f;

            /* WAN <-> Dis hedef bagi */
            int ei = at_add_edge(out, out->wan_idx, ni, 1);
            if (ei >= 0) {
                out->edges[ei].bytes_total = esnap[i].bytes;
                out->edges[ei].pkts_total  = esnap[i].pkts;
                out->edges[ei].bps         = esnap[i].bps;
                out->edges[ei].pps         = esnap[i].pps;
                out->edges[ei].is_blocked  = esnap[i].blocked;
                const char *ep = esnap[i].proto[0] ? esnap[i].proto : "TLS";
                snprintf(out->edges[ei].dominant_proto,
                         sizeof(out->edges[ei].dominant_proto), "%.15s", ep);
                float act = (esnap[i].bps > 1.0f) ? fminf(1.0f, log10f(esnap[i].bps + 10.0f) / 5.0f) : 0.2f;
                out->edges[ei].activity = act;
            }
        }
    }

    /* 6. Yapisal baglar: WAN <-> Gateway + LAN <-> Gateway (veya MITM hattinda Local uzerinden) */
    if (out->gw_idx >= 0 && out->wan_idx >= 0) {
        int ei = at_add_edge(out, out->gw_idx, out->wan_idx, 1);
        if (ei >= 0) {
            float ext_bps = 0.0f;
            uint64_t ext_bytes = 0, ext_pkts = 0;
            for (int e = 0; e < en; e++) {
                ext_bps += esnap[e].bps;
                ext_bytes += esnap[e].bytes;
                ext_pkts += esnap[e].pkts;
            }
            out->edges[ei].bps = ext_bps;
            out->edges[ei].bytes_total = ext_bytes;
            out->edges[ei].pkts_total = ext_pkts;
            out->edges[ei].activity = ext_bps > 10.0f
                                          ? fminf(1.0f, 0.25f + log10f(ext_bps + 10.0f) / 6.0f)
                                          : 0.22f;
            snprintf(out->edges[ei].dominant_proto, sizeof(out->edges[ei].dominant_proto), "TLS");
            out->nodes[out->wan_idx].bps_in = ext_bps;
            out->nodes[out->wan_idx].rx_bytes = ext_bytes;
            out->nodes[out->wan_idx].rx_pkts = ext_pkts;
        }
    }

    for (int i = 0; i < out->node_count; i++) {
        AtlasNode *nd = &out->nodes[i];
        if (nd->kind == ATLAS_NODE_WAN || nd->kind == ATLAS_NODE_EXTERNAL || i == out->gw_idx)
            continue;

        /* MITM hedefiyse: Cihaz <-> Ashwire Yerel <-> Gateway gorsel hattini kur */
        if (nd->is_mitm_target && out->local_idx >= 0 && i != out->local_idx) {
            int e1 = at_add_edge(out, i, out->local_idx, 1);
            if (e1 >= 0) {
                out->edges[e1].is_mitm = 1;
                out->edges[e1].bps = nd->bps_in + nd->bps_out;
                out->edges[e1].bytes_total = nd->tx_bytes + nd->rx_bytes;
                out->edges[e1].activity = 0.72f;
                if (nd->dominant_proto[0])
                    snprintf(out->edges[e1].dominant_proto, 16, "%s", nd->dominant_proto);
            }
            if (out->gw_idx >= 0) {
                int e2 = at_add_edge(out, out->local_idx, out->gw_idx, 1);
                if (e2 >= 0) {
                    out->edges[e2].is_mitm = 1;
                    out->edges[e2].activity = fmaxf(out->edges[e2].activity, 0.75f);
                }
            }
        } else if (out->gw_idx >= 0) {
            int ei = at_add_edge(out, i, out->gw_idx, 1);
            if (ei >= 0) {
                out->edges[ei].is_blocked = nd->is_blocked;
                float bps = nd->bps_in + nd->bps_out;
                out->edges[ei].bps = bps;
                out->edges[ei].bytes_total = nd->tx_bytes + nd->rx_bytes;
                out->edges[ei].pkts_total  = nd->tx_pkts + nd->rx_pkts;
                if (nd->dominant_proto[0])
                    snprintf(out->edges[ei].dominant_proto, 16, "%s", nd->dominant_proto);
                out->edges[ei].activity = (bps > 10.0f)
                                              ? fminf(1.0f, 0.22f + log10f(bps + 10.0f) / 6.0f)
                                              : 0.14f;
            }
        }
    }

    /* 7. Canli LAN <-> LAN yanal akislari */
    for (int f = 0; f < fn; f++) {
        if (now - fsnap[f].last_ts > 90.0) continue;
        int ia = at_find_node(out, fsnap[f].a);
        int ib = at_find_node(out, fsnap[f].b);
        if (ia < 0 || ib < 0 || ia == ib) continue;
        int ei = at_add_edge(out, ia, ib, 0);
        if (ei >= 0) {
            AtlasEdge *e = &out->edges[ei];
            e->bytes_total += fsnap[f].bytes;
            e->pkts_total  += fsnap[f].pkts;
            e->bps         += fsnap[f].bps;
            e->pps         += fsnap[f].pps;
            e->last_ts      = fsnap[f].last_ts;
            if (fsnap[f].proto[0])
                snprintf(e->dominant_proto, sizeof(e->dominant_proto), "%s", fsnap[f].proto);
            float fresh = (float)(1.0 - fmin(1.0, (now - fsnap[f].last_ts) / 25.0));
            float act = 0.25f + fresh * 0.55f +
                        (e->bps > 10.0f ? fminf(0.3f, log10f(e->bps + 10.0f) / 15.0f) : 0.0f);
            if (act > 1.0f) act = 1.0f;
            if (act > e->activity) e->activity = act;
            out->active_flows++;
        }
    }

    /* 8. WARDEN saldiri baglari (aktif yuksek/kritik alarm ciftleri) */
    for (int a = 0; a < ids_alert_n; a++) {
        if (ids_alerts[a].status == IDS_ALERT_STATUS_FALSEPOS) continue;
        int sr = at_sev_rank(ids_alerts[a].severity);
        if (sr < 3) continue;
        int is = at_find_node(out, ids_alerts[a].src_ip);
        int id = at_find_node(out, ids_alerts[a].dst_ip);
        if (is >= 0 && id >= 0 && is != id) {
            int ei = at_add_edge(out, is, id, 0);
            if (ei >= 0) {
                out->edges[ei].is_attack = 1;
                out->edges[ei].activity = 1.0f;
                snprintf(out->edges[ei].dominant_proto, 16, "ICMP");
            }
        }
    }

    /* Komsu sayilari */
    for (int e = 0; e < out->edge_count; e++) {
        out->nodes[out->edges[e].src].peer_count++;
        out->nodes[out->edges[e].dst].peer_count++;
    }

    /* 9. 3D yerlesim hedeflerini hesapla (ORBIT / TIERS / FORCE) */
    int lan_list[ATLAS_MAX_NODES];
    int lan_n = 0;
    int ext_list[ATLAS_MAX_EXT];
    int ext_n = 0;

    for (int i = 0; i < out->node_count; i++) {
        AtlasNode *nd = &out->nodes[i];
        if (nd->kind == ATLAS_NODE_WAN) {
            nd->tx = 0.0f;
            nd->ty = (layout == ATLAS_LAYOUT_TIERS) ? 6.2f : 5.6f;
            nd->tz = 0.0f;
        } else if (i == out->gw_idx) {
            nd->tx = 0.0f;
            nd->ty = (layout == ATLAS_LAYOUT_TIERS) ? 2.8f : 0.35f;
            nd->tz = 0.0f;
        } else if (nd->kind == ATLAS_NODE_EXTERNAL) {
            if (ext_n < ATLAS_MAX_EXT) ext_list[ext_n++] = i;
        } else {
            lan_list[lan_n++] = i;
        }
    }

    /* Dis hedef uydulari WAN etrafinda yorungede */
    for (int k = 0; k < ext_n; k++) {
        AtlasNode *nd = &out->nodes[ext_list[k]];
        float ang = (float)k * (2.0f * (float)M_PI / (float)(ext_n > 0 ? ext_n : 1)) + 0.35f;
        float rad = (ext_n <= 6) ? 3.8f : 4.8f;
        float wy  = (layout == ATLAS_LAYOUT_TIERS) ? 6.6f : 6.1f;
        nd->tx = cosf(ang) * rad;
        nd->ty = wy + 0.45f * sinf(ang * 2.0f);
        nd->tz = sinf(ang) * rad;
    }

    /* LAN dugum yerlesimi */
    if (layout == ATLAS_LAYOUT_ORBIT || layout == ATLAS_LAYOUT_FORCE) {
        /* Yerel cihaz on-merkez komuta noktasinda, digerleri duzenli halkalarda */
        int others[ATLAS_MAX_NODES];
        int on = 0;
        for (int k = 0; k < lan_n; k++) {
            int ni = lan_list[k];
            if (ni == out->local_idx) {
                out->nodes[ni].tx = 0.0f;
                out->nodes[ni].ty = 0.0f;
                out->nodes[ni].tz = 4.6f;
            } else {
                others[on++] = ni;
            }
        }
        int inner_cap = (on <= 10) ? on : 10;
        for (int k = 0; k < on; k++) {
            AtlasNode *nd = &out->nodes[others[k]];
            int ring = (k < inner_cap) ? 0 : 1;
            int ring_cnt = (ring == 0) ? inner_cap : (on - inner_cap);
            int idx_in_ring = (ring == 0) ? k : (k - inner_cap);
            float base_r = (ring == 0)
                               ? (ring_cnt <= 5 ? 5.8f : 7.0f)
                               : 10.6f;
            /* Yerel dugum z=+4.6'da oldugu icin aciyi simetrik dagit */
            float span = 2.0f * (float)M_PI;
            float offset = (ring == 0) ? -(float)M_PI * 0.5f : -(float)M_PI * 0.5f + 0.28f;
            float ang = offset + ((float)idx_in_ring + 0.5f) * (span / (float)(ring_cnt > 0 ? ring_cnt : 1));
            /* Yerel dugumle (ang ~ +pi/2) cakismayi onle */
            if (ring == 0 && out->local_idx >= 0) {
                float lx = cosf(ang) * base_r;
                float lz = sinf(ang) * base_r;
                if (fabsf(lx) < 1.6f && lz > 3.0f) base_r += 2.2f;
            }
            nd->tx = cosf(ang) * base_r;
            nd->ty = (nd->kind == ATLAS_NODE_CAMERA) ? 0.55f : 0.0f;
            nd->tz = sinf(ang) * base_r;
        }
    } else {
        /* ATLAS_LAYOUT_TIERS: Rol gruplarina gore duzenli mimari dizilim */
        int buckets[4][ATLAS_MAX_NODES];
        int bcnt[4] = {0, 0, 0, 0};
        for (int k = 0; k < lan_n; k++) {
            int ni = lan_list[k];
            AtlasNode *nd = &out->nodes[ni];
            if (ni == out->local_idx) {
                nd->tx = 3.2f;
                nd->ty = 2.6f;
                nd->tz = 1.6f;
                continue;
            }
            int b = 0;
            if (nd->kind == ATLAS_NODE_PC)          b = 0;
            else if (nd->kind == ATLAS_NODE_MOBILE) b = 1;
            else if (nd->kind == ATLAS_NODE_CAMERA) b = 2;
            else                                    b = 3;
            buckets[b][bcnt[b]++] = ni;
        }
        static const float row_z[4] = { -4.6f, -1.2f, 2.2f, 5.6f };
        for (int b = 0; b < 4; b++) {
            int n = bcnt[b];
            for (int j = 0; j < n; j++) {
                AtlasNode *nd = &out->nodes[buckets[b][j]];
                float spacing = 2.65f;
                float start_x = -0.5f * (float)(n - 1) * spacing;
                nd->tx = start_x + (float)j * spacing;
                nd->ty = (b == 2) ? 0.45f : 0.0f;
                nd->tz = row_z[b];
            }
        }
    }

    /* 10. Pozisyon onbellegini yukle + yay/kuvvet fizigi uygula */
    for (int i = 0; i < out->node_count; i++) {
        AtlasNode *nd = &out->nodes[i];
        AtPosCache *pc = at_pos_find_or_add(nd->key, nd->tx, nd->ty, nd->tz);
        if (pc) {
            nd->x = pc->x; nd->y = pc->y; nd->z = pc->z;
            nd->vx = pc->vx; nd->vy = pc->vy; nd->vz = pc->vz;
        } else {
            nd->x = nd->tx; nd->y = nd->ty; nd->z = nd->tz;
        }
    }

    if (layout == ATLAS_LAYOUT_FORCE) {
        /* Kuvvet tabanli gevsetme: itme + kenar cekimi + merkeze hafif yay */
        for (int i = 0; i < out->node_count; i++) {
            AtlasNode *a = &out->nodes[i];
            if (a->kind == ATLAS_NODE_WAN || a->kind == ATLAS_NODE_EXTERNAL || i == out->gw_idx)
                continue;
            float fx = (a->tx - a->x) * 0.45f;
            float fz = (a->tz - a->z) * 0.45f;
            for (int j = 0; j < out->node_count; j++) {
                if (i == j) continue;
                AtlasNode *b = &out->nodes[j];
                if (b->kind == ATLAS_NODE_WAN || b->kind == ATLAS_NODE_EXTERNAL) continue;
                float dx = a->x - b->x;
                float dz = a->z - b->z;
                float d2 = dx * dx + dz * dz + 0.25f;
                if (d2 < 36.0f) {
                    float f = 14.0f / d2;
                    float invd = 1.0f / sqrtf(d2);
                    fx += dx * invd * f;
                    fz += dz * invd * f;
                }
            }
            a->vx = (a->vx + fx * dt) * 0.82f;
            a->vz = (a->vz + fz * dt) * 0.82f;
            a->x += a->vx * dt;
            a->z += a->vz * dt;
            a->y += (a->ty - a->y) * fminf(1.0f, dt * 6.0f);
            float r2 = a->x * a->x + a->z * a->z;
            if (r2 > 14.0f * 14.0f) {
                float sc = 14.0f / sqrtf(r2);
                a->x *= sc;
                a->z *= sc;
            }
        }
        /* WAN, GW ve uydular hedefe yumusak gider */
        for (int i = 0; i < out->node_count; i++) {
            AtlasNode *a = &out->nodes[i];
            if (a->kind == ATLAS_NODE_WAN || a->kind == ATLAS_NODE_EXTERNAL || i == out->gw_idx) {
                float k = fminf(1.0f, dt * 6.5f);
                a->x += (a->tx - a->x) * k;
                a->y += (a->ty - a->y) * k;
                a->z += (a->tz - a->z) * k;
            }
        }
    } else {
        float k = fminf(1.0f, dt * 6.5f);
        for (int i = 0; i < out->node_count; i++) {
            AtlasNode *a = &out->nodes[i];
            a->x += (a->tx - a->x) * k;
            a->y += (a->ty - a->y) * k;
            a->z += (a->tz - a->z) * k;
            a->vx *= 0.7f;
            a->vy *= 0.7f;
            a->vz *= 0.7f;
        }
    }

    for (int i = 0; i < out->node_count; i++) {
        AtlasNode *nd = &out->nodes[i];
        AtPosCache *pc = at_pos_find_or_add(nd->key, nd->x, nd->y, nd->z);
        if (pc) {
            pc->x = nd->x; pc->y = nd->y; pc->z = nd->z;
            pc->vx = nd->vx; pc->vy = nd->vy; pc->vz = nd->vz;
        }
    }

    /* 11. Canli paket nabizlarini guncelle + yenilerini ekle */
    for (int i = 0; i < ATLAS_MAX_PULSES; i++) {
        if (!g_live_pulses[i].active) continue;
        g_live_pulses[i].t += g_live_pulses[i].speed * dt;
        if (g_live_pulses[i].t >= 1.0f ||
            g_live_pulses[i].src >= out->node_count ||
            g_live_pulses[i].dst >= out->node_count) {
            g_live_pulses[i].active = 0;
        }
    }

    for (int q = 0; q < qn; q++) {
        int s = at_find_node(out, qsnap[q].src_key);
        int d = at_find_node(out, qsnap[q].dst_key);
        if (s < 0 || d < 0 || s == d) continue;
        /* Eger LAN -> WAN ise ve Gateway varsa, once Gateway'e veya MITM ise Local'a akis */
        if (d == out->wan_idx && out->gw_idx >= 0 && s != out->gw_idx) {
            int hop = (out->nodes[s].is_mitm_target && out->local_idx >= 0)
                          ? out->local_idx : out->gw_idx;
            d = hop;
        } else if (s == out->wan_idx && out->gw_idx >= 0 && d != out->gw_idx) {
            s = out->gw_idx;
        }
        if (s == d) continue;

        for (int slot = 0; slot < ATLAS_MAX_PULSES; slot++) {
            if (!g_live_pulses[slot].active) {
                g_live_pulses[slot].src = s;
                g_live_pulses[slot].dst = d;
                snprintf(g_live_pulses[slot].proto, 16, "%s", qsnap[q].proto);
                g_live_pulses[slot].t = 0.0f;
                g_live_pulses[slot].speed = 0.85f + qsnap[q].size * 0.65f;
                g_live_pulses[slot].size = qsnap[q].size;
                g_live_pulses[slot].is_threat = qsnap[q].is_threat;
                g_live_pulses[slot].active = 1;
                break;
            }
        }
    }

    /* Saldiri baglarinda ve aktif MITM/GW hattinda nabiz canliligi */
    if (now - g_ambient_ts >= 0.45 && out->edge_count > 0) {
        g_ambient_ts = now;
        for (int e = 0; e < out->edge_count; e++) {
            if (!out->edges[e].is_attack && !out->edges[e].is_mitm) continue;
            for (int slot = 0; slot < ATLAS_MAX_PULSES; slot++) {
                if (!g_live_pulses[slot].active) {
                    g_live_pulses[slot].src = out->edges[e].src;
                    g_live_pulses[slot].dst = out->edges[e].dst;
                    snprintf(g_live_pulses[slot].proto, 16, "%s",
                             out->edges[e].is_attack ? "ICMP" : "UDP");
                    g_live_pulses[slot].t = 0.0f;
                    g_live_pulses[slot].speed = out->edges[e].is_attack ? 1.35f : 0.75f;
                    g_live_pulses[slot].size = out->edges[e].is_attack ? 0.9f : 0.55f;
                    g_live_pulses[slot].is_threat = out->edges[e].is_attack;
                    g_live_pulses[slot].active = 1;
                    break;
                }
            }
        }
    }

    out->pulse_count = 0;
    for (int i = 0; i < ATLAS_MAX_PULSES; i++) {
        if (g_live_pulses[i].active) {
            out->pulses[out->pulse_count++] = g_live_pulses[i];
        }
    }
}

int atlas_get_host_rates(AtlasHostRate *out, int max_count) {
    if (!g_at_inited || !out || max_count <= 0) return 0;
    double now = at_now_sec();
    platform_mutex_lock(&g_at_lock);
    double rdt = now - g_at_last_rate_ts;
    if (rdt >= 0.9) {
        float inv = (float)(1.0 / rdt);
        for (int i = 0; i < g_at_host_n; i++) {
            g_at_hosts[i].bps_out = g_at_hosts[i].bps_out * 0.45f +
                                    ((float)g_at_hosts[i].win_tx_bytes * inv) * 0.55f;
            g_at_hosts[i].bps_in  = g_at_hosts[i].bps_in * 0.45f +
                                    ((float)g_at_hosts[i].win_rx_bytes * inv) * 0.55f;
            g_at_hosts[i].pps     = g_at_hosts[i].pps * 0.45f +
                                    ((float)g_at_hosts[i].win_pkts * inv) * 0.55f;
            g_at_hosts[i].win_tx_bytes = 0;
            g_at_hosts[i].win_rx_bytes = 0;
            g_at_hosts[i].win_pkts = 0;
        }
        g_at_last_rate_ts = now;
    }
    int n = 0;
    for (int i = 0; i < g_at_host_n && n < max_count; i++) {
        if (now - g_at_hosts[i].last_ts > 15.0) continue;
        snprintf(out[n].ip, sizeof(out[n].ip), "%s", g_at_hosts[i].ip);
        out[n].bps_out = g_at_hosts[i].bps_out;
        out[n].bps_in  = g_at_hosts[i].bps_in;
        out[n].pps     = g_at_hosts[i].pps;
        n++;
    }
    platform_mutex_unlock(&g_at_lock);
    return n;
}
