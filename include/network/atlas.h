/*
 * atlas.h — ATLAS Canli 3D Ag Topolojisi & Trafik Graf Motoru
 *
 * Tum Ashwire motorlarindan (arp_scanner, siphon, warden, sonar, arbiter,
 * arbiter_ratelimit, arp_block, sentinel) gercek zamanli verileri birlestirip
 * 3D dugum/baglanti/paket-nabzi grafi uretir.
 */
#ifndef ATLAS_H
#define ATLAS_H

#include "platform.h"
#include "arp_scanner.h"
#include "siphon.h"
#include <stdint.h>

#define ATLAS_MAX_NODES        160
#define ATLAS_MAX_EDGES        512
#define ATLAS_MAX_PULSES       128
#define ATLAS_MAX_EXT          12
#define ATLAS_TOP_DOMAINS      4

typedef enum {
    ATLAS_NODE_WAN = 0,
    ATLAS_NODE_GATEWAY,
    ATLAS_NODE_LOCAL,
    ATLAS_NODE_PC,
    ATLAS_NODE_MOBILE,
    ATLAS_NODE_CAMERA,
    ATLAS_NODE_IOT,
    ATLAS_NODE_EXTERNAL
} AtlasNodeKind;

typedef enum {
    ATLAS_LAYOUT_ORBIT = 0,   /* Yildiz / yorunge 3D */
    ATLAS_LAYOUT_TIERS,       /* Katmanli mimari 3D */
    ATLAS_LAYOUT_FORCE        /* Kuvvet tabanli dinamik 3D */
} AtlasLayoutMode;

typedef struct {
    char          key[128];              /* benzersiz anahtar (IP, "WAN", "EXT:...") */
    char          ip[MAX_IP_LEN];
    char          mac[MAX_MAC_LEN];
    char          vendor[MAX_VENDOR_LEN];
    char          hostname[MAX_HOSTNAME_LEN];
    char          label[64];             /* ekranda gosterilen kisa etiket */
    char          device_type[64];
    AtlasNodeKind kind;

    /* Durum bayraklari */
    int           is_gateway;
    int           is_local;
    int           is_monitored;
    int           is_mitm_target;
    int           is_blocked;            /* ARP kara delik (KES) */
    int           is_rate_limited;
    int           is_camera;

    /* Canli trafik (siphon kancasindan) */
    uint64_t      tx_bytes;
    uint64_t      rx_bytes;
    uint64_t      tx_pkts;
    uint64_t      rx_pkts;
    float         bps_out;               /* anlik bayt/sn cikis */
    float         bps_in;                /* anlik bayt/sn giris */
    float         pps;                   /* anlik paket/sn */
    char          dominant_proto[16];
    double        last_pkt_ts;

    /* WARDEN IDS */
    uint32_t      attack_score;
    uint32_t      victim_score;
    uint32_t      ids_flags;
    int           alert_count;
    int           max_sev;               /* 0=yok, 1=DUSUK, 2=ORTA, 3=YUKSEK, 4=KRITIK */
    char          ids_status[24];

    /* SONAR */
    int           open_ports;
    int           vuln_count;
    int           crit_vulns;
    float         max_cvss;
    int           sonar_scanning;

    /* ARBITER */
    int           arb_rule_count;
    unsigned long arb_hits;
    int           rl_down_kbps;
    int           rl_up_kbps;
    char          top_domains[ATLAS_TOP_DOMAINS][64];
    int           top_domain_count;

    /* SENTINEL */
    int           cam_confidence;
    int           cam_rtsp_port;
    int           cam_has_onvif;

    /* Birlesik risk skoru (0-100) */
    int           risk_score;

    /* 3D yerlesim koordinatlari */
    float         x, y, z;
    float         tx, ty, tz;            /* hedef koordinat (yumusak gecis) */
    float         vx, vy, vz;            /* force layout hizi */
    float         radius;                /* 3D picking yaricapi */
    int           peer_count;
} AtlasNode;

typedef struct {
    int           src;                   /* nodes[] indeksi */
    int           dst;                   /* nodes[] indeksi */
    uint64_t      bytes_total;
    uint64_t      pkts_total;
    float         bps;
    float         pps;
    char          dominant_proto[16];
    float         activity;              /* 0..1 gorsel parlaklik */
    double        last_ts;
    int           is_structural;         /* temel LAN-GW veya GW-WAN bagi */
    int           is_mitm;               /* aktif ARP spoof/MITM hatti */
    int           is_attack;             /* WARDEN tehdit bagi */
    int           is_blocked;            /* ARP veya Arbiter engelli hat */
} AtlasEdge;

typedef struct {
    int           src;                   /* nodes[] indeksi */
    int           dst;                   /* nodes[] indeksi */
    char          proto[16];
    float         t;                     /* 0..1 yay uzerindeki ilerleme */
    float         speed;                 /* ilerleme/sn */
    float         size;                  /* paket boyutuna gore parlaklik/cap */
    int           is_threat;
    int           active;
} AtlasPulse;

typedef struct {
    AtlasNode     nodes[ATLAS_MAX_NODES];
    int           node_count;
    AtlasEdge     edges[ATLAS_MAX_EDGES];
    int           edge_count;
    AtlasPulse    pulses[ATLAS_MAX_PULSES];
    int           pulse_count;

    int           gw_idx;
    int           local_idx;
    int           wan_idx;

    /* Ozet telemetri */
    int           lan_count;
    int           ext_count;
    int           active_flows;
    int           threat_nodes;
    int           blocked_nodes;
    int           mitm_active;
    float         total_bps;
    float         total_pps;
} AtlasGraph;

/* ===== Yasam dongusu ===== */
void atlas_init(void);
void atlas_cleanup(void);
void atlas_reset_traffic(void);

/* ===== Canli paket kancasi (siphon thread'inden cagrilir, thread-safe) ===== */
void atlas_ingest_packet(const PacketRecord *pkt);

/* ===== GUI guncelleme & anlik goruntu ===== */
void atlas_update(const ScanResults *scan,
                  const char mon_ips[][MAX_IP_LEN], int mon_count,
                  int capture_all, const char *capture_ip,
                  int show_external, AtlasLayoutMode layout,
                  float dt, AtlasGraph *out);

/* ===== Canli trafik hizlari (AEGIS trafik esigi tetikleyicisi icin) ===== */
typedef struct {
    char  ip[MAX_IP_LEN];
    float bps_out;
    float bps_in;
    float pps;
} AtlasHostRate;

int atlas_get_host_rates(AtlasHostRate *out, int max_count);

#endif /* ATLAS_H */
