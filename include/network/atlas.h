/*
 * atlas.h — ATLAS Canli 3D Ag Topolojisi & Trafik Graf Motoru
 *
 * Tum Ashwire motorlarindan (arp_scanner, siphon, warden, sonar, arbiter,
 * arbiter_ratelimit, arp_block, aegis) gercek zamanli verileri birlestirip
 * zenginlestirilmis 3D dugum/baglanti/paket-nabzi grafi uretir.
 *
 * Dis hedef zenginlestirme katmani:
 *  1. Pasif DNS Response A-kaydi + TLS SNI + HTTP Host + QUIC SNI + Arbiter eslestirme
 *  2. Dahili cevrimdisi bulut/CDN/organizasyon + servis/port siniflandirici
 *  3. Arka planda engellemesiz Reverse DNS (PTR) cozumleyici
 *  4. Kullanici istegiyle calisan asenkron GeoIP / ASN sorgulayici
 */
#ifndef ATLAS_H
#define ATLAS_H

#include "platform.h"
#include "arp_scanner.h"
#include "siphon.h"
#include <stdint.h>
#include <time.h>

#define ATLAS_MAX_NODES        160
#define ATLAS_MAX_EDGES        512
#define ATLAS_MAX_PULSES       128
#define ATLAS_MAX_EXT          14
#define ATLAS_TOP_DOMAINS      5
#define ATLAS_TOP_PORTS        6
#define ATLAS_TOP_ALERTS       3
#define ATLAS_EXT_PEERS        6

typedef enum {
    ATLAS_NODE_WAN = 0,
    ATLAS_NODE_GATEWAY,
    ATLAS_NODE_LOCAL,
    ATLAS_NODE_PC,
    ATLAS_NODE_SERVER,
    ATLAS_NODE_MOBILE,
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
    char          label[64];             /* 3D haritada gosterilen okunakli ad */
    char          device_type[64];
    AtlasNodeKind kind;
    time_t        discovered_at;
    time_t        last_seen;

    /* Durum bayraklari */
    int           is_gateway;
    int           is_local;
    int           is_monitored;
    int           is_mitm_target;
    int           is_blocked;            /* ARP kara delik (KES) veya ARBITER blok */
    int           is_rate_limited;

    /* Dis hedef kimlik & zenginlestirme */
    char          resolved_domain[96];   /* pasif DNS/SNI/HTTP/QUIC'ten cozumlenen alan adi */
    char          ptr_host[96];          /* arka plan rDNS (PTR) sonucu */
    char          org_name[48];          /* Google, Cloudflare, Meta, Microsoft, AWS, ... */
    char          service_hint[32];      /* HTTPS/QUIC, DNS, SSH, ... */
    int           dst_ports[4];
    int           dst_port_count;
    char          ext_lan_peers[ATLAS_EXT_PEERS][MAX_IP_LEN];
    int           ext_lan_peer_count;

    /* Istege bagli GeoIP / ASN sonucu */
    int           geo_state;             /* 0=yok, 1=sorgulaniyor, 2=hazir, -1=hata */
    char          geo_country[40];
    char          geo_city[40];
    char          geo_isp[64];
    char          geo_asn[64];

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
    char          top_alerts[ATLAS_TOP_ALERTS][56];
    int           top_alert_count;

    /* SONAR */
    int           open_ports;
    int           vuln_count;
    int           crit_vulns;
    float         max_cvss;
    int           sonar_scanning;
    char          os_guess[48];
    char          open_port_list[ATLAS_TOP_PORTS][24];
    int           open_port_list_n;

    /* ARBITER */
    int           arb_rule_count;
    unsigned long arb_hits;
    int           rl_down_kbps;
    int           rl_up_kbps;
    char          top_domains[ATLAS_TOP_DOMAINS][64];
    int           top_domain_count;

    /* AEGIS SOAR */
    int           aegis_protected;       /* Beyaz liste / GW / yerel koruma */
    int           aegis_active_count;    /* Bu cihazdaki aktif AEGIS mudahalesi */
    int           aegis_pending_count;   /* Onay bekleyen AEGIS aksiyonu */
    int           aegis_ttl_rem_sec;     /* En yakin aktif TTL geri sayimi (sn) */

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
    unsigned long arb_total_hits;
} AtlasGraph;

/* ===== Yasam dongusu ===== */
void atlas_init(void);
void atlas_cleanup(void);
void atlas_reset_traffic(void);

/* ===== Canli paket & pasif DNS kancalari (siphon thread'inden, thread-safe) ===== */
void atlas_ingest_packet(const PacketRecord *pkt);
void atlas_note_dns_answer(const char *domain, const char *ipv4);

/* ===== Istege bagli dis IP GeoIP / ASN sorgusu (asenkron arka plan) ===== */
void atlas_request_geoip(const char *ip);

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
