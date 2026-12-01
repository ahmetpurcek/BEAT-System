/*
 * decider.h — "Decider" motoru (per-IP per-site engelleme).
 *
 * Bir cihazin (IP) hangi alan adlarina gittigini YAPISAL olarak izler
 * (DNS/SNI/HTTP/QUIC; network_monitor dissector'i doldurur) ve secilen
 * (IP, alan adi) ciftleri icin trafigi bloklar:
 *
 *   - SINKHOLE : DNS sorgusuna sahte yanit (0.0.0.0) -> istemci cozemez
 *   - RST      : TCP RST enjekte et -> mevcut/olusan baglanti duser
 *   - BOTH     : ikisi birlikte
 *
 * QUIC (UDP/443) icin DNS ve RST ise yaramaz; istemciyi TCP/TLS'e zorlamak
 * uzere ICMP "port unreachable" enjekte edilir (best-effort).
 *
 * Uygulama, ARP spoof ile MITM konumundayken kurban istemciden/sunucudan
 * gecen kareleri sahtelemek icin raw_inject (AF_PACKET / pcap) kullanir.
 * Test sirasinda gercek kare GONDERILMEZ: raw_inject sink kancasi ile
 * yalnizca kurulan kare dogrulanir.
 */
#ifndef DECIDER_H
#define DECIDER_H

#include "network_monitor.h"
#include "decider_ratelimit.h"

#include <time.h>

#define DEC_MAX_RULES 1024
#define DEC_DOMAIN_LEN MAX_DOMAIN_LEN
#define DEC_IP_LEN     MAX_IP_LEN
#define DEC_OBS_MAX    2048

/* (IP, alan adi) cifti basina saklanan tekil olay sayisi. Sayaç (count) bu
 * degerden buyuk olabilir; yalnizca son CAP olay tutulur, eskiler ring
 * buffer tarafindan sessizce uzerine yazilir. */
#define DECIDER_OBS_EVENT_CAP 64

/* Uygulama modu (kural bazli) */
enum {
    DEC_MODE_SINKHOLE = 1,   /* yalnizca DNS sinkhole */
    DEC_MODE_RST      = 2,   /* yalnizca TCP RST (+QUIC ICMP) */
    DEC_MODE_BOTH     = 3    /* ikisi birlikte */
};

typedef struct {
    char ip[DEC_IP_LEN];        /* hedef cihaz IP ("*" = tum cihazlar) */
    char domain[DEC_DOMAIN_LEN];/* "facebook.com","*.youtube.com","*youtube.com","*youtube*","*" */
    int  mode;                 /* DEC_MODE_* */
    int  enabled;
    unsigned long hits;
    double last_hit;
} DeciderRule;

/* Bir gozlemin geldigi yol: hangi dissector alan adini buldu. */
typedef enum {
    DECIDER_OBS_METHOD_DNS = 0,  /* DNS sorgu adi (udp/tcp 53) */
    DECIDER_OBS_METHOD_SNI,      /* TLS ClientHello SNI / HTTP Host */
    DECIDER_OBS_METHOD_QUIC      /* QUIC Initial icindeki SNI (udp/443) */
} DeciderObsMethod;

/* Tek bir olay kaydi (ring buffer elemani). */
typedef struct {
    time_t           ts;                        /* olayin duvar saati zamani */
    char             resolved_ip[MAX_IP_LEN];   /* olayin hedef IP'si (pkt->dst_ip) */
    DeciderObsMethod method;
} DeciderObsEvent;

/* Per-IP site gozlemi (GUI'de "hangi IP hangi siteye girdi" listesi) */
typedef struct {
    char ip[DEC_IP_LEN];
    char domain[DEC_DOMAIN_LEN];
    unsigned char kind;        /* DOMAIN_KIND_* */
    unsigned long count;
    double last_seen;
    int  blocked;              /* su an aktif kural eşleşiyor mu */

    /* Son olaylar (ring buffer). event_head = sonraki yazma pozisyonu,
     * event_count = dolu slot sayisi. count > event_count olabilir. */
    DeciderObsEvent events[DECIDER_OBS_EVENT_CAP];
    int             event_head;
    int             event_count;
} DeciderObs;

typedef struct {
    int    enabled;            /* global ac/kapa */
    int    raw_ready;          /* ham enjeksiyon hazir mi */
    int    scope_count;        /* izleme kapsami (0 = tum ag) */
    unsigned long sinkholed;   /* gonderilen sahte DNS yaniti */
    unsigned long rst_sent;    /* gonderilen TCP RST */
    unsigned long icmp_sent;   /* gonderilen ICMP unreachable */
    unsigned long observed;    /* islenen alan adi gozlemi */
    unsigned long sent_total;  /* toplam enjekte edilen kare */
    /* --- Cekirdek (iptables) deterministik katman --- */
    int    fw_ready;           /* BEAT_SB zinciri + atlamalar aktif mi */
    unsigned long fw_ip_rules; /* aktif IP DROP kurali sayisi */
    unsigned long fw_dns_rules;/* aktif DNS string DROP kurali sayisi */
    unsigned long fw_events;   /* kac kez cekirdek kurali kuruldu */
} DeciderStats;

/* ---- Yasam dongusu ---- */
void decider_init(void);
void decider_cleanup(void);

/* ---- Ag baglami (network_monitor tarafindan beslenir) ---- */
void decider_set_iface(const char *iface);      /* ham soketi bu arayuzde acar */
void decider_set_own_mac(const unsigned char mac[6]);
void decider_set_own_ip(const char *ip);
void decider_set_gateway_mac(const unsigned char mac[6]);
int  decider_raw_ready(void);

/* ---- Global kontrol ---- */
void decider_set_enabled(int on);
int  decider_is_enabled(void);

/* Sinkhole yanit IP'si (varsayilan "0.0.0.0") */
void decider_set_sinkhole_ip(const char *ip);
const char *decider_get_sinkhole_ip(void);

/* ---- Izleme kapsami (izleme listesi kopyasi; bos = tum ag) ---- */
void decider_set_scope(const char *ips[], int n);
void decider_clear_scope(void);
int  decider_scope_contains(const char *ip);

/* ---- Kural yonetimi ---- */
int  decider_add_rule(const char *ip, const char *domain, int mode);
int  decider_remove_rule(int index);
void decider_clear_rules(void);
int  decider_rule_count(void);
int  decider_get_rule(int index, DeciderRule *out);
int  decider_find_rule(const char *ip, const char *domain);

/* ---- Eslesme (kural bul; out'a kopyalar) ---- */
int  decider_match(const char *ip, const char *domain, DeciderRule *out);

/* ---- Gozlem + uygulama (network_monitor her yabanci karede cagirir) ---- */
void decider_observe(const PacketRecord *pkt);

/* ---- GUI gozlem listesi ---- */
int  decider_observations(DeciderObs *out, int max);
void decider_clear_observations(void);

/* Tek bir (ip, domain) ciftinin saklanan olaylarini EN YENIDEN EN ESKIYE
 * kopyalar. out'a en fazla max_out kayit yazilir.
 *   returned   : events[] icinde sakli toplam olay sayisi (<= CAP). out'a
 *                kopyalanan sayi degil, SAKLANAN sayidir; cagiran taraf
 *                gorunen limiti bununla karsilastirir.
 *   total_hits : o ciftin toplam eslesme sayaci (x72 gibi).
 * Cift bulunamazsa 0, bulunursa 1 dondurur (iki out alani da 0'lanir).
 * Not: decider_observations() events[] dizisini KOPYALAMAZ (ozet alanlar). */
int  decider_obs_events(const char *ip, const char *domain,
                        DeciderObsEvent *out, int max_out,
                        int *returned, int *total_hits);
/* Bir gozlemi (IP+alan adi) dogrudan kurala cevir; mod default BOTH. */
int  decider_block_observed(const char *ip, const char *domain, int mode);
/* Bir gozlemin engelini kaldir: (ip, domain) ile ESLEMEN tum kurallari
 * (wildcard dahil) siler, cekirdek girdilerini temizler, gozlem bayraklarini
 * tazeler. Kaldirilan kural sayisini dondurur. */
int  decider_unblock_observed(const char *ip, const char *domain);

/* ---- Istatistik ---- */
void decider_get_stats(DeciderStats *s);

/* ---- Cekirdek (iptables) deterministik bloklama katmani ----------------
 * Reaktif enjeksiyonun forward ile yarisa girmesini (race) ortadan
 * kaldirmak icin, eslesen (kurban, hedef) icin cekirdek seviyesinde DROP
 * kurallari kurulur. Boylece gercek DNS yaniti / TLS akisi asla gecmez.
 */
int  decider_fw_init(void);           /* BEAT_SB zinciri + atlamalar */
void decider_fw_cleanup(void);        /* atlamalari ve zinciri kaldir */
int  decider_fw_block_ip(const char *victim, const char *ip,
                            const char *owner_ip, const char *owner_domain);
int  decider_fw_block_dns(const char *victim, const char *domain,
                             const char *owner_ip, const char *owner_domain);
/* Kural eklendigi anda: alan adini kendimiz cozumle + IP/DNS DROP kur. */
void decider_fw_prime(const char *owner_ip, const char *domain);
void decider_fw_unblock_domain(const char *owner_ip, const char *owner_domain);
void decider_fw_clear(void);
int  decider_fw_active(void);

/* ---- Test kancasi: gercek ag yerine sink'e yonlendir ---- */
#include "raw_inject.h"
void decider_set_test_sink(RawInjectSink fn, void *ud);
void decider_set_test_iface_ok(int ok);   /* ham soket yokmus gibi davran */

#endif /* DECIDER_H */
