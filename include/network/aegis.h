/*
 * aegis.h — AEGIS Otonom Mudahale & Kural Motoru (Mini SOAR)
 *
 * Ashwire'in tum gozlerini (WARDEN IDS, arp_scanner, SIPHON/ARBITER domain
 * gozlemleri, SONAR CVE/port, SENTINEL kamera kesfi, ATLAS canli trafik)
 * tum elleriyle (ARP KES, ARBITER BLOCKLIST, RATE LIMITER, IZLEME LISTESI,
 * SONAR tarama, adli PCAP kaydi) geri alinabilir ve guvenli kurallarla baglar.
 *
 * Emniyet mekanizmalari:
 *  - 4 calisma modu: KAPALI, GOZLEM (Dry-Run), ONAY BEKLE, TAM OTONOM
 *  - Donanimsal Gateway & Bu Cihaz korumasi + kullanici Beyaz Listesi (IP/MAC)
 *  - Baseline yeni-cihaz tespiti (ilk taramadaki mevcut ag cihazlari tetiklemez)
 *  - Kural bazli soguma suresi (cooldown) + sureli karantina (TTL) otomatik bitis
 *  - Tek tik geri alma + Acil Durum Freni (tum AEGIS mudahalelerini geri sar)
 *  - Disk kaliciligi (~/.config/ashwire/aegis.conf)
 */
#ifndef AEGIS_H
#define AEGIS_H

#include "platform.h"
#include "arp_scanner.h"
#include "siphon.h"
#include <stdint.h>
#include <time.h>

#define AEGIS_MAX_RULES      64
#define AEGIS_MAX_EVENTS     256
#define AEGIS_MAX_SAFELIST   64
#define AEGIS_MAX_BASELINE   256

/* ===== Calisma Modlari ===== */
typedef enum {
    AEGIS_MODE_OFF      = 0,  /* Kapali */
    AEGIS_MODE_DRYRUN   = 1,  /* Gozlem / Dry-Run (varsayilan; sadece simule eder) */
    AEGIS_MODE_APPROVAL = 2,  /* Onay Bekle (yari-otonom onay kuyrugu) */
    AEGIS_MODE_AUTO     = 3   /* Tam Otonom (aninda uygula + geri alinabilir) */
} AegisMode;

/* ===== Tetikleyici Turleri (EGER) ===== */
typedef enum {
    AEGIS_TRG_IDS_ALERT     = 0,  /* WARDEN IDS alarmi (onem + guven + imza) */
    AEGIS_TRG_NEW_DEVICE    = 1,  /* Baseline sonrasi yeni / bilinmeyen MAC */
    AEGIS_TRG_DOMAIN        = 2,  /* ARBITER / SIPHON domain/SNI gozlemi */
    AEGIS_TRG_SONAR_CVE     = 3,  /* SONAR kritik CVE (CVSS) veya riskli port */
    AEGIS_TRG_TRAFFIC_SPIKE = 4,  /* Canli trafik patlamasi (KB/s esigi) */
    AEGIS_TRG_NEW_CAMERA    = 5,  /* SENTINEL yeni IP kamera tespiti */
    AEGIS_TRG_COUNT
} AegisTriggerKind;

/* ===== Aksiyon Bitmaskesi (YAP — coklu zincirlenebilir) ===== */
enum {
    AEGIS_ACT_NOTIFY      = 1u << 0,  /* Sadece uyar / zaman cizelgesine yaz */
    AEGIS_ACT_WATCHLIST   = 1u << 1,  /* Izleme Listesine ekle */
    AEGIS_ACT_ARP_BLOCK   = 1u << 2,  /* ARP KES (karantina) */
    AEGIS_ACT_RATE_LIMIT  = 1u << 3,  /* ARBITER Hiz Limiti (tc/HTB) */
    AEGIS_ACT_ARBITER_BLK = 1u << 4,  /* ARBITER Domain Engelle (DNS+RST) */
    AEGIS_ACT_SONAR_SCAN  = 1u << 5,  /* SONAR Top 100 tarama baslat */
    AEGIS_ACT_PCAP_REC    = 1u << 6   /* Adli PCAP kaydi baslat */
};

/* ===== Olay / Mudahale Durumu ===== */
typedef enum {
    AEGIS_EV_PENDING      = 0,  /* Onay kuyrugunda bekliyor */
    AEGIS_EV_SIMULATED    = 1,  /* Dry-run simule edildi */
    AEGIS_EV_ACTIVE       = 2,  /* Uygulandi ve aktif (GERI AL mevcut) */
    AEGIS_EV_REVERTED     = 3,  /* Kullanici geri aldi */
    AEGIS_EV_EXPIRED      = 4,  /* TTL doldu, otomatik geri alindi */
    AEGIS_EV_REJECTED     = 5,  /* Onay kuyrugunda reddedildi */
    AEGIS_EV_BLOCKED_SAFE = 6,  /* Beyaz liste / GW / yerel koruma engelledi */
    AEGIS_EV_FAILED       = 7   /* Uygulama hatasi (orn. root yok) */
} AegisEventStatus;

/* ===== Playbook Kurali ===== */
typedef struct {
    int              id;
    char             name[64];
    int              enabled;
    AegisTriggerKind trigger;
    int              min_sev;          /* 1=DUSUK, 2=ORTA, 3=YUKSEK, 4=KRITIK */
    int              min_conf;         /* 0..100 */
    float            threshold_val;    /* CVSS esigi veya KB/s esigi */
    char             pattern[128];     /* imza / domain / port listesi / vendor (virgullu) */
    unsigned         actions;          /* AEGIS_ACT_* bitmask */
    int              rl_down_kbps;     /* Hiz limiti indirme (kbps) */
    int              rl_up_kbps;       /* Hiz limiti yukleme (kbps) */
    int              ttl_sec;          /* 0 = suresiz, >0 = otomatik kaldirma suresi */
    int              cooldown_sec;     /* ayni (kural, hedef) icin soguma suresi */
    uint32_t         trigger_count;
    double           last_triggered;
} AegisRule;

/* ===== Aksiyon / Onay Olayi ===== */
typedef struct {
    int              id;
    time_t           created_ts;
    time_t           expires_ts;       /* 0 = suresiz */
    AegisEventStatus status;
    int              rule_id;
    char             rule_name[64];
    AegisTriggerKind trigger;
    unsigned         actions;          /* istenen aksiyonlar */
    unsigned         applied_actions;  /* gercekten uygulanan aksiyonlar */
    char             target_ip[MAX_IP_LEN];
    char             target_mac[MAX_MAC_LEN];
    char             domain[MAX_DOMAIN_LEN];
    char             pcap_path[192];
    char             detail[192];
    char             outcome[128];
    int              rl_down_kbps;
    int              rl_up_kbps;
    int              watchlist_added;  /* geri alirken listeden cikarilacak mi */
} AegisEvent;

/* ===== Beyaz Liste Kaydi ===== */
typedef struct {
    char             value[64];        /* IP veya MAC */
    char             note[64];
} AegisSafeEntry;

/* ===== Ozet Istatistik ===== */
typedef struct {
    AegisMode        mode;
    int              rule_count;
    int              enabled_rules;
    int              pending_count;
    int              active_count;
    int              total_events;
    int              safelist_count;
    int              baseline_ready;
    int              baseline_count;
    uint64_t         total_triggers;
    uint64_t         total_auto_applied;
    uint64_t         total_reverted;
    uint64_t         total_expired;
    char             config_path[256];
} AegisStats;

/* ===== GUI Izleme Listesi Geri Cagirimlari =====
 * aegis.c core/network katmaninda yasadigi icin GUI'deki g_mon_ips listesine
 * bu hafif callback'ler uzerinden senkron baglanir. */
typedef int (*AegisWatchlistFn)(const char *ip, int add); /* add=1 ekle, 0 cikar; 1=degisti */
typedef int (*AegisWatchlistHasFn)(const char *ip);

/* ===== Yasam Dongusu ===== */
void aegis_init(void);
void aegis_cleanup(void);
void aegis_set_watchlist_hooks(AegisWatchlistHasFn has_fn, AegisWatchlistFn set_fn);

/* ===== Calisma Modu & Kalicilik ===== */
void      aegis_set_mode(AegisMode mode);
AegisMode aegis_get_mode(void);
int       aegis_save_config(void);
int       aegis_load_config(void);
void      aegis_reset_default_rules(void);

/* ===== Kural Yonetimi ===== */
int  aegis_get_rules(AegisRule *out, int max_count);
int  aegis_upsert_rule(const AegisRule *rule);   /* id==0 -> yeni ekle, id>0 -> guncelle */
int  aegis_delete_rule(int rule_id);
int  aegis_toggle_rule(int rule_id);

/* ===== Beyaz Liste & Baseline ===== */
int  aegis_get_safelist(AegisSafeEntry *out, int max_count);
int  aegis_safelist_add(const char *ip_or_mac, const char *note);
int  aegis_safelist_remove(int index);
int  aegis_is_protected(const char *ip, const char *mac,
                        const char *gw_ip, const char *local_ip);
void aegis_refresh_baseline(const ScanResults *scan);
int  aegis_get_baseline_macs(char out[][MAX_MAC_LEN], int max_count);

/* ===== Periyodik Degerlendirme & TTL Motoru ===== */
void aegis_tick(const ScanResults *scan);

/* ===== Olay / Onay Kuyrugu & Geri Alma ===== */
int  aegis_get_events(AegisEvent *out, int max_count);  /* en yeni ustte */
int  aegis_approve_event(int event_id);
int  aegis_reject_event(int event_id);
int  aegis_approve_all_pending(void);
int  aegis_reject_all_pending(void);
int  aegis_revert_event(int event_id);
int  aegis_revert_all_active(void);                     /* Acil Durum Freni */
void aegis_clear_history(void);                         /* aktif/bekleyenleri korur */
void aegis_get_stats(AegisStats *out);

/* Manuel test tetiklemesi (secili kurali dry-run simule eder) */
int  aegis_test_rule_dryrun(int rule_id, const char *sample_ip);

/* Yardimci isimlendiriciler */
const char *aegis_mode_name(AegisMode m);
const char *aegis_trigger_name(AegisTriggerKind t);
const char *aegis_status_name(AegisEventStatus s);

#endif /* AEGIS_H */
