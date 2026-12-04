/*
 * dossier.h — DOSSIER Cihaz 360 Derece Risk Profili & Tek Tik Rapor Motoru
 *
 * Tum Ashwire motorlarinin (arp_scanner, WARDEN IDS + Incident, SONAR + CVE,
 * ARBITER + Rate Limiter, AEGIS SOAR, ATLAS canli trafik, ARP KES) verilerini
 * cihaz basina ve ag genelinde tek bir 360° profilde birlestirir:
 *  - Seffaf 0-100 Risk Skoru & 4-katmanli bilesen kirilimi (WARDEN/SONAR/ARBITER/AEGIS)
 *  - Birlesik kronolojik olay zaman cizelgesi
 *  - Otomatik sikilastirma ve duzeltme onerileri
 *  - Cihaz bazli kalici analist notlari ve etiketleri (~/.config/ashwire/dossier_notes.conf)
 *  - Tek tikla kendi icinde tam HTML (PDF yazdirmaya hazir SVG grafikli),
 *    Markdown (.md) ve yapisal JSON (.json) rapor disari aktarimi (Tum Ag veya Tekil Cihaz)
 */
#ifndef DOSSIER_H
#define DOSSIER_H

#include "platform.h"
#include "arp_scanner.h"
#include "warden.h"
#include "sonar.h"
#include "arbiter.h"
#include "aegis.h"
#include <stdint.h>
#include <time.h>

#define DOSSIER_MAX_HOSTS        128
#define DOSSIER_HOST_PORTS       24
#define DOSSIER_HOST_CVES        16
#define DOSSIER_HOST_ALERTS      24
#define DOSSIER_HOST_INCIDENTS   8
#define DOSSIER_HOST_DOMAINS     20
#define DOSSIER_HOST_AEGIS       12
#define DOSSIER_MAX_TIMELINE     512
#define DOSSIER_MAX_RECS         128
#define DOSSIER_MAX_NOTES        256

/* ===== Risk Seviyesi ===== */
typedef enum {
    DOSSIER_RISK_CLEAN    = 0,  /* 0-14  */
    DOSSIER_RISK_LOW      = 1,  /* 15-34 */
    DOSSIER_RISK_MEDIUM   = 2,  /* 35-59 */
    DOSSIER_RISK_HIGH     = 3,  /* 60-79 */
    DOSSIER_RISK_CRITICAL = 4   /* 80-100 */
} DossierRiskGrade;

/* ===== Zaman Cizelgesi Kaynagi ===== */
typedef enum {
    DOSSIER_SRC_INVENTORY = 0,
    DOSSIER_SRC_WARDEN    = 1,
    DOSSIER_SRC_SONAR     = 2,
    DOSSIER_SRC_ARBITER   = 3,
    DOSSIER_SRC_AEGIS     = 4
} DossierSourceKind;

/* ===== Disa Aktarma Formati & Kapsami ===== */
typedef enum {
    DOSSIER_FMT_HTML     = 0,
    DOSSIER_FMT_MARKDOWN = 1,
    DOSSIER_FMT_JSON     = 2
} DossierExportFormat;

typedef enum {
    DOSSIER_SCOPE_NETWORK = 0,  /* Tum ag denetim raporu */
    DOSSIER_SCOPE_HOST    = 1   /* Yalnizca secili cihaz 360 dosyasi */
} DossierExportScope;

/* ===== Alt Kayitlar ===== */
typedef struct {
    int        port;
    PortStatus status;
    int        is_ssl;
    char       service[24];
    char       product[48];
    char       version[32];
    char       info[96];
} DossierPort;

typedef struct {
    int   port;
    char  cve_id[24];
    char  severity[12];
    float cvss;
    char  description[192];
    char  recommendation[192];
    char  affected_range[48];
} DossierCve;

typedef struct {
    char     sig_name[64];
    char     other_ip[46];
    int      is_attacker;      /* 1 = bu cihaz kaynak, 0 = bu cihaz hedef */
    uint16_t dst_port;
    char     severity[16];
    int      sev_rank;         /* 1..4 */
    uint8_t  confidence;
    int      status;           /* IDS_ALERT_STATUS_* */
    char     timestamp[32];
    time_t   ts_epoch;
    char     description[128];
    char     note[128];
} DossierAlert;

typedef struct {
    char     attacker_ip[46];
    char     victim_ip[46];
    uint32_t alert_count;
    uint32_t flags;
    int      killchain;        /* 1=Kesif, 2=Sizma, 3=C2/Etki */
    char     worst_severity[16];
    double   max_score;
    char     last_sig[64];
    time_t   first_seen;
    time_t   last_seen;
} DossierIncident;

typedef struct {
    char          domain[96];
    unsigned long count;
    int           blocked;
    unsigned char kind;        /* DOMAIN_KIND_* */
    time_t        last_ts;
} DossierDomain;

typedef struct {
    int              id;
    time_t           created_ts;
    time_t           expires_ts;
    AegisEventStatus status;
    char             rule_name[64];
    AegisTriggerKind trigger;
    unsigned         actions;
    unsigned         applied_actions;
    char             domain[96];
    char             detail[160];
    char             outcome[96];
    char             pcap_path[160];
} DossierAegisEv;

/* ===== Cihaz 360 Profili ===== */
typedef struct {
    /* Kimlik & Envanter */
    char   ip[MAX_IP_LEN];
    char   mac[MAX_MAC_LEN];
    char   vendor[MAX_VENDOR_LEN];
    char   hostname[MAX_HOSTNAME_LEN];
    char   device_type[64];
    char   os_guess[64];
    int    os_confidence;
    time_t discovered_at;
    time_t last_seen;

    /* Durum bayraklari */
    int    is_gateway;
    int    is_local;
    int    is_monitored;
    int    is_mitm_target;
    int    is_arp_blocked;
    int    is_rate_limited;
    int    aegis_protected;

    /* Canli trafik (ATLAS) */
    float  bps_in;
    float  bps_out;
    float  pps;

    /* Seffaf 0-100 Risk Kirilimi */
    int              risk_warden;   /* 0-40 */
    int              risk_sonar;    /* 0-35 */
    int              risk_arbiter;  /* 0-15 */
    int              risk_aegis;    /* 0-10 */
    int              risk_total;    /* 0-100 */
    DossierRiskGrade risk_grade;
    char             risk_reasons[160];

    /* WARDEN IDS */
    uint32_t        attack_score;
    uint32_t        victim_score;
    uint32_t        ids_flags;
    char            ids_status[24];
    int             alert_total;
    int             alert_crit;
    int             alert_high;
    int             alert_med;
    int             alert_low;
    int             alert_fp;
    DossierAlert    alerts[DOSSIER_HOST_ALERTS];
    int             alert_count;
    DossierIncident incidents[DOSSIER_HOST_INCIDENTS];
    int             incident_count;

    /* SONAR Port & CVE */
    int             sonar_scanned;
    int             sonar_scanning;
    int             open_ports_total;
    int             filtered_ports_total;
    int             vuln_total;
    int             vuln_crit;
    int             vuln_high;
    int             vuln_med;
    int             vuln_low;
    float           max_cvss;
    DossierPort     ports[DOSSIER_HOST_PORTS];
    int             port_count;
    DossierCve      cves[DOSSIER_HOST_CVES];
    int             cve_count;

    /* ARBITER Politika & Domainler */
    int             arb_rule_count;
    unsigned long   arb_hits;
    int             rl_down_kbps;
    int             rl_up_kbps;
    int             domain_total;
    int             domain_blocked;
    DossierDomain   domains[DOSSIER_HOST_DOMAINS];
    int             domain_count;

    /* AEGIS Otonom Mudahale */
    int             aegis_active_count;
    int             aegis_pending_count;
    int             aegis_ttl_rem_sec;
    DossierAegisEv  aegis_events[DOSSIER_HOST_AEGIS];
    int             aegis_event_count;

    /* Kalici Analist Notu & Etiketi */
    char            analyst_tag[40];
    char            analyst_note[256];
} DossierHost;

/* ===== Birlesik Zaman Cizelgesi Olayi ===== */
typedef struct {
    time_t            ts;
    char              time_str[24];
    DossierSourceKind source;
    int               severity;     /* 0=Bilgi, 1=Dusuk, 2=Orta, 3=Yuksek, 4=Kritik */
    char              host_ip[MAX_IP_LEN];
    char              title[80];
    char              detail[192];
} DossierTimelineEvent;

/* ===== Otomatik Sikilastirma & Duzeltme Onerisi ===== */
typedef struct {
    int  priority;                  /* 4=Kritik, 3=Yuksek, 2=Orta, 1=Dusuk */
    char category[24];              /* SONAR / WARDEN / ARBITER / AEGIS / ENVANTER */
    char host_ip[MAX_IP_LEN];       /* "*" = tum ag */
    char title[96];
    char action[256];
} DossierRec;

/* ===== Kalici Analist Notu Kaydi ===== */
typedef struct {
    char key[64];                   /* MAC (oncelikli) veya IP */
    char tag[40];
    char note[256];
} DossierNoteEntry;

/* ===== Tam Ag + Cihaz 360 Anlik Goruntusu (heap uzerinde ayrilir) ===== */
typedef struct {
    time_t generated_at;
    char   network_range[32];
    char   local_iface[MAX_IFACE_LEN];
    char   gateway_ip[MAX_IP_LEN];
    char   gateway_mac[MAX_MAC_LEN];
    char   local_ip[MAX_IP_LEN];
    char   local_mac[MAX_MAC_LEN];
    int    mitm_active;
    int    mon_count;

    /* Ag durusu ozeti */
    int    host_count;
    int    risk_avg;
    int    risk_max;
    char   posture_letter[4];       /* "A", "B", "C", "D", "F" */
    int    cnt_critical;
    int    cnt_high;
    int    cnt_medium;
    int    cnt_low;
    int    cnt_clean;
    int    total_open_ports;
    int    total_vulns;
    int    total_crit_vulns;
    int    total_alerts;
    int    total_incidents;
    int    total_arb_rules;
    unsigned long total_arb_hits;
    int    total_arp_blocked;
    int    total_aegis_active;
    int    total_aegis_pending;
    AegisMode aegis_mode;

    DossierHost          hosts[DOSSIER_MAX_HOSTS];
    DossierTimelineEvent timeline[DOSSIER_MAX_TIMELINE];
    int                  timeline_count;
    DossierRec           recs[DOSSIER_MAX_RECS];
    int                  rec_count;
} DossierSnapshot;

/* ===== Rapor Disa Aktarma Secenekleri ===== */
typedef struct {
    DossierExportFormat format;
    DossierExportScope  scope;
    char target_ip[MAX_IP_LEN];     /* scope==HOST icin hedef IP */
    char title[128];
    char analyst[64];
    char exec_summary[512];         /* bossa otomatik yonetici ozeti uretilir */
    char output_dir[256];           /* bossa ~/ashwire_reports */
    int  inc_inventory;
    int  inc_warden;
    int  inc_sonar;
    int  inc_arbiter;
    int  inc_aegis;
    int  inc_timeline;
    int  inc_recommendations;
    int  inc_notes;
} DossierExportOpts;

/* ===== Yasam Dongusu & Kalici Analist Notlari ===== */
void dossier_init(void);
void dossier_cleanup(void);

int  dossier_set_note(const char *key, const char *tag, const char *note);
int  dossier_get_note(const char *mac, const char *ip,
                      char *tag_out, size_t tag_sz,
                      char *note_out, size_t note_sz);
void dossier_default_report_dir(char *out, size_t sz);
void dossier_default_export_opts(DossierExportOpts *opts);

/* ===== Anlik Goruntu Olusturma (heap) ===== */
DossierSnapshot *dossier_alloc_snapshot(void);
void             dossier_free_snapshot(DossierSnapshot *snap);
void             dossier_build_snapshot(const ScanResults *scan,
                                        const char mon_ips[][MAX_IP_LEN], int mon_count,
                                        int capture_all, const char *capture_ip,
                                        DossierSnapshot *out);

/* ===== Rapor Disa Aktarma =====
 * Basarida 0 dondurur ve olusturulan dosyanin tam yolunu out_path'e yazar.
 * Hatada -1 dondurur ve err_out'a Turkce hata aciklamasi yazar. */
int dossier_export_report(const DossierSnapshot *snap,
                          const DossierExportOpts *opts,
                          char *out_path, size_t out_path_sz,
                          char *err_out, size_t err_sz);

/* Olusturulan HTML/rapor dosyasini kullanicinin varsayilan tarayicisinda acar (non-blocking) */
int dossier_open_in_browser(const char *path);

/* Yardimci isimlendiriciler */
const char *dossier_risk_label(DossierRiskGrade g);
const char *dossier_source_label(DossierSourceKind s);
const char *dossier_sev_label(int sev);
const char *dossier_killchain_label(int kc);

#endif /* DOSSIER_H */
