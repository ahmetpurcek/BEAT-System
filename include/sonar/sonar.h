/*
 * sonar.h — SONAR Stealth Advanced Port Scanner
 *
 * Çoklu hedef, nmap benzeri timing template (T0-T5), gerçek paket/saniye
 * pacing, decoy/MAC spoof/fragmentasyon ve tüm scan type'ların gerçek
 * implementasyonlarını tanımlar.
 */
#ifndef SONAR_H
#define SONAR_H

#include "platform.h"
#include <stddef.h>
#include <stdint.h>

/* ========== Sabitler ========== */
#define PS_MAX_PORTS          4096      /* PortSpec LIST içindeki azami port sayısı */
#define PS_MAX_SCAN_PORTS    65535      /* range/top çözümlemesinde azami port */
#define PS_MAX_RESULTS       1024      /* hedef başına azami saklanan sonuç */
#define PS_MAX_TARGETS        256      /* oturum başına azami hedef */
#define PS_MAX_DECOYS          16      /* azami decoy kaynak IP */
#define PS_TIMEOUT_BASE      3000      /* taban timeout (ms), template çarpanı uygulanır */
#define PS_MAX_BANNER         512
#define PS_MAX_PORT_VULNS      16      /* port başına azami eşleşen CVE */
#define PS_THREAD_BUDGET       32      /* tüm hedefler toplamında azami worker thread */
#define PS_TOP_PORTS_COUNT    100
#define PS_TIMING_LEVELS        6      /* T0..T5 */

/* Sonuç meta verisinde raporlanan degradasyon bitleri */
#define PS_DEGRADE_CONNECT   0x01      /* raw socket yok -> TCP connect'e düşüldü */
#define PS_DEGRADE_MAC       0x02      /* MAC spoof / L2 gönderim uygulanamadı */
#define PS_DEGRADE_DECOY     0x04      /* decoy paketleri gönderilemedi */
#define PS_DEGRADE_RAW       0x08      /* raw/ICMP socket yok, tarama kısıtlı */

/* ========== Stealth Parametreleri ========== */
/*
 * -1 ile bırakılan alanlar seçilen timing template'inden gelir.
 * 0 değeri (rate alanlarında) "sınırsız" anlamındadır.
 */
typedef struct {
    int  min_delay_ms;          /* probe'lar arası taban gecikme; -1 = template */
    int  max_delay_ms;          /* gecikme üst sınırı; -1 = template */
    int  jitter_percent;        /* gecikmeye eklenecek rastgele sapma %; -1 = template */
    int  max_retransmits;       /* yanıtsız probe için tekrar sayısı; -1 = template */
    int  min_rate;              /* paket/sn alt sınır; -1 = template, 0 = sınırsız */
    int  max_rate;              /* paket/sn üst sınır; -1 = template, 0 = sınırsız */
    int  timing_template;       /* 0..5 = T0..T5 */
    int  spoof_mac_enabled;     /* AF_PACKET L2 gönderimde sahte kaynak MAC */
    int  fragment_ip;           /* tüm raw scan type'larında IP fragmentasyonu */
    int  decoy_count;           /* gerçek pakete eşlik eden decoy kaynak IP sayısı */
    char decoy_ips[PS_MAX_DECOYS][MAX_IP_LEN]; /* boş slotlar rastgele doldurulur */
    int  randomize_port_order;  /* hedef başına port sırasını karıştır */
    int  ttl_min;               /* TTL varyasyonu alt sınırı */
    int  ttl_max;               /* TTL varyasyonu üst sınırı */
    int  adaptive_timeout;      /* SRTT/RTTVAR tabanlı dinamik timeout */
    int  service_detect;        /* açık portlarda servis/sürüm tespiti */
} StealthConfig;

#define STEALTH_CONFIG_DEFAULT { \
    .min_delay_ms        = -1,     \
    .max_delay_ms        = -1,     \
    .jitter_percent      = -1,     \
    .max_retransmits     = -1,     \
    .min_rate            = -1,     \
    .max_rate            = -1,     \
    .timing_template     = 3,      \
    .spoof_mac_enabled   = 0,      \
    .fragment_ip         = 0,      \
    .decoy_count         = 0,      \
    .decoy_ips           = {{0}},  \
    .randomize_port_order= 1,      \
    .ttl_min             = 48,     \
    .ttl_max             = 128,    \
    .adaptive_timeout    = 1,      \
    .service_detect      = 1       \
}

/* ========== Tarama Tipleri ========== */
typedef enum {
    PS_SCAN_CONNECT     = 0,   /* TCP connect (fallback) */
    PS_SCAN_SYN,               /* SYN half-open */
    PS_SCAN_FIN,               /* FIN scan */
    PS_SCAN_NULL,              /* NULL scan */
    PS_SCAN_XMAS,              /* Xmas scan */
    PS_SCAN_ACK,               /* ACK scan: yalnız filtered/unfiltered */
    PS_SCAN_WINDOW,            /* Window scan: RST penceresi (güvenilmez) */
    PS_SCAN_MAIMON,            /* Maimon scan (FIN/ACK) */
    PS_SCAN_UDP,               /* UDP scan (ICMP dest-unreachable) */
    PS_SCAN_IP_PROTO,          /* IP protocol scan (nmap -sO) */
    PS_SCAN_TYPE_COUNT
} PortScanType;

/* ========== Port Durumu ========== */
typedef enum {
    PORT_CLOSED          = 0,
    PORT_OPEN,
    PORT_FILTERED,
    PORT_OPEN_FILTERED,
    PORT_UNFILTERED
} PortStatus;

/* ========== Fiilen kullanılan tarama yöntemi ========== */
typedef enum {
    PS_METHOD_NONE = 0,
    PS_METHOD_CONNECT,      /* kernel TCP connect */
    PS_METHOD_RAW_IP,       /* IPPROTO_RAW / IP_HDRINCL */
    PS_METHOD_RAW_L2,       /* AF_PACKET Ethernet çerçevesi (MAC spoof) */
    PS_METHOD_UDP,          /* raw UDP + ICMP dinleme */
    PS_METHOD_IP_PROTO      /* çıplak IP paketi + ICMP dinleme */
} PsScanMethod;

/* ========== Zafiyet / Güvenlik Notu ========== */
typedef struct {
    char  cve_id[24];            /* CVE-YYYY-NNNNNN */
    char  description[256];      /* kısa Türkçe açıklama */
    char  severity[12];          /* CRITICAL / HIGH / MEDIUM / LOW */
    char  recommendation[256];   /* düzeltme / yükseltme önerisi */
    char  affected_range[64];    /* eşleşen sürüm aralığı (şeffaflık) */
    float cvss;                  /* CVSS v3.1 taban puanı (0.0-10.0) */
} VulnerabilityNote;

/* ========== Servis Bilgisi ========== */
typedef struct {
    int         port;
    PortStatus  status;
    char        service[32];
    char        product[64];       /* örn: OpenSSH, Apache httpd */
    char        version[48];       /* örn: 8.9p1, 2.4.57 */
    char        info[160];         /* TLS sürümü, sertifika CN, başlık ... */
    char        banner[PS_MAX_BANNER];
    double      rtt_ms;
    int         ttl;
    int         is_ssl;            /* SSL/TLS üzerinden mi */
    int         is_auth_required;  /* kimlik doğrulama gerekiyor mu */
    int         version_confidence;/* 0-100 sürüm tespit güveni */
    char        os_hint[48];       /* işletim sistemi ipucu */
    VulnerabilityNote vulns[PS_MAX_PORT_VULNS]; /* tespit edilen CVE'ler */
    int         vuln_count;
    PsScanMethod actual_method;    /* bu port için fiilen kullanılan yöntem */
    int         retransmits;       /* yanıt alınana kadar yapılan tekrar sayısı */
} PortResult;

/* ========== Tarama Sonuçları (kopyalanabilir anlık görüntü) ========== */
/*
 * ports dinamik olarak büyür; portscan_get_results*() çağrıları bu diziyi
 * kopyalar ve portscan_free_results() ile serbest bırakılmalıdır.
 * Yapı içinde mutex YOKTUR; kilit hedef kaydına aittir.
 */
typedef struct {
    char            target_ip[MAX_IP_LEN];
    PortResult     *ports;
    int             ports_count;
    int             ports_capacity;
    int             open_count;
    int             closed_count;
    int             filtered_count;       /* yalnız filtered */
    int             open_filtered_count;
    int             unfiltered_count;
    int             total_scanned;
    int             total_target_ports;   /* hedef port sayısı (progress) */
    int             results_overflow;     /* kapasite nedeniyle saklanamayan port */
    int             degraded_mask;        /* PS_DEGRADE_* bitleri */
    int             decoys_sent;
    int             packets_sent;
    int             mac_spoof_used;
    int             fragmented;
    double          scan_time_sec;
    double          actual_pps;           /* ölçülen gerçek paket/saniye */
    int             is_scanning;
    int             versioning;           /* sürüm tespiti aşaması sürüyor */
    int             version_detected;     /* sürümü belirlenen port sayısı */
    int             scan_complete;
    int             cancelled;
    char            os_guess[64];
    int             os_confidence;        /* 0-100 */
    PortScanType    scan_type;
    StealthConfig   stealth;
    int             total_vulns_found;
    int             vuln_ports_count;
    int             crit_vuln_count;
    int             high_vuln_count;
    int             med_vuln_count;
    int             low_vuln_count;
    float           max_cvss;
    uint64_t        generation;           /* her veri değişiminde artar */
} PortScanResults;

/* ========== Hedef Özeti (çoklu hedef listesi için) ========== */
typedef struct {
    char            target_ip[MAX_IP_LEN];
    PortScanType    scan_type;
    int             is_scanning;
    int             versioning;
    int             scan_complete;
    int             cancelled;
    int             open_count;
    int             closed_count;
    int             filtered_count;
    int             open_filtered_count;
    int             unfiltered_count;
    int             total_scanned;
    int             total_target_ports;
    int             results_overflow;
    int             degraded_mask;
    double          scan_time_sec;
    int             total_vulns_found;
    int             vuln_ports_count;
    int             crit_vuln_count;
    int             high_vuln_count;
    float           max_cvss;
    uint64_t        generation;
} PortScanTargetSummary;

/* ========== Port Spesifikasyonu (tek giriş noktası) ========== */
typedef enum {
    PS_SPEC_RANGE = 0,   /* start_port..end_port */
    PS_SPEC_TOP,         /* ilk top_count popüler port */
    PS_SPEC_LIST         /* ports[] dizisi */
} PortSpecKind;

typedef struct {
    PortSpecKind kind;
    int start_port;
    int end_port;
    int top_count;               /* <=0 ise PS_TOP_PORTS_COUNT */
    int count;
    int ports[PS_MAX_PORTS];
} PortSpec;

/* ========== Eşzamanlılık ========== */
typedef enum {
    PS_MODE_PARALLEL = 0,   /* tüm hedefler aynı anda (thread bütçesi paylaşılır) */
    PS_MODE_SEQUENTIAL      /* hedefler kuyrukta sırayla */
} ScanConcurrencyMode;

/* ========== Yaşam Döngüsü ========== */
void portscan_init(void);
void portscan_cleanup(void);

/* Stealth konfigürasyonu (yeni taramalar için anlık görüntü alınır) */
void portscan_set_stealth(StealthConfig cfg);
int  portscan_get_stealth(StealthConfig *out);

/* ========== Çoklu Hedef API ========== */
int  portscan_start_multi(const char **targets, int target_count,
                          PortScanType type, const PortSpec *port_spec,
                          ScanConcurrencyMode mode);

void portscan_stop(void);
int  portscan_is_running(void);
int  portscan_session_target_count(void);

/* Tek hedef sonuçlarını kopyala (1 = bulundu). out sıfırlanmış olmalı. */
int  portscan_get_results(const char *target_ip, PortScanResults *out);

/* Yalnız generation değiştiyse kopyala (1 = yeni veri, 0 = değişmedi). */
int  portscan_get_results_if_changed(const char *target_ip,
                                     uint64_t *generation,
                                     PortScanResults *out);

/* Tüm hedeflerin özeti; dönen değer yazılan kayıt sayısıdır. */
int  portscan_get_all_results(PortScanTargetSummary *out, int max);

/* Kopyalanmış sonuçtaki dinamik port dizisini serbest bırakır. */
void portscan_free_results(PortScanResults *out);

/* ========== Geriye dönük uyumlu tek hedef sarmalayıcıları ========== */
void portscan_start(const char *target_ip, PortScanType type,
                    int start_port, int end_port);
void portscan_start_top(const char *target_ip, PortScanType type);
void portscan_start_list(const char *target_ip, PortScanType type,
                         const int *ports, int port_count);

/* ========== PortSpec yardımcıları ========== */
void portscan_spec_range(PortSpec *spec, int start_port, int end_port);
void portscan_spec_top(PortSpec *spec, int top_count);
void portscan_spec_list(PortSpec *spec, const int *ports, int count);

/*
 * nmap -p tarzı parser: "80,443,1000-2000,5876"
 * Başarıda 1, hatada 0 döner ve err'e Türkçe açıklama yazar.
 */
int  portscan_parse_ports(const char *text, PortSpec *out,
                          char *err, size_t err_sz);

/*
 * Serbest metin hedef parser'ı: tek IP, virgül/boşlukla ayrılmış liste,
 * CIDR (örn. 192.168.1.0/24) ve IP aralığı (192.168.1.10-192.168.1.20).
 * Başarıda hedef sayısı, hatada -1 döner.
 */
int  portscan_expand_targets(const char *text, char out[][MAX_IP_LEN], int max,
                             char *err, size_t err_sz);

/* ========== Görüntüleme yardımcıları ========== */
const char *portscan_service_name(int port);
const char *portscan_guess_os(int ttl);
int         portscan_lookup_vulns(const char *service, const char *version,
                                  VulnerabilityNote *out, int max_vulns);
int         portscan_lookup_vulns_ex(const char *product, const char *service,
                                     const char *version, const char *extra_info,
                                     VulnerabilityNote *out, int max_vulns);
/* CVE veritabanı yenilendikten sonra mevcut tarama sonuçlarını tekrar eşler. */
int         portscan_recheck_vulns(void);
const char *portscan_type_name(PortScanType type);
const char *portscan_status_name(PortStatus status);
const char *portscan_method_name(PsScanMethod method);
const char *portscan_timing_name(int level);
/* Seçilen template'in çözülmüş değerlerini döndürür (GUI önizlemesi). */
void        portscan_timing_preview(int level, StealthConfig *out);

#endif /* SONAR_H */
