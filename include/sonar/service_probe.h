/*
 * service_probe.h — Servis / sürüm tespiti (nmap -sV yaklaşımı)
 *
 * Pasif banner okuma + protokole özel aktif sondalar:
 *   HTTP(S) başlık/gövde, TLS ServerHello + sertifika CN, DNS CHAOS TXT,
 *   Redis INFO, Memcached version, SMTP EHLO, FTP/POP3/IMAP/SSH banner,
 *   MySQL handshake, PostgreSQL SSLRequest, RTSP OPTIONS.
 */
#ifndef SERVICE_PROBE_H
#define SERVICE_PROBE_H

#include <stddef.h>

#define SP_MAX_BANNER 512
#define SP_MAX_INFO   160

typedef struct {
    char service[32];        /* http, https, ssh, smtp, redis ... */
    char product[64];        /* nginx, OpenSSH, vsFTPd ... */
    char version[48];        /* 1.18.0, 8.9p1 ... */
    char info[SP_MAX_INFO];  /* TLS sürümü, sertifika CN, sayfa başlığı ... */
    char banner[SP_MAX_BANNER];
    char os_hint[48];        /* Ubuntu, Debian, Windows ... */
    int  is_ssl;
    int  is_auth_required;
    int  confidence;         /* 0-100 */
    int  probes_run;
    int  probes_matched;
} ServiceProbeResult;

/*
 * Tek TCP portu için sürüm tespiti.
 * default_service: port tablosundan gelen tahmin (boş olabilir).
 * base_timeout_ms: bağlantı ve ilk okuma zaman aşımı (>=300).
 * Dönüş: 1 = en az bir bilgi elde edildi, 0 = hiçbir şey.
 */
int service_probe_tcp(const char *ip, int port, const char *default_service,
                      int base_timeout_ms, ServiceProbeResult *out);

/* TLS şifreleme paketi adı (bilinmiyorsa "0xXXXX"). */
const char *service_probe_cipher_name(int suite);

#endif /* SERVICE_PROBE_H */
