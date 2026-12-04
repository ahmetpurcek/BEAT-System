/*
 * service_probe.c — Servis / sürüm tespiti
 *
 * Sıra: pasif banner -> protokole özel aktif sonda -> TLS parmak izi.
 * Tüm okumalar poll() ile zaman aşımına ve iptal bayrağına duyarlıdır.
 */
#include "service_probe.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdatomic.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define SP_MAX_RESP 32768

/* ================= Yardımcılar ================= */
static _Atomic uint32_t g_sp_seed = 0x9e3779b9u;

static uint32_t sp_rand(void) {
    uint32_t s = atomic_load_explicit(&g_sp_seed, memory_order_relaxed);
    s ^= s << 13;
    s ^= s >> 17;
    s ^= s << 5;
    atomic_store_explicit(&g_sp_seed, s, memory_order_relaxed);
    return s;
}

static void sp_copy(char *dst, size_t n, const char *src) {
    if (!dst || n == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t len = strlen(src);
    if (len >= n) len = n - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static void sp_trim(char *s) {
    if (!s) return;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' ||
                     s[n - 1] == '\r' || s[n - 1] == '\n' ||
                     s[n - 1] == '.' || s[n - 1] == ','))
        s[--n] = '\0';
    char *p = s;
    while (*p == ' ' || *p == '\t') p++;
    if (p != s) memmove(s, p, strlen(p) + 1);
}

/*
 * Banner/info tek satıra indirilir: CR/LF ve diğer kontrol karakterleri
 * boşluğa çevrilir, ardışık boşluklar sadeleştirilir. Böylece GUI'de metin
 * satır kaydırmaz, komşu satırların üstüne binmez.
 */
static void sp_sanitize(char *s) {
    int w = 0;
    int last_space = 0;
    for (int i = 0; s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 32 || c == 127) c = ' ';
        if (c == ' ') {
            if (w == 0 || last_space) continue;
            last_space = 1;
        } else {
            last_space = 0;
        }
        s[w++] = (char)c;
    }
    while (w > 0 && s[w - 1] == ' ') w--;
    s[w] = '\0';
}

static int sp_connect(const char *ip, int port, int tmo) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);

    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &a.sin_addr) != 1) {
        close(fd);
        return -1;
    }

    int rc = connect(fd, (struct sockaddr *)&a, sizeof(a));
    if (rc != 0 && errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    if (rc != 0) {
        struct pollfd p = {fd, POLLOUT, 0};
        int prc = poll(&p, 1, tmo);
        if (prc <= 0) { close(fd); return -1; }
        int err = 0;
        socklen_t el = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) < 0 || err) {
            close(fd);
            return -1;
        }
    }
    if (fl >= 0) fcntl(fd, F_SETFL, fl);
    return fd;
}

static int sp_send_all(int fd, const void *buf, int len) {
    const unsigned char *p = (const unsigned char *)buf;
    int sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, (size_t)(len - sent), MSG_NOSIGNAL);
        if (n <= 0) return -1;
        sent += (int)n;
    }
    return 0;
}

/* İlk veri için first_tmo, sonrasında idle_ms kadar bekler. */
static int sp_read(int fd, char *buf, int cap, int first_tmo, int idle_ms) {
    int total = 0;
    if (cap <= 0) return 0;
    for (;;) {
        struct pollfd p = {fd, POLLIN, 0};
        int tmo = (total == 0) ? first_tmo : idle_ms;
        int rc = poll(&p, 1, tmo);
        if (rc <= 0) break;
        int room = cap - 1 - total;
        if (room <= 0) break;
        ssize_t n = recv(fd, buf + total, (size_t)room, 0);
        if (n <= 0) break;
        total += (int)n;
        if (total >= cap - 1) break;
    }
    buf[total] = '\0';
    return total;
}

static int sp_contains_ci(const char *hay, const char *needle) {
    return hay && needle && strcasestr(hay, needle) != NULL;
}

static int sp_header_value(const char *resp, const char *name,
                           char *out, size_t n) {
    if (!resp || !name || !out || n == 0) return 0;
    size_t nl = strlen(name);
    const char *p = resp;
    while (*p) {
        const char *e = strstr(p, "\r\n");
        if (!e) break;
        if ((size_t)(e - p) > nl && p[nl] == ':' &&
            strncasecmp(p, name, nl) == 0) {
            const char *v = p + nl + 1;
            while (*v == ' ' || *v == '\t') v++;
            size_t len = (size_t)(e - v);
            if (len >= n) len = n - 1;
            memcpy(out, v, len);
            out[len] = '\0';
            sp_trim(out);
            return 1;
        }
        p = e + 2;
        if (p[0] == '\r' && p[1] == '\n') break;
    }
    return 0;
}

/* "nginx/1.18.0 (Ubuntu)" -> prod=nginx, ver=1.18.0 */
static void sp_product_token(const char *raw, char *prod, size_t pn,
                             char *ver, size_t vn) {
    if (prod && pn) prod[0] = '\0';
    if (ver && vn) ver[0] = '\0';
    if (!raw) return;

    while (*raw == ' ' || *raw == '\t') raw++;
    const char *e = raw;
    while (*e && *e != ' ' && *e != '\t' && *e != '(' && *e != ';' &&
           *e != ',' && *e != '\r' && *e != '\n')
        e++;

    char tok[160];
    size_t tl = (size_t)(e - raw);
    if (tl >= sizeof(tok)) tl = sizeof(tok) - 1;
    memcpy(tok, raw, tl);
    tok[tl] = '\0';

    char *slash = strchr(tok, '/');
    if (slash) {
        *slash = '\0';
        sp_trim(tok);
        sp_copy(prod, pn, tok);
        sp_copy(ver, vn, slash + 1);
        sp_trim(ver);
        return;
    }

    char *d = tok;
    while (*d && !isdigit((unsigned char)*d)) d++;
    if (d != tok && *d) {
        size_t plen = (size_t)(d - tok);
        if (prod && pn) snprintf(prod, pn, "%.*s", (int)plen, tok);
        if (ver && vn) sp_copy(ver, vn, d);
        sp_trim(prod);
        sp_trim(ver);
    } else {
        sp_copy(prod, pn, tok);
        sp_trim(prod);
    }
}

/* Banner içinde bilinen ürün adını bulup ardındaki sürümü alır. */
static int sp_take_product(const char *b, const char *name,
                           char *prod, size_t pn, char *ver, size_t vn) {
    const char *p = strcasestr(b, name);
    if (!p) return 0;
    sp_copy(prod, pn, name);
    p += strlen(name);
    while (*p == ' ' || *p == '/' ) p++;
    const char *e = p;
    while (*e && *e != ' ' && *e != ')' && *e != ',' && *e != '\r' &&
           *e != '\n' && *e != ';')
        e++;
    char tmp[64];
    size_t len = (size_t)(e - p);
    if (len >= sizeof(tmp)) len = sizeof(tmp) - 1;
    memcpy(tmp, p, len);
    tmp[len] = '\0';
    sp_trim(tmp);
    if (tmp[0] && isdigit((unsigned char)tmp[0])) sp_copy(ver, vn, tmp);
    return 1;
}

/* ================= HTTP ================= */
static const char *sp_json_str(const char *body, const char *key,
                               char *out, size_t n) {
    if (!body || !key || !out || n == 0) return NULL;
    char pat[96];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(body, pat);
    if (!p) return NULL;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == ':') p++;
    if (*p != '"') return NULL;
    p++;
    const char *e = strchr(p, '"');
    if (!e) return NULL;
    size_t len = (size_t)(e - p);
    if (len >= n) len = n - 1;
    memcpy(out, p, len);
    out[len] = '\0';
    return out;
}

static int sp_parse_http(const char *resp, ServiceProbeResult *o) {
    if (!resp || strncasecmp(resp, "HTTP/", 5) != 0) return 0;

    o->probes_matched++;
    if (!o->service[0] || strcmp(o->service, "unknown") == 0)
        sp_copy(o->service, sizeof(o->service), o->is_ssl ? "https" : "http");

    int code = 0;
    const char *sp = strchr(resp, ' ');
    if (sp) code = atoi(sp + 1);
    if (code == 401 || code == 407) o->is_auth_required = 1;

    char v[192];
    if (sp_header_value(resp, "Server", v, sizeof(v))) {
        /* "Jetty(9.4.53.v20231009)" gibi parantez içi sürüm biçimi */
        const char *lp = strchr(v, '(');
        const char *rp = lp ? strchr(lp + 1, ')') : NULL;
        if (lp && rp && lp > v && isdigit((unsigned char)lp[1]) &&
            !strchr(v, '/')) {
            size_t pn = (size_t)(lp - v);
            if (pn >= sizeof(o->product)) pn = sizeof(o->product) - 1;
            memcpy(o->product, v, pn);
            o->product[pn] = '\0';
            sp_trim(o->product);
            size_t vn = (size_t)(rp - lp - 1);
            if (vn >= sizeof(o->version)) vn = sizeof(o->version) - 1;
            memcpy(o->version, lp + 1, vn);
            o->version[vn] = '\0';
            sp_trim(o->version);
        } else {
            sp_product_token(v, o->product, sizeof(o->product),
                             o->version, sizeof(o->version));
        }
        if (!o->product[0]) sp_copy(o->product, sizeof(o->product), v);
        if (sp_contains_ci(v, "ubuntu")) sp_copy(o->os_hint, sizeof(o->os_hint), "Ubuntu");
        else if (sp_contains_ci(v, "debian")) sp_copy(o->os_hint, sizeof(o->os_hint), "Debian");
        else if (sp_contains_ci(v, "centos")) sp_copy(o->os_hint, sizeof(o->os_hint), "CentOS");
        else if (sp_contains_ci(v, "win")) sp_copy(o->os_hint, sizeof(o->os_hint), "Windows");

        /* Server başlığında ek OpenSSL/... veya PHP/... bileşeni varsa info'ya taşı */
        const char *extra = strcasestr(v, "OpenSSL/");
        if (!extra) extra = strcasestr(v, "PHP/");
        if (extra && !o->info[0]) {
            char tok[64];
            size_t ti = 0;
            while (extra[ti] && extra[ti] != ' ' && extra[ti] != '\t' &&
                   extra[ti] != ';' && ti + 1 < sizeof(tok)) {
                tok[ti] = extra[ti];
                ti++;
            }
            tok[ti] = '\0';
            sp_copy(o->info, sizeof(o->info), tok);
        }
    }
    if (sp_header_value(resp, "X-Jenkins", v, sizeof(v))) {
        sp_copy(o->product, sizeof(o->product), "Jenkins");
        sp_copy(o->version, sizeof(o->version), v);
    }
    if (sp_header_value(resp, "X-Powered-By", v, sizeof(v))) {
        char tmp[SP_MAX_INFO];
        if (o->info[0])
            snprintf(tmp, sizeof(tmp), "%.60s · X-Powered-By: %.80s", o->info, v);
        else
            snprintf(tmp, sizeof(tmp), "X-Powered-By: %.120s", v);
        sp_copy(o->info, sizeof(o->info), tmp);
    }
    if (sp_header_value(resp, "X-AspNet-Version", v, sizeof(v))) {
        char tmp[SP_MAX_INFO];
        snprintf(tmp, sizeof(tmp), "ASP.NET %.120s", v);
        sp_copy(o->info, sizeof(o->info), tmp);
        sp_copy(o->product, sizeof(o->product), "Microsoft ASP.NET");
        sp_copy(o->version, sizeof(o->version), v);
    }

    const char *body = strstr(resp, "\r\n\r\n");
    body = body ? body + 4 : resp;

    /* JSON tabanlı servisler */
    char jv[64];
    if (sp_json_str(body, "ApiVersion", jv, sizeof(jv)) ||
        (sp_json_str(body, "Version", jv, sizeof(jv)) &&
         sp_contains_ci(body, "docker"))) {
        sp_copy(o->service, sizeof(o->service), "docker");
        sp_copy(o->product, sizeof(o->product), "Docker Engine");
        if (sp_json_str(body, "Version", jv, sizeof(jv)))
            sp_copy(o->version, sizeof(o->version), jv);
    } else if (sp_contains_ci(body, "You Know, for Search") ||
               (strstr(body, "\"number\"") && strstr(body, "\"lucene_version\""))) {
        sp_copy(o->service, sizeof(o->service), "elasticsearch");
        sp_copy(o->product, sizeof(o->product), "Elasticsearch");
        if (sp_json_str(body, "number", jv, sizeof(jv)))
            sp_copy(o->version, sizeof(o->version), jv);
    } else if (strstr(body, "\"gitVersion\"")) {
        sp_copy(o->service, sizeof(o->service), "kubernetes");
        sp_copy(o->product, sizeof(o->product), "Kubernetes API");
        if (sp_json_str(body, "gitVersion", jv, sizeof(jv)))
            sp_copy(o->version, sizeof(o->version), jv);
    }

    /* Sayfa başlığı: sürüm değil ama teknoloji hakkında bilgi verir. */
    if (!o->info[0]) {
        const char *t = strcasestr(body, "<title>");
        if (t) {
            t += 7;
            const char *e = strcasestr(t, "</title>");
            if (e && e > t && e - t < 120) {
                char title[128];
                size_t len = (size_t)(e - t);
                memcpy(title, t, len);
                title[len] = '\0';
                sp_sanitize(title);
                sp_trim(title);
                if (title[0]) snprintf(o->info, sizeof(o->info), "title: %.100s", title);
            }
        }
    }

    if (o->product[0] || o->version[0]) return 1;
    if (o->service[0] && strcmp(o->service, "unknown") != 0) return 1;
    return 1;
}

static int sp_http_probe(const char *ip, int port, int tmo,
                         ServiceProbeResult *o) {
    int fd = sp_connect(ip, port, tmo);
    if (fd < 0) return 0;

    char req[320];
    int n = snprintf(req, sizeof(req),
                     "GET / HTTP/1.0\r\n"
                     "Host: %s\r\n"
                     "User-Agent: Ashwire/1.0\r\n"
                     "Accept: */*\r\n"
                     "Connection: close\r\n\r\n", ip);
    if (n <= 0 || n >= (int)sizeof(req)) { close(fd); return 0; }
    if (sp_send_all(fd, req, n) < 0) { close(fd); return 0; }

    char *resp = (char *)malloc(SP_MAX_RESP);
    if (!resp) { close(fd); return 0; }
    int rn = sp_read(fd, resp, SP_MAX_RESP, tmo, 120);
    close(fd);
    o->probes_run++;

    int ok = 0;
    if (rn > 0 && strncasecmp(resp, "HTTP/", 5) == 0) {
        ok = sp_parse_http(resp, o);
        sp_copy(o->banner, sizeof(o->banner), resp);
        sp_sanitize(o->banner);
    }
    free(resp);
    return ok;
}

/* ================= TLS parmak izi ================= */
static const struct {
    int suite;
    const char *name;
} g_ciphers[] = {
    {0x1301, "TLS_AES_128_GCM_SHA256"},
    {0x1302, "TLS_AES_256_GCM_SHA384"},
    {0x1303, "TLS_CHACHA20_POLY1305_SHA256"},
    {0xc02b, "ECDHE-ECDSA-AES128-GCM-SHA256"},
    {0xc02c, "ECDHE-ECDSA-AES256-GCM-SHA384"},
    {0xc02f, "ECDHE-RSA-AES128-GCM-SHA256"},
    {0xc030, "ECDHE-RSA-AES256-GCM-SHA384"},
    {0xcca8, "ECDHE-RSA-CHACHA20-POLY1305"},
    {0xcca9, "ECDHE-ECDSA-CHACHA20-POLY1305"},
    {0x009c, "AES128-GCM-SHA256"},
    {0x009d, "AES256-GCM-SHA384"},
    {0x002f, "AES128-SHA"},
    {0x0035, "AES256-SHA"},
    {0, NULL}
};

const char *service_probe_cipher_name(int suite) {
    static char buf[24];
    for (int i = 0; g_ciphers[i].name; i++)
        if (g_ciphers[i].suite == suite) return g_ciphers[i].name;
    snprintf(buf, sizeof(buf), "0x%04X", suite & 0xFFFF);
    return buf;
}

static const char *sp_tls_version_name(int v) {
    switch (v) {
    case 0x0304: return "TLS 1.3";
    case 0x0303: return "TLS 1.2";
    case 0x0302: return "TLS 1.1";
    case 0x0301: return "TLS 1.0";
    case 0x0300: return "SSL 3.0";
    default:     return "TLS";
    }
}

static void sp_put16(unsigned char *p, int v) { p[0] = (unsigned char)(v >> 8); p[1] = (unsigned char)v; }

static int sp_build_client_hello(const char *sni, unsigned char *out, int cap) {
    if (cap < 512) return 0;
    int p = 0;
    out[p++] = 0x16; out[p++] = 0x03; out[p++] = 0x01;
    int rec_len = p; p += 2;
    out[p++] = 0x01;
    int hs_len = p; p += 3;
    out[p++] = 0x03; out[p++] = 0x03;
    for (int i = 0; i < 32; i++) out[p++] = (unsigned char)sp_rand();
    out[p++] = 32;
    for (int i = 0; i < 32; i++) out[p++] = (unsigned char)sp_rand();

    static const uint16_t suites[] = {
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc030,
        0xcca8, 0xcca9, 0x009c, 0x009d, 0x002f, 0x0035
    };
    int ns = (int)(sizeof(suites) / sizeof(suites[0]));
    sp_put16(out + p, ns * 2); p += 2;
    for (int i = 0; i < ns; i++) { sp_put16(out + p, suites[i]); p += 2; }
    out[p++] = 1; out[p++] = 0;

    int ext_len = p; p += 2;

    int nlen = (int)strlen(sni);
    if (nlen > 100) nlen = 100;
    sp_put16(out + p, 0x0000); p += 2;
    sp_put16(out + p, 5 + nlen); p += 2;
    sp_put16(out + p, 3 + nlen); p += 2;
    out[p++] = 0;
    sp_put16(out + p, nlen); p += 2;
    memcpy(out + p, sni, (size_t)nlen); p += nlen;

    sp_put16(out + p, 0x000a); p += 2;
    sp_put16(out + p, 6); p += 2;
    sp_put16(out + p, 4); p += 2;
    sp_put16(out + p, 0x001d); p += 2;
    sp_put16(out + p, 0x0017); p += 2;

    sp_put16(out + p, 0x000b); p += 2;
    sp_put16(out + p, 2); p += 2;
    out[p++] = 1; out[p++] = 0;

    static const uint16_t sigs[] = {0x0403, 0x0503, 0x0804, 0x0805,
                                    0x0806, 0x0401, 0x0501};
    int nsig = (int)(sizeof(sigs) / sizeof(sigs[0]));
    sp_put16(out + p, 0x000d); p += 2;
    sp_put16(out + p, 2 + nsig * 2); p += 2;
    sp_put16(out + p, nsig * 2); p += 2;
    for (int i = 0; i < nsig; i++) { sp_put16(out + p, sigs[i]); p += 2; }

    sp_put16(out + p, 0x0010); p += 2;
    sp_put16(out + p, 14); p += 2;
    sp_put16(out + p, 12); p += 2;
    out[p++] = 2; out[p++] = 'h'; out[p++] = '2';
    out[p++] = 8;
    memcpy(out + p, "http/1.1", 8); p += 8;

    sp_put16(out + p, 0x002b); p += 2;
    sp_put16(out + p, 5); p += 2;
    out[p++] = 4;
    sp_put16(out + p, 0x0304); p += 2;
    sp_put16(out + p, 0x0303); p += 2;

    sp_put16(out + p, 0x0033); p += 2;
    sp_put16(out + p, 38); p += 2;
    sp_put16(out + p, 36); p += 2;
    sp_put16(out + p, 0x001d); p += 2;
    sp_put16(out + p, 32); p += 2;
    for (int i = 0; i < 32; i++) out[p++] = (unsigned char)sp_rand();

    sp_put16(out + ext_len, p - ext_len - 2);
    int hl = p - (hs_len + 3);
    out[hs_len] = (unsigned char)(hl >> 16);
    out[hs_len + 1] = (unsigned char)(hl >> 8);
    out[hs_len + 2] = (unsigned char)hl;
    int rl = p - 5;
    out[rec_len] = (unsigned char)(rl >> 8);
    out[rec_len + 1] = (unsigned char)rl;
    return p;
}

/* Sertifika DER'i içinden CN'leri (önce issuer, sonra subject) çeker. */
static void sp_der_cn(const unsigned char *d, int n, char *first, size_t fsz,
                      char *second, size_t ssz) {
    if (first && fsz) first[0] = '\0';
    if (second && ssz) second[0] = '\0';
    int count = 0;
    for (int i = 0; i + 6 < n && count < 2; i++) {
        if (!(d[i] == 0x06 && d[i + 1] == 0x03 && d[i + 2] == 0x55 &&
              d[i + 3] == 0x04 && d[i + 4] == 0x03))
            continue;
        int j = i + 5;
        int tag = d[j++];
        if (j >= n) break;
        int len = d[j++];
        if (len & 0x80) {
            int nb = len & 0x7f;
            if (nb < 1 || nb > 2 || j + nb > n) continue;
            len = 0;
            for (int k = 0; k < nb; k++) len = (len << 8) | d[j++];
        }
        if (!(tag == 0x0C || tag == 0x13 || tag == 0x14 || tag == 0x16))
            continue;
        if (len <= 0 || j + len > n || len > 120) continue;
        char tmp[128];
        memcpy(tmp, d + j, (size_t)len);
        tmp[len] = '\0';
        sp_sanitize(tmp);
        if (count == 0 && first) sp_copy(first, fsz, tmp);
        else if (count == 1 && second) sp_copy(second, ssz, tmp);
        count++;
    }
}

static int sp_tls_probe(const char *ip, int port, int tmo,
                        ServiceProbeResult *o) {
    int fd = sp_connect(ip, port, tmo);
    if (fd < 0) return 0;

    unsigned char hello[600];
    int hn = sp_build_client_hello(ip, hello, sizeof(hello));
    if (hn <= 0 || sp_send_all(fd, hello, hn) < 0) { close(fd); return 0; }

    unsigned char *resp = (unsigned char *)malloc(SP_MAX_RESP);
    if (!resp) { close(fd); return 0; }
    int rn = 0;
    /* Birden fazla TLS kaydı gelebilir; 64 KB'a kadar oku. */
    for (;;) {
        const int chunk = 4096;
        if (rn + chunk + 1 > SP_MAX_RESP) break;
        int n = sp_read(fd, (char *)resp + rn, chunk + 1, rn == 0 ? tmo : 150, 100);
        if (n <= 0) break;
        rn += n;
        if (rn > 5) {
            /* ServerHello + Certificate genelde ilk 8 KB içinde gelir. */
            if (rn > 8192 && resp[0] == 0x16) break;
        }
    }
    close(fd);
    o->probes_run++;

    int is_tls = 0;
    if (rn >= 5 && (resp[0] == 0x16 || resp[0] == 0x15) && resp[1] == 0x03) {
        is_tls = 1;
        o->is_ssl = 1;
    }
    if (!is_tls) {
        free(resp);
        return 0;
    }

    unsigned char hs[SP_MAX_RESP];
    int hlen = 0;
    int off = 0;
    while (off + 5 <= rn && hlen < SP_MAX_RESP) {
        int type = resp[off];
        int len = (resp[off + 3] << 8) | resp[off + 4];
        if (len <= 0 || off + 5 + len > rn) break;
        if (type == 22 && hlen + len <= SP_MAX_RESP) {
            memcpy(hs + hlen, resp + off + 5, (size_t)len);
            hlen += len;
        }
        off += 5 + len;
    }

    int helen = 0;
    int cipher_id = 0;
    char alpn[32] = {0};
    char subj[128] = {0}, issu[128] = {0};
    int have_cert = 0;

    int pos = 0;
    while (pos + 4 <= hlen) {
        int mt = hs[pos];
        int ml = (hs[pos + 1] << 16) | (hs[pos + 2] << 8) | hs[pos + 3];
        int body = pos + 4;
        if (ml <= 0 || body + ml > hlen) break;

        if (mt == 2 && ml >= 38) {   /* ServerHello */
            int q = body;
            int legacy = (hs[q] << 8) | hs[q + 1];
            helen = legacy;
            q += 2 + 32;
            int sid = hs[q++];
            q += sid;
            if (q + 3 <= body + ml) {
                cipher_id = (hs[q] << 8) | hs[q + 1];
                q += 3;
                if (q + 2 <= body + ml) {
                    int extl = (hs[q] << 8) | hs[q + 1];
                    q += 2;
                    int end = q + extl;
                    if (end > body + ml) end = body + ml;
                    while (q + 4 <= end) {
                        int et = (hs[q] << 8) | hs[q + 1];
                        int el = (hs[q + 2] << 8) | hs[q + 3];
                        q += 4;
                        if (el < 0 || q + el > end) break;
                        if (et == 43 && el >= 2) {         /* supported_versions */
                            helen = (hs[q] << 8) | hs[q + 1];
                        } else if (et == 16 && el >= 3) {  /* ALPN */
                            int ll = hs[q + 1];
                            if (ll > 0 && q + 2 + ll <= end) {
                                int pl = hs[q + 2];
                                if (pl > 0 && pl < (int)sizeof(alpn) &&
                                    q + 3 + pl <= end) {
                                    memcpy(alpn, hs + q + 3, (size_t)pl);
                                    alpn[pl] = '\0';
                                }
                            }
                        }
                        q += el;
                    }
                }
            }
        } else if (mt == 11 && ml >= 6) {   /* Certificate */
            int q = body;
            int list_len = (hs[q] << 16) | (hs[q + 1] << 8) | hs[q + 2];
            q += 3;
            if (list_len > 0 && q + 3 <= body + ml) {
                int clen = (hs[q] << 16) | (hs[q + 1] << 8) | hs[q + 2];
                q += 3;
                if (clen > 0 && clen < 16384 && q + clen <= body + ml) {
                    sp_der_cn(hs + q, clen, issu, sizeof(issu),
                              subj, sizeof(subj));
                    have_cert = 1;
                }
            }
        }
        pos = body + ml;
    }

    /* Servis adı: portun doğal TLS servisi. */
    const char *svc = "ssl";
    switch (port) {
    case 443: case 8443: case 9443: svc = "https"; break;
    case 993: svc = "imaps"; break;
    case 995: svc = "pop3s"; break;
    case 465: svc = "smtps"; break;
    case 636: svc = "ldaps"; break;
    case 990: svc = "ftps"; break;
    default: break;
    }
    sp_copy(o->service, sizeof(o->service), svc);

    char info[SP_MAX_INFO];
    snprintf(info, sizeof(info), "%s", sp_tls_version_name(helen));
    if (cipher_id > 0)
        snprintf(info + strlen(info), sizeof(info) - strlen(info), " · %s",
                 service_probe_cipher_name(cipher_id));
    if (alpn[0])
        snprintf(info + strlen(info), sizeof(info) - strlen(info),
                 " · ALPN %s", alpn);
    if (have_cert && subj[0])
        snprintf(info + strlen(info), sizeof(info) - strlen(info),
                 " · CN=%s", subj);
    sp_copy(o->info, sizeof(o->info), info);

    if (have_cert) {
        sp_copy(o->product, sizeof(o->product), "TLS sertifikasi");
        if (subj[0]) sp_copy(o->banner, sizeof(o->banner), subj);
    } else {
        sp_copy(o->product, sizeof(o->product), "TLS");
    }
    o->probes_matched++;
    free(resp);
    return 1;
}

/* ================= DNS ================= */
static int sp_dns_name(unsigned char *p, int cap, const char *name) {
    int start = 0;
    int out = 0;
    for (int i = 0;; i++) {
        if (name[i] == '.' || name[i] == '\0') {
            int len = i - start;
            if (len <= 0 || len > 63 || out + len + 1 >= cap) return -1;
            p[out++] = (unsigned char)len;
            memcpy(p + out, name + start, (size_t)len);
            out += len;
            start = i + 1;
            if (name[i] == '\0') break;
        }
    }
    if (out < cap) p[out++] = 0;
    return out;
}

static int sp_dns_skip_name(const unsigned char *p, int n, int off) {
    int guard = 0;
    while (off < n && guard++ < 128) {
        int len = p[off];
        if (len == 0) return off + 1;
        if ((len & 0xC0) == 0xC0) return off + 2;
        off += len + 1;
    }
    return -1;
}

static int sp_dns_probe(const char *ip, int tmo, ServiceProbeResult *o) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return 0;

    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(53);
    if (inet_pton(AF_INET, ip, &a.sin_addr) != 1) { close(fd); return 0; }

    static const char *names[] = { "version.bind", "hostname.bind" };
    int matched = 0;
    char version[96] = {0};

    for (int q = 0; q < 2 && !matched; q++) {
        unsigned char qbuf[128];
        int p = 0;
        int id = (int)(sp_rand() & 0xFFFF);
        qbuf[p++] = (unsigned char)(id >> 8);
        qbuf[p++] = (unsigned char)id;
        qbuf[p++] = 0x01; qbuf[p++] = 0x00;   /* RD */
        qbuf[p++] = 0; qbuf[p++] = 1;
        qbuf[p++] = 0; qbuf[p++] = 0;
        qbuf[p++] = 0; qbuf[p++] = 0;
        qbuf[p++] = 0; qbuf[p++] = 0;

        int nl = sp_dns_name(qbuf + p, (int)sizeof(qbuf) - p, names[q]);
        if (nl < 0) break;
        p += nl;
        qbuf[p++] = 0; qbuf[p++] = 16;        /* TXT */
        qbuf[p++] = 0; qbuf[p++] = 3;         /* CHAOS */

        if (sendto(fd, qbuf, (size_t)p, 0, (struct sockaddr *)&a,
                   sizeof(a)) != (ssize_t)p)
            continue;

        struct pollfd pfd = {fd, POLLIN, 0};
        if (poll(&pfd, 1, tmo) <= 0) continue;

        unsigned char rbuf[1024];
        int rn = (int)recv(fd, rbuf, sizeof(rbuf), 0);
        if (rn < 12) continue;

        int an = (rbuf[6] << 8) | rbuf[7];
        int qd = (rbuf[4] << 8) | rbuf[5];
        int off = 12;
        for (int i = 0; i < qd && off >= 0; i++) {
            off = sp_dns_skip_name(rbuf, rn, off);
            if (off < 0) break;
            off += 4;
        }
        for (int i = 0; i < an && off > 0 && off + 10 <= rn; i++) {
            off = sp_dns_skip_name(rbuf, rn, off);
            if (off < 0) break;
            int type = (rbuf[off] << 8) | rbuf[off + 1];
            int cls = (rbuf[off + 2] << 8) | rbuf[off + 3];
            int rdlen = (rbuf[off + 8] << 8) | rbuf[off + 9];
            off += 10;
            if (rdlen < 0 || off + rdlen > rn) break;
            if (type == 16 && cls == 3 && rdlen > 0) {
                int tl = rbuf[off];
                if (tl > 0 && tl + 1 <= rdlen) {
                    int cpy = tl < (int)sizeof(version) - 1 ? tl : (int)sizeof(version) - 1;
                    memcpy(version, rbuf + off + 1, (size_t)cpy);
                    version[cpy] = '\0';
                    sp_sanitize(version);
                    sp_trim(version);
                    matched = 1;
                }
            }
            off += rdlen;
        }
    }

    close(fd);
    o->probes_run++;
    if (!matched) {
        sp_copy(o->service, sizeof(o->service), "domain");
        return 0;
    }

    sp_copy(o->service, sizeof(o->service), "domain");
    sp_copy(o->product, sizeof(o->product), "BIND/ISC DNS");
    char *dash = strchr(version, '-');
    if (dash) *dash = '\0';
    sp_copy(o->version, sizeof(o->version), version);
    snprintf(o->info, sizeof(o->info), "CHAOS TXT: %s", version);
    o->probes_matched++;
    return 1;
}

/* ================= Protokol sondaları ================= */
static int sp_generic_banner(const char *b, ServiceProbeResult *o) {
    if (!b || !b[0]) return 0;

    if (strncmp(b, "SSH-", 4) == 0) {
        sp_copy(o->service, sizeof(o->service), "ssh");
        const char *d1 = strchr(b, '-');
        const char *d2 = d1 ? strchr(d1 + 1, '-') : NULL;
        if (d2) {
            const char *soft = d2 + 1;
            const char *sp = strchr(soft, ' ');
            size_t len = sp ? (size_t)(sp - soft) : strlen(soft);
            char sw[96];
            if (len >= sizeof(sw)) len = sizeof(sw) - 1;
            memcpy(sw, soft, len);
            sw[len] = '\0';
            char *us = strrchr(sw, '_');
            if (us) {
                *us = '\0';
                sp_copy(o->product, sizeof(o->product), sw);
                sp_copy(o->version, sizeof(o->version), us + 1);
            } else {
                sp_copy(o->product, sizeof(o->product), sw);
            }
            if (sp && sp[1]) {
                char os[48];
                sp_copy(os, sizeof(os), sp + 1);
                sp_trim(os);
                sp_copy(o->os_hint, sizeof(o->os_hint), os);
            }
        }
        o->probes_matched++;
        return 1;
    }

    if (strncmp(b, "220", 3) == 0 && sp_contains_ci(b, "ftp")) {
        sp_copy(o->service, sizeof(o->service), "ftp");
        if (sp_take_product(b, "vsFTPd", o->product, sizeof(o->product),
                            o->version, sizeof(o->version)) ||
            sp_take_product(b, "ProFTPD", o->product, sizeof(o->product),
                            o->version, sizeof(o->version)) ||
            sp_take_product(b, "Pure-FTPd", o->product, sizeof(o->product),
                            o->version, sizeof(o->version)) ||
            sp_take_product(b, "FileZilla", o->product, sizeof(o->product),
                            o->version, sizeof(o->version))) {
            o->probes_matched++;
            return 1;
        }
        if (sp_contains_ci(b, "microsoft")) {
            sp_copy(o->product, sizeof(o->product), "Microsoft FTP");
            o->probes_matched++;
            return 1;
        }
    }

    if (strncmp(b, "220", 3) == 0 || sp_contains_ci(b, "esmtp") ||
        sp_contains_ci(b, "smtp")) {
        sp_copy(o->service, sizeof(o->service), "smtp");
        if (sp_take_product(b, "Postfix", o->product, sizeof(o->product),
                            o->version, sizeof(o->version)) ||
            sp_take_product(b, "Exim", o->product, sizeof(o->product),
                            o->version, sizeof(o->version)) ||
            sp_take_product(b, "Sendmail", o->product, sizeof(o->product),
                            o->version, sizeof(o->version)) ||
            sp_take_product(b, "MailEnable", o->product, sizeof(o->product),
                            o->version, sizeof(o->version))) {
            o->probes_matched++;
            return 1;
        }
        if (sp_contains_ci(b, "microsoft")) {
            sp_copy(o->product, sizeof(o->product), "Microsoft SMTP");
            o->probes_matched++;
            return 1;
        }
    }

    if (strncmp(b, "+OK", 3) == 0) {
        sp_copy(o->service, sizeof(o->service), "pop3");
        if (sp_take_product(b, "Dovecot", o->product, sizeof(o->product),
                            o->version, sizeof(o->version))) {
            o->probes_matched++;
            return 1;
        }
    }

    if (strncmp(b, "* OK", 4) == 0) {
        sp_copy(o->service, sizeof(o->service), "imap");
        if (sp_take_product(b, "Dovecot", o->product, sizeof(o->product),
                            o->version, sizeof(o->version))) {
            o->probes_matched++;
            return 1;
        }
    }

    if (strncmp(b, "RFB ", 4) == 0) {
        sp_copy(o->service, sizeof(o->service), "vnc");
        sp_copy(o->product, sizeof(o->product), "VNC");
        sp_copy(o->version, sizeof(o->version), b + 4);
        o->probes_matched++;
        return 1;
    }

    if (strncmp(b, "AMQP", 4) == 0) {
        sp_copy(o->service, sizeof(o->service), "amqp");
        sp_copy(o->product, sizeof(o->product), "RabbitMQ/AMQP");
        o->probes_matched++;
        return 1;
    }

    if (strncmp(b, "@RSYNCD:", 8) == 0) {
        sp_copy(o->service, sizeof(o->service), "rsync");
        sp_copy(o->product, sizeof(o->product), "rsyncd");
        const char *v = b + 8;
        while (*v == ' ' || *v == '\t') v++;
        if (isdigit((unsigned char)*v)) {
            char rv[32];
            size_t ri = 0;
            while (v[ri] && !isspace((unsigned char)v[ri]) && ri + 1 < sizeof(rv)) {
                rv[ri] = v[ri];
                ri++;
            }
            rv[ri] = '\0';
            snprintf(o->info, sizeof(o->info), "RSYNCD proto %s", rv);
        }
        o->probes_matched++;
        return 1;
    }

    /* MySQL handshake: 3B uzunluk + 1B seq + proto(10) + sürüm string */
    if (strlen(b) > 6) {
        const unsigned char *u = (const unsigned char *)b;
        int plen = u[0] | (u[1] << 8) | (u[2] << 16);
        if (u[4] == 10 && plen > 6) {
            char mv[64];
            size_t i = 5;
            size_t k = 0;
            while (i < strlen(b) && b[i] && k < sizeof(mv) - 1) mv[k++] = b[i++];
            mv[k] = '\0';
            if (k > 0 && isdigit((unsigned char)mv[0])) {
                sp_copy(o->service, sizeof(o->service), "mysql");
                sp_copy(o->product, sizeof(o->product),
                        strcasestr(mv, "mariadb") ? "MariaDB" : "MySQL");
                sp_copy(o->version, sizeof(o->version), mv);
                o->probes_matched++;
                return 1;
            }
        }
    }

    if (sp_contains_ci(b, "redis") && sp_contains_ci(b, "version")) {
        sp_copy(o->service, sizeof(o->service), "redis");
        o->probes_matched++;
        return 1;
    }

    return 0;
}

static int sp_redis_probe(const char *ip, int port, int tmo,
                          ServiceProbeResult *o) {
    int fd = sp_connect(ip, port, tmo);
    if (fd < 0) return 0;

    if (sp_send_all(fd, "PING\r\n", 6) < 0) { close(fd); return 0; }
    char buf[1024];
    int n = sp_read(fd, buf, sizeof(buf), tmo, 120);
    int is_redis = 0;
    if (n > 0 && (strncmp(buf, "+PONG", 5) == 0 ||
                  strncmp(buf, "-NOAUTH", 7) == 0 ||
                  strncmp(buf, "-ERR", 4) == 0)) {
        is_redis = 1;
        if (strncmp(buf, "-NOAUTH", 7) == 0) o->is_auth_required = 1;
    }
    if (!is_redis) { close(fd); return 0; }

    sp_copy(o->service, sizeof(o->service), "redis");
    sp_copy(o->product, sizeof(o->product), "Redis");

    if (sp_send_all(fd, "INFO server\r\n", 13) >= 0) {
        n = sp_read(fd, buf, sizeof(buf), tmo, 120);
        if (n > 0) {
            char *v = strstr(buf, "redis_version:");
            if (v) {
                v += 14;
                char *e = strchr(v, '\r');
                if (!e) e = strchr(v, '\n');
                size_t len = e ? (size_t)(e - v) : strlen(v);
                char ver[48];
                if (len >= sizeof(ver)) len = sizeof(ver) - 1;
                memcpy(ver, v, len);
                ver[len] = '\0';
                sp_copy(o->version, sizeof(o->version), ver);
            }
            char *osv = strstr(buf, "os:");
            if (osv) {
                osv += 3;
                char *e = strchr(osv, '\r');
                if (!e) e = strchr(osv, '\n');
                size_t len = e ? (size_t)(e - osv) : strlen(osv);
                char os[48];
                if (len >= sizeof(os)) len = sizeof(os) - 1;
                memcpy(os, osv, len);
                os[len] = '\0';
                sp_copy(o->os_hint, sizeof(o->os_hint), os);
            }
        }
    }

    close(fd);
    o->probes_run++;
    o->probes_matched++;
    sp_copy(o->banner, sizeof(o->banner), "+PONG");
    return 1;
}

static int sp_memcached_probe(const char *ip, int port, int tmo,
                              ServiceProbeResult *o) {
    int fd = sp_connect(ip, port, tmo);
    if (fd < 0) return 0;
    if (sp_send_all(fd, "version\r\n", 9) < 0) { close(fd); return 0; }
    char buf[512];
    int n = sp_read(fd, buf, sizeof(buf), tmo, 120);
    close(fd);
    o->probes_run++;
    if (n <= 0 || strncmp(buf, "VERSION ", 8) != 0) return 0;

    sp_copy(o->service, sizeof(o->service), "memcached");
    sp_copy(o->product, sizeof(o->product), "Memcached");
    char *v = buf + 8;
    char *e = strchr(v, '\r');
    if (!e) e = strchr(v, '\n');
    size_t len = e ? (size_t)(e - v) : strlen(v);
    char ver[48];
    if (len >= sizeof(ver)) len = sizeof(ver) - 1;
    memcpy(ver, v, len);
    ver[len] = '\0';
    sp_trim(ver);
    sp_copy(o->version, sizeof(o->version), ver);
    sp_copy(o->banner, sizeof(o->banner), buf);
    sp_sanitize(o->banner);
    o->probes_matched++;
    return 1;
}

static int sp_smtp_extras(const char *ip, int port, int tmo,
                          ServiceProbeResult *o) {
    int fd = sp_connect(ip, port, tmo);
    if (fd < 0) return 0;
    char buf[2048];
    int n = sp_read(fd, buf, sizeof(buf), tmo, 120);
    if (n <= 0) { close(fd); return 0; }

    if (sp_send_all(fd, "EHLO ashwire.local\r\n", 20) >= 0) {
        char ebuf[4096];
        int en = sp_read(fd, ebuf, sizeof(ebuf), tmo, 120);
        if (en > 0 && sp_contains_ci(ebuf, "AUTH"))
            o->is_auth_required = 1;
    }
    close(fd);
    o->probes_run++;
    return 0;   /* yalnız ek bilgi; banner zaten işlendi */
}

static int sp_rtsp_probe(const char *ip, int port, int tmo,
                         ServiceProbeResult *o) {
    int fd = sp_connect(ip, port, tmo);
    if (fd < 0) return 0;

    char req[256];
    int n = snprintf(req, sizeof(req),
                     "OPTIONS rtsp://%s:%d/ RTSP/1.0\r\n"
                     "CSeq: 1\r\nUser-Agent: Ashwire/1.0\r\n\r\n",
                     ip, port);
    if (n <= 0 || sp_send_all(fd, req, n) < 0) { close(fd); return 0; }

    char *resp = (char *)malloc(SP_MAX_RESP);
    if (!resp) { close(fd); return 0; }
    int rn = sp_read(fd, resp, SP_MAX_RESP, tmo, 120);
    close(fd);
    o->probes_run++;
    if (rn <= 0 || strncasecmp(resp, "RTSP/", 5) != 0) {
        free(resp);
        return 0;
    }
    sp_copy(o->service, sizeof(o->service), "rtsp");
    char v[128];
    if (sp_header_value(resp, "Server", v, sizeof(v)))
        sp_product_token(v, o->product, sizeof(o->product),
                         o->version, sizeof(o->version));
    else
        sp_copy(o->product, sizeof(o->product), "RTSP sunucusu");
    if (strstr(resp, " 401 "))
        o->is_auth_required = 1;
    sp_copy(o->banner, sizeof(o->banner), resp);
    sp_sanitize(o->banner);
    free(resp);
    o->probes_matched++;
    return 1;
}

static int sp_pgsql_probe(const char *ip, int port, int tmo,
                          ServiceProbeResult *o) {
    int fd = sp_connect(ip, port, tmo);
    if (fd < 0) return 0;
    /* SSLRequest: len=8, code=80877103 */
    static const unsigned char req[8] = {0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f};
    if (sp_send_all(fd, req, 8) < 0) { close(fd); return 0; }
    char c = 0;
    struct pollfd p = {fd, POLLIN, 0};
    int rc = poll(&p, 1, tmo);
    int n = (rc > 0) ? (int)recv(fd, &c, 1, 0) : 0;
    close(fd);
    o->probes_run++;
    if (n != 1 || (c != 'S' && c != 'N')) return 0;

    sp_copy(o->service, sizeof(o->service), "postgresql");
    sp_copy(o->product, sizeof(o->product), "PostgreSQL");
    o->is_ssl = (c == 'S');
    snprintf(o->info, sizeof(o->info), "%s",
             c == 'S' ? "SSL destekli" : "SSL kapalı");
    o->probes_matched++;
    return 1;
}

/* ================= Giriş noktası ================= */
static int sp_probe_internal(const char *ip, int port, const char *default_service,
                            int base_timeout_ms, ServiceProbeResult *out) {
    if (!ip || !out || port < 1 || port > 65535) return 0;
    memset(out, 0, sizeof(*out));

    int tmo = base_timeout_ms;
    if (tmo < 300) tmo = 300;
    if (tmo > 5000) tmo = 5000;

    if (default_service && default_service[0])
        sp_copy(out->service, sizeof(out->service), default_service);

    /* 1) DNS (UDP CHAOS TXT) */
    if (port == 53) {
        if (sp_dns_probe(ip, tmo, out)) return 1;
    }

    /* 2) Redis / Memcached aktif sondaları */
    if (port == 6379 && sp_redis_probe(ip, port, tmo, out)) return 1;
    if (port == 11211 && sp_memcached_probe(ip, port, tmo, out)) return 1;

    /* 3) Pasif banner */
    int is_tls_port = (port == 443 || port == 8443 || port == 9443 ||
                       port == 993 || port == 995 || port == 465 ||
                       port == 636 || port == 990 || port == 5986);

    char *passive = NULL;
    int pn = 0;
    if (!is_tls_port) {
        int fd = sp_connect(ip, port, tmo);
        if (fd >= 0) {
            passive = (char *)malloc(4096);
            if (passive) {
                pn = sp_read(fd, passive, 4096, tmo, 100);
                out->probes_run++;
            }
            close(fd);
        }
    }

    if (passive && pn > 0) {
        sp_copy(out->banner, sizeof(out->banner), passive);
        sp_sanitize(out->banner);

        if (strncasecmp(passive, "HTTP/", 5) == 0) {
            int ok = sp_parse_http(passive, out);
            free(passive);
            return ok;
        }
        /* TLS kaydı ile başlıyorsa doğrudan TLS sondasına geç. */
        if ((unsigned char)passive[0] == 0x16 &&
            (unsigned char)passive[1] == 0x03) {
            free(passive);
            return sp_tls_probe(ip, port, tmo, out);
        }
        if (sp_generic_banner(passive, out)) {
            if (strcmp(out->service, "smtp") == 0)
                sp_smtp_extras(ip, port, tmo, out);
            free(passive);
            return 1;
        }
    }
    free(passive);

    /* 4) Porta özgü aktif sondalar */
    if (is_tls_port)
        return sp_tls_probe(ip, port, tmo, out);

    if (port == 5432) {
        if (sp_pgsql_probe(ip, port, tmo, out)) return 1;
    }

    if (port == 554 || port == 8554) {
        if (sp_rtsp_probe(ip, port, tmo, out)) return 1;
    }

    /* 5) Bilinen web portları + tanınmayan portlarda HTTP denemesi */
    int likely_http = (port == 80 || port == 8080 || port == 8000 ||
                       port == 8008 || port == 8081 || port == 8088 ||
                       port == 8888 || port == 9000 || port == 9090 ||
                       port == 3000 || port == 5000 || port == 5601 ||
                       port == 9200 || port == 2375 || port == 5984 ||
                       port == 10000 || port == 7070);

    if (likely_http || port >= 1024) {
        if (sp_http_probe(ip, port, tmo, out)) return 1;
    }

    /* 6) Tanınmayan port: TLS olabilir */
    if (!likely_http && port >= 1024)
        return sp_tls_probe(ip, port, tmo, out);

    return 0;
}

int service_probe_tcp(const char *ip, int port, const char *default_service,
                      int base_timeout_ms, ServiceProbeResult *out) {
    int got = sp_probe_internal(ip, port, default_service, base_timeout_ms, out);
    if (!out) return got;

    if (out->product[0] && out->version[0])      out->confidence = 95;
    else if (out->product[0])                    out->confidence = 80;
    else if (out->version[0])                    out->confidence = 70;
    else if (out->probes_matched > 0)            out->confidence = 60;
    else                                         out->confidence = 35;
    return got;
}
