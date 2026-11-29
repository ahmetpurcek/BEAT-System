/*
 * sentinel_net.c — Kamera modulu paylasilan ag + kripto altyapisi (uygulama)
 */
#include "sentinel_net.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <ctype.h>
#include <time.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <poll.h>

#include <openssl/evp.h>   /* MD5/SHA1: zorunlu bagimlilik (OpenSSL EVP) */

#ifdef HAVE_OPENSSL
#include <openssl/ssl.h>
#include <openssl/err.h>
#endif

/* =====================================================================
 * TCP / TLS baglanti
 * ===================================================================== */

#ifdef HAVE_OPENSSL
static void sentinel_net_tls_init_once(void) {
    static int done = 0;
    if (done) return;
    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();
    done = 1;
}
#endif


static int sentinel_net_tcp_connect(const char *ip, int port, int timeout_ms) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &a.sin_addr) != 1) { close(fd); return -1; }

    struct timeval tv = { timeout_ms / 1000, (timeout_ms % 1000) * 1000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    int one = 1; setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    int fl = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    int r = connect(fd, (struct sockaddr *)&a, sizeof(a));
    if (r == 0) { fcntl(fd, F_SETFL, fl); return fd; }
    if (errno != EINPROGRESS) { close(fd); return -1; }

    struct pollfd pfd = { .fd = fd, .events = POLLOUT };
    if (poll(&pfd, 1, timeout_ms) <= 0) { close(fd); return -1; }
    int err = 0; socklen_t el = sizeof(err);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) < 0 || err != 0) {
        close(fd); return -1;
    }
    fcntl(fd, F_SETFL, fl);
    return fd;
}

int sentinel_net_conn_open(CamConn *c, const char *ip, int port, int timeout_ms, int tls) {
    if (!c) return -1;
    c->fd = -1; c->ssl = NULL; c->is_tls = 0;
    int fd = sentinel_net_tcp_connect(ip, port, timeout_ms);
    if (fd < 0) return -1;
    c->fd = fd;

#ifdef HAVE_OPENSSL
    if (tls) {
        sentinel_net_tls_init_once();
        SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
        if (!ctx) { close(fd); c->fd = -1; return -2; }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
        SSL_CTX_set_options(ctx, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3);
        SSL *ssl = SSL_new(ctx);
        if (!ssl) { SSL_CTX_free(ctx); close(fd); c->fd = -1; return -2; }
        SSL_set_fd(ssl, fd);
        int r = SSL_connect(ssl);
        /* ctx'i SSL'e bagli tutariz; SSL_free'ta ayri serbest birakilir. */
        if (r != 1) { SSL_free(ssl); SSL_CTX_free(ctx); close(fd); c->fd = -1; return -2; }
        c->ssl = ssl;
        c->is_tls = 1;
        return 0;
    }
#else
    if (tls) { close(fd); c->fd = -1; return -2; }
#endif
    return 0;
}

int sentinel_net_conn_write(CamConn *c, const void *buf, int len, int timeout_ms) {
    if (!c || c->fd < 0) return -1;
#ifdef HAVE_OPENSSL
    if (c->is_tls) {
        SSL *ssl = (SSL *)c->ssl;
        int sent = 0;
        while (sent < len) {
            int n = SSL_write(ssl, (const char *)buf + sent, len - sent);
            if (n > 0) { sent += n; continue; }
            int e = SSL_get_error(ssl, n);
            if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
                struct pollfd pfd = { .fd = c->fd, .events = (e == SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT };
                if (poll(&pfd, 1, timeout_ms) <= 0) break;
                continue;
            }
            break;
        }
        return sent;
    }
#endif
    int sent = 0;
    while (sent < len) {
        int n = (int)send(c->fd, (const char *)buf + sent, len - sent, MSG_NOSIGNAL);
        if (n > 0) { sent += n; continue; }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd = { .fd = c->fd, .events = POLLOUT };
            if (poll(&pfd, 1, timeout_ms) <= 0) break;
            continue;
        }
        break;
    }
    return sent;
}

int sentinel_net_conn_read(CamConn *c, void *buf, int len, int timeout_ms) {
    if (!c || c->fd < 0) return -1;
#ifdef HAVE_OPENSSL
    if (c->is_tls) {
        SSL *ssl = (SSL *)c->ssl;
        for (;;) {
            int n = SSL_read(ssl, buf, len);
            if (n > 0) return n;
            int e = SSL_get_error(ssl, n);
            if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
                struct pollfd pfd = { .fd = c->fd, .events = (e == SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT };
                if (poll(&pfd, 1, timeout_ms) <= 0) return 0;
                continue;
            }
            return 0;   /* kapanis / hata */
        }
    }
#endif
    struct pollfd pfd = { .fd = c->fd, .events = POLLIN };
    if (poll(&pfd, 1, timeout_ms) <= 0) return 0;
    int n = (int)recv(c->fd, buf, len, 0);
    return n < 0 ? 0 : n;
}

void sentinel_net_conn_close(CamConn *c) {
    if (!c) return;
#ifdef HAVE_OPENSSL
    if (c->is_tls && c->ssl) {
        SSL *ssl = (SSL *)c->ssl;
        SSL_CTX *ctx = SSL_get_SSL_CTX(ssl);
        SSL_shutdown(ssl);
        SSL_free(ssl);
        if (ctx) SSL_CTX_free(ctx);
        c->ssl = NULL;
    }
#endif
    if (c->fd >= 0) { close(c->fd); c->fd = -1; }
    c->is_tls = 0;
}

/* =====================================================================
 * Base64
 * ===================================================================== */
void sentinel_net_b64_encode(const unsigned char *in, int len, char *out, int outlen) {
    static const char *t =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int i = 0, o = 0;
    while (i < len && o + 5 < outlen) {
        int n = len - i;
        unsigned v = (unsigned)in[i] << 16;
        if (n > 1) v |= (unsigned)in[i + 1] << 8;
        if (n > 2) v |= (unsigned)in[i + 2];
        out[o++] = t[(v >> 18) & 63];
        out[o++] = t[(v >> 12) & 63];
        out[o++] = (n > 1) ? t[(v >> 6) & 63] : '=';
        out[o++] = (n > 2) ? t[v & 63] : '=';
        i += 3;
    }
    out[o] = '\0';
}

/* =====================================================================
 * MD5 / SHA1 (OpenSSL EVP)
 *
 * Not: daha once burada elle yazilmis MD5 (RFC 1321) ve SHA1 (RFC 3174)
 * blok isleyicileri vardi. Kendi saldiri yuzeyimizi kucultmek icin
 * hesaplama OpenSSL EVP'ye devredildi; tek kripto kutuphanesi OpenSSL.
 * ===================================================================== */
static void sentinel_net_evp_digest(const EVP_MD *md,
                                    const unsigned char *in, size_t len,
                                    unsigned char *out, unsigned int outlen) {
    EVP_MD_CTX *ctx;
    unsigned int got = 0;

    if (!md) { memset(out, 0, outlen); return; }
    ctx = EVP_MD_CTX_new();
    if (!ctx) { memset(out, 0, outlen); return; }

    if (EVP_DigestInit_ex(ctx, md, NULL) != 1 ||
        (len > 0 && EVP_DigestUpdate(ctx, in, len) != 1) ||
        EVP_DigestFinal_ex(ctx, out, &got) != 1 || got != outlen) {
        /* void imza: cagirana hata bildirilemez; sifir cikti ile don. */
        memset(out, 0, outlen);
    }
    EVP_MD_CTX_free(ctx);
}

void sentinel_net_md5(const unsigned char *in, size_t len, unsigned char out[16]) {
    sentinel_net_evp_digest(EVP_md5(), in, len, out, 16);
}

static void hex32(const unsigned char *in, int n, char *out) {
    static const char *h = "0123456789abcdef";
    for (int i = 0; i < n; i++) { out[i*2] = h[in[i] >> 4]; out[i*2+1] = h[in[i] & 15]; }
    out[n*2] = '\0';
}
void sentinel_net_md5_hex(const void *in, size_t len, char out[33]) {
    unsigned char d[16];
    sentinel_net_md5((const unsigned char *)in, len, d);
    hex32(d, 16, out);
}

/* =====================================================================
 * SHA1 (OpenSSL EVP)
 * ===================================================================== */
void sentinel_net_sha1(const unsigned char *in, size_t len, unsigned char out[20]) {
    sentinel_net_evp_digest(EVP_sha1(), in, len, out, 20);
}

void sentinel_net_sha1_b64(const void *in, size_t len, char *out, int outlen) {
    unsigned char d[20];
    sentinel_net_sha1((const unsigned char *)in, len, d);
    sentinel_net_b64_encode(d, 20, out, outlen);
}


void sentinel_net_make_nonce(char *out, int outlen) {
    unsigned char rnd[16];
    int got = 0;
    FILE *fp = fopen("/dev/urandom", "rb");
    if (fp) { got = (int)fread(rnd, 1, sizeof(rnd), fp); fclose(fp); }
    if (got < 16) {
        unsigned long seed = (unsigned long)time(NULL) ^ ((unsigned long)getpid() << 16) ^ (unsigned long)(uintptr_t)out;
        for (int i = got; i < 16; i++) { seed = seed * 6364136223846793005UL + 1442695040888963407UL; rnd[i] = (unsigned char)(seed >> 33); }
    }
    /* hex */
    static const char *h = "0123456789abcdef";
    int n = 16;
    if (outlen < n*2 + 1) n = (outlen - 1) / 2;
    for (int i = 0; i < n; i++) { out[i*2] = h[rnd[i] >> 4]; out[i*2+1] = h[rnd[i] & 15]; }
    out[n*2] = '\0';
}

/* =====================================================================
 * HTTP istemcisi
 * ===================================================================== */
static void parse_header_line(CamHttpResp *r, const char *line) {
    const char *c = strchr(line, ':');
    if (!c) return;
    const char *v = c + 1;
    while (*v == ' ' || *v == '\t') v++;
    int keylen = (int)(c - line);
    int vlen = 0;
    while (v[vlen] && v[vlen] != '\r' && v[vlen] != '\n') vlen++;

    if (keylen == 6 && !strncasecmp(line, "Server", 6)) {
        int n = vlen < (int)sizeof(r->server)-1 ? vlen : (int)sizeof(r->server)-1;
        memcpy(r->server, v, n); r->server[n] = '\0';
    } else if (keylen == 8 && !strncasecmp(line, "Location", 8)) {
        int n = vlen < (int)sizeof(r->location)-1 ? vlen : (int)sizeof(r->location)-1;
        memcpy(r->location, v, n); r->location[n] = '\0';
    } else if (keylen == 12 && !strncasecmp(line, "Content-Type", 12)) {
        int n = vlen < (int)sizeof(r->content_type)-1 ? vlen : (int)sizeof(r->content_type)-1;
        memcpy(r->content_type, v, n); r->content_type[n] = '\0';
    } else if (keylen == 16 && !strncasecmp(line, "WWW-Authenticate", 16)) {
        int n = vlen < (int)sizeof(r->www_auth)-1 ? vlen : (int)sizeof(r->www_auth)-1;
        memcpy(r->www_auth, v, n); r->www_auth[n] = '\0';
    } else if (keylen == 10 && !strncasecmp(line, "Set-Cookie", 10)) {
        if (!r->set_cookie[0]) {
            int n = vlen < (int)sizeof(r->set_cookie)-1 ? vlen : (int)sizeof(r->set_cookie)-1;
            memcpy(r->set_cookie, v, n); r->set_cookie[n] = '\0';
        }
    }
}

/*
 * Bir yaniti okur: basliklar + govde.
 *  - Baslik blogu kapali buffer'da biriktirilir.
 *  - Govde Content-Length'e gore (varsa) veya baglanti kapanana kadar (sinirli) okunur.
 */
static int read_response(CamConn *c, char *body, int bodylen, CamHttpResp *resp) {
    char raw[16384];
    int total = 0;
    int header_end = -1;
    int idle_ms = 1200;

    /* Basliklari topla */
    while (total < (int)sizeof(raw) - 1) {
        char tmp[4096];
        int n = sentinel_net_conn_read(c, tmp, sizeof(tmp), idle_ms);
        if (n <= 0) break;
        if (total + n > (int)sizeof(raw) - 1) n = (int)sizeof(raw) - 1 - total;
        memcpy(raw + total, tmp, n);
        total += n;
        raw[total] = '\0';
        char *he = strstr(raw, "\r\n\r\n");
        if (he) { header_end = (int)(he - raw) + 4; break; }
    }
    if (total <= 0) return -1;
    if (header_end < 0) header_end = total;

    /* Durum satiri */
    int status = 0;
    {
        char *sp = strchr(raw, ' ');
        if (sp) status = atoi(sp + 1);
    }
    if (resp) {
        resp->status = status;
        int hlen = header_end < (int)sizeof(resp->headers) ? header_end : (int)sizeof(resp->headers)-1;
        memcpy(resp->headers, raw, hlen);
        resp->headers[hlen] = '\0';
        /* Satir satir baslik ayristir */
        char *p = raw;
        char *line_end;
        while (p < raw + header_end && (line_end = strstr(p, "\r\n")) != NULL) {
            if (line_end == p) break;           /* bos satir: baslik sonu */
            parse_header_line(resp, p);
            p = line_end + 2;
        }
    }

    /* Govde */
    int body_have = total - header_end;
    if (body && bodylen > 0) {
        int bn = body_have < bodylen - 1 ? body_have : bodylen - 1;
        if (bn > 0) memcpy(body, raw + header_end, bn);
        body[bn] = '\0';

        /* Content-Length varsa eksik kismi tamamla (sinirli) */
        long cl = -1;
        if (resp && resp->headers[0]) {
            const char *clh = NULL;
            /* basliklari kucuk/buyuk harf duyarsiz ara */
            const char *s = resp->headers;
            while ((s = strchr(s, '\n')) != NULL) {
                s++;
                if (!strncasecmp(s, "Content-Length:", 15)) { clh = s + 15; break; }
            }
            if (clh) cl = atol(clh);
        }
        if (cl > 0 && bn < cl && bn < bodylen - 1) {
            while (bn < (int)cl && bn < bodylen - 1) {
                int n = sentinel_net_conn_read(c, body + bn, bodylen - 1 - bn, idle_ms);
                if (n <= 0) break;
                bn += n;
            }
            body[bn] = '\0';
        }
    }
    return 0;
}

int sentinel_net_http_request(const char *ip, int port, int tls,
                     const char *method, const char *path,
                     const char *host_header, const char *extra_headers,
                     int timeout_ms, char *body, int bodylen, CamHttpResp *resp) {
    if (body && bodylen > 0) body[0] = '\0';
    if (resp) memset(resp, 0, sizeof(*resp));

    CamConn c;
    if (sentinel_net_conn_open(&c, ip, port, timeout_ms, tls) != 0) return -1;

    char req[2048];
    int host_port = (tls && port == 443) || (!tls && port == 80) ? 0 : 1;
    char hostbuf[160];
    if (host_header && host_header[0]) snprintf(hostbuf, sizeof(hostbuf), "%s", host_header);
    else if (host_port) snprintf(hostbuf, sizeof(hostbuf), "%s:%d", ip, port);
    else snprintf(hostbuf, sizeof(hostbuf), "%s", ip);

    snprintf(req, sizeof(req),
             "%s %s HTTP/1.1\r\n"
             "Host: %s\r\n"
             "User-Agent: Mozilla/5.0\r\n"
             "Accept: */*\r\n"
             "Connection: close\r\n"
             "%s"
             "\r\n",
             method ? method : "GET", (path && path[0]) ? path : "/",
             hostbuf, extra_headers ? extra_headers : "");

    if (sentinel_net_conn_write(&c, req, (int)strlen(req), timeout_ms) <= 0) {
        sentinel_net_conn_close(&c);
        return -1;
    }
    int r = read_response(&c, body, bodylen, resp);
    sentinel_net_conn_close(&c);
    return r;
}

int sentinel_net_wwwauth_is_digest(const char *www_auth) {
    return www_auth && strcasestr(www_auth, "digest") != NULL;
}

/* www_auth icinden parametre degerini cikar (tirnakli veya degil). */
static void digest_param(const char *hdr, const char *key, char *out, int outlen) {
    out[0] = '\0';
    const char *p = hdr;
    int kl = (int)strlen(key);
    while ((p = strcasestr(p, key)) != NULL) {
        const char *q = p + kl;
        while (*q == ' ' || *q == '=') q++;
        if (*q == '"') {
            q++;
            const char *e = strchr(q, '"');
            if (e) {
                int n = (int)(e - q);
                if (n >= outlen) n = outlen - 1;
                memcpy(out, q, n); out[n] = '\0';
                return;
            }
        } else {
            int n = 0;
            while (q[n] && q[n] != ',' && q[n] != ' ' && q[n] != '\r' && q[n] != '\n' && n < outlen - 1) { out[n] = q[n]; n++; }
            out[n] = '\0';
            if (n) return;
        }
        p = q;
    }
}

void sentinel_net_http_digest_header(const char *user, const char *pass,
                            const char *www_auth,
                            const char *method, const char *uri,
                            char *out, int outlen) {
    char realm[128], nonce[128], qop[64], opaque[128], algorithm[32];
    digest_param(www_auth, "realm", realm, sizeof(realm));
    digest_param(www_auth, "nonce", nonce, sizeof(nonce));
    digest_param(www_auth, "qop", qop, sizeof(qop));
    digest_param(www_auth, "opaque", opaque, sizeof(opaque));
    digest_param(www_auth, "algorithm", algorithm, sizeof(algorithm));

    char ha1[33], ha2[33], nc[16], cnonce[40];
    sentinel_net_make_nonce(cnonce, 24);
    snprintf(nc, sizeof(nc), "00000001");

    {
        char buf[512];
        snprintf(buf, sizeof(buf), "%s:%s:%s", user ? user : "", realm, pass ? pass : "");
        sentinel_net_md5_hex(buf, strlen(buf), ha1);
    }
    {
        char buf[512];
        snprintf(buf, sizeof(buf), "%s:%s", method ? method : "GET", uri ? uri : "/");
        sentinel_net_md5_hex(buf, strlen(buf), ha2);
    }

    char response[33];
    if (qop[0] && strcasestr(qop, "auth")) {
        char buf[1024];
        snprintf(buf, sizeof(buf), "%s:%s:%s:%s:%s:%s",
                 ha1, nonce, nc, cnonce, "auth", ha2);
        sentinel_net_md5_hex(buf, strlen(buf), response);
        snprintf(out, outlen,
                 "Authorization: Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", "
                 "uri=\"%s\", qop=auth, nc=%s, cnonce=\"%s\", response=\"%s\"%s%s%s\r\n",
                 user ? user : "", realm, nonce, uri ? uri : "/", nc, cnonce, response,
                 opaque[0] ? ", opaque=\"" : "", opaque[0] ? opaque : "",
                 opaque[0] ? "\"" : "");
    } else {
        char buf[1024];
        snprintf(buf, sizeof(buf), "%s:%s:%s", ha1, nonce, ha2);
        sentinel_net_md5_hex(buf, strlen(buf), response);
        snprintf(out, outlen,
                 "Authorization: Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", "
                 "uri=\"%s\", response=\"%s\"%s%s%s\r\n",
                 user ? user : "", realm, nonce, uri ? uri : "/", response,
                 opaque[0] ? ", opaque=\"" : "", opaque[0] ? opaque : "",
                 opaque[0] ? "\"" : "");
    }
}

