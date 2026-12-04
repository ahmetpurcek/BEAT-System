/*
 * cve_db.c — SONAR çevrimdışı CVE eşleştirme motoru
 *
 * Saf C11, sıfır harici bağımlılık:
 *   - assets/cve_db.tsv (çalıştırılabilir dosya konumu / CWD üzerinden)
 *   - opsiyonel ASHWIRE_CVE_DB ortam değişkeni
 *   - opsiyonel ~/.config/ashwire/cve_db.tsv kullanıcı ekleme katmanı
 *   - semantik sürüm ayrıştırıcı (1.2.3.4, OpenSSH pN, 1-2 harf soneki,
 *     dağıtım etiketlerinin temizlenmesi)
 *   - ',' (AND) ve '||' (OR) destekli sürüm aralığı değerlendirici
 */
#include "cve_db.h"
#include "platform.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

/* ================= Sabitler & Dahili Yapılar ================= */

typedef struct {
    char  product_aliases[128]; /* '|' ile ayrılmış, küçük harf */
    char  service_hints[96];    /* '*' veya '|' ile ayrılmış, küçük harf */
    char  version_range[160];
    char  cve_id[24];
    float cvss;
    char  severity[12];
    char  description[256];
    char  recommendation[256];
} CveRule;

typedef struct {
    int  nums[4];       /* major.minor.patch.build */
    int  num_count;
    int  patch_p;       /* OpenSSH "p1" -> 1, yoksa -1 */
    int  letter_val;    /* OpenSSL/ProFTPD "a".."zz" -> 1.., yoksa 0 */
    int  prerelease;    /* alpha=-3, beta=-2, rc=-1, release=0 */
    int  valid;
} SemVer;

static platform_mutex_t g_db_lock;
static int              g_db_lock_ready = 0;
static CveRule         *g_rules = NULL;
static int              g_rule_count = 0;
static int              g_rule_cap = 0;
static CveDbInfo        g_info;

/* ================= Yardımcılar ================= */

static void copy_str(char *dst, size_t n, const char *src) {
    if (!dst || n == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t len = strlen(src);
    if (len >= n) len = n - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static char *trim_inplace(char *s) {
    if (!s) return s;
    while (*s && (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')) s++;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' ||
                     s[n - 1] == '\r' || s[n - 1] == '\n'))
        s[--n] = '\0';
    return s;
}

static void to_lower_copy(char *dst, size_t n, const char *src) {
    if (!dst || n == 0) return;
    size_t i = 0;
    if (src) {
        for (; src[i] && i + 1 < n; i++)
            dst[i] = (char)tolower((unsigned char)src[i]);
    }
    dst[i] = '\0';
}

const char *cve_db_severity_from_cvss(float cvss) {
    if (cvss >= 9.0f) return "CRITICAL";
    if (cvss >= 7.0f) return "HIGH";
    if (cvss >= 4.0f) return "MEDIUM";
    return "LOW";
}

/* ================= Semantik Sürüm Ayrıştırıcı ================= */

/*
 * Kabul edilen gerçek dünya biçimleri:
 *   "8.9p1", "9.8p1-3ubuntu0.6", "2.4.49", "1.18.0", "v1.28.2",
 *   "10.6.12-MariaDB-0ubuntu0.22.04.1", "1.3.6b", "1.0.2zd",
 *   "9.18.20-1~deb12u1", "2.442", "2024.84", "3.0.0-rc1"
 */
static int parse_semver(const char *raw, SemVer *out) {
    memset(out, 0, sizeof(*out));
    out->patch_p = -1;
    if (!raw) return 0;

    const char *p = raw;
    while (*p == ' ' || *p == '\t') p++;
    if ((*p == 'v' || *p == 'V') && isdigit((unsigned char)p[1])) p++;

    if (!isdigit((unsigned char)*p)) return 0;

    int count = 0;
    while (count < 4 && isdigit((unsigned char)*p)) {
        long v = 0;
        while (isdigit((unsigned char)*p)) {
            if (v < 1000000L) v = v * 10 + (*p - '0');
            p++;
        }
        out->nums[count++] = (int)v;
        if (*p == '.' && isdigit((unsigned char)p[1])) {
            p++;
        } else {
            break;
        }
    }
    if (count == 0) return 0;
    out->num_count = count;

    /* OpenSSH portable patchlevel: "p1", "p2", ... */
    if ((*p == 'p' || *p == 'P') && isdigit((unsigned char)p[1])) {
        p++;
        long pv = 0;
        while (isdigit((unsigned char)*p)) {
            if (pv < 100000L) pv = pv * 10 + (*p - '0');
            p++;
        }
        out->patch_p = (int)pv;
    } else if (isalpha((unsigned char)*p)) {
        /* Tek/iki harfli yama soneki (örn. ProFTPD 1.3.6b, OpenSSL 1.0.2zd) */
        const char *ls = p;
        while (isalpha((unsigned char)*p)) p++;
        size_t llen = (size_t)(p - ls);
        if (llen == 1) {
            out->letter_val = (tolower((unsigned char)ls[0]) - 'a') + 1;
        } else if (llen == 2) {
            int c1 = (tolower((unsigned char)ls[0]) - 'a') + 1;
            int c2 = (tolower((unsigned char)ls[1]) - 'a') + 1;
            out->letter_val = c1 * 26 + c2;
        } else if (strncasecmp(ls, "alpha", 5) == 0) {
            out->prerelease = -3;
        } else if (strncasecmp(ls, "beta", 4) == 0) {
            out->prerelease = -2;
        } else if (strncasecmp(ls, "rc", 2) == 0) {
            out->prerelease = -1;
        }
    }

    /* "-alpha", "-beta", "-rc" ön-sürüm kontrolü (dağıtım eki değilse) */
    if (*p == '-') {
        if (strncasecmp(p + 1, "alpha", 5) == 0)      out->prerelease = -3;
        else if (strncasecmp(p + 1, "beta", 4) == 0)  out->prerelease = -2;
        else if (strncasecmp(p + 1, "rc", 2) == 0)    out->prerelease = -1;
    }

    out->valid = 1;
    return 1;
}

static int cmp_semver(const SemVer *a, const SemVer *b) {
    for (int i = 0; i < 4; i++) {
        if (a->nums[i] != b->nums[i])
            return (a->nums[i] < b->nums[i]) ? -1 : 1;
    }
    /* OpenSSH pN: ikisinden biri pN taşıyorsa ve diğeri taşımıyorsa
     * "9.8" ile "9.8p1" karşılaştırmasında pN eksik olanı 0 kabul et. */
    if (a->patch_p >= 0 || b->patch_p >= 0) {
        int ap = (a->patch_p >= 0) ? a->patch_p : 0;
        int bp = (b->patch_p >= 0) ? b->patch_p : 0;
        if (ap != bp) return (ap < bp) ? -1 : 1;
    }
    if (a->letter_val != b->letter_val)
        return (a->letter_val < b->letter_val) ? -1 : 1;
    if (a->prerelease != b->prerelease)
        return (a->prerelease < b->prerelease) ? -1 : 1;
    return 0;
}

/* Tek atomik koşulu değerlendirir: "<9.8p1", ">=8.5p1", "=2.4.49", "2.4.49", "1.0-2.0" */
static int eval_constraint(const SemVer *v, const char *raw_term) {
    char buf[96];
    copy_str(buf, sizeof(buf), raw_term);
    char *t = trim_inplace(buf);
    if (!*t) return 0;

    enum { OP_EQ = 0, OP_NE, OP_LT, OP_LE, OP_GT, OP_GE } op = OP_EQ;
    int explicit_op = 1;

    if (strncmp(t, "<=", 2) == 0)      { op = OP_LE; t += 2; }
    else if (strncmp(t, ">=", 2) == 0) { op = OP_GE; t += 2; }
    else if (strncmp(t, "!=", 2) == 0) { op = OP_NE; t += 2; }
    else if (strncmp(t, "==", 2) == 0) { op = OP_EQ; t += 2; }
    else if (t[0] == '<')              { op = OP_LT; t += 1; }
    else if (t[0] == '>')              { op = OP_GT; t += 1; }
    else if (t[0] == '=')              { op = OP_EQ; t += 1; }
    else                               { explicit_op = 0; }

    t = trim_inplace(t);

    /* Operatörsüz "a-b" aralık biçimi desteği */
    if (!explicit_op) {
        char *dash = strchr(t, '-');
        if (dash && dash > t && isdigit((unsigned char)dash[1])) {
            *dash = '\0';
            SemVer lo, hi;
            if (!parse_semver(t, &lo) || !parse_semver(dash + 1, &hi))
                return 0;
            return cmp_semver(v, &lo) >= 0 && cmp_semver(v, &hi) <= 0;
        }
    }

    SemVer rhs;
    if (!parse_semver(t, &rhs)) return 0;
    int c = cmp_semver(v, &rhs);

    switch (op) {
    case OP_EQ: return c == 0;
    case OP_NE: return c != 0;
    case OP_LT: return c < 0;
    case OP_LE: return c <= 0;
    case OP_GT: return c > 0;
    case OP_GE: return c >= 0;
    }
    return 0;
}

/* Virgülle ayrılmış VE (AND) bloğunu değerlendirir. */
static int eval_and_clause(const SemVer *v, const char *clause) {
    char buf[160];
    copy_str(buf, sizeof(buf), clause);
    char *p = buf;
    int any = 0;
    while (p && *p) {
        char *comma = strchr(p, ',');
        if (comma) *comma = '\0';
        char *term = trim_inplace(p);
        if (*term) {
            any = 1;
            if (!eval_constraint(v, term)) return 0;
        }
        p = comma ? comma + 1 : NULL;
    }
    return any;
}

int cve_db_version_in_range(const char *version, const char *range_expr) {
    if (!version || !version[0] || !range_expr || !range_expr[0]) return 0;
    SemVer v;
    if (!parse_semver(version, &v)) return 0;

    char expr[256];
    copy_str(expr, sizeof(expr), range_expr);
    char *p = expr;
    while (p && *p) {
        char *or_pos = strstr(p, "||");
        if (or_pos) *or_pos = '\0';
        if (eval_and_clause(&v, p)) return 1;
        p = or_pos ? or_pos + 2 : NULL;
    }
    return 0;
}

/* ================= Ürün & Servis Eşleştirici ================= */

/*
 * Bir ürün adının (küçük harf) kuralın '|' ile ayrılmış takma adlarından
 * biriyle eşleşip eşleşmediğini kontrol eder.
 *
 * Yanlış pozitifleri önlemek için:
 *   - Önce tam eşitlik veya "alias/" / "alias " öneki kontrol edilir.
 *   - "apache" kuralı "apache tomcat" veya "apache-coyote" ile eşleşmez.
 */
static int product_matches_aliases(const char *prod_lo, const char *aliases_lo) {
    if (!prod_lo || !prod_lo[0] || !aliases_lo || !aliases_lo[0]) return 0;

    char buf[128];
    copy_str(buf, sizeof(buf), aliases_lo);
    char *p = buf;
    while (p && *p) {
        char *bar = strchr(p, '|');
        if (bar) *bar = '\0';
        char *al = trim_inplace(p);
        size_t alen = strlen(al);
        if (alen > 0) {
            if (strcmp(prod_lo, al) == 0) return 1;

            /* "apache" vs "apache tomcat" / "apache-coyote" çakışmasını engelle */
            if (strcmp(al, "apache") == 0 &&
                (strstr(prod_lo, "tomcat") != NULL ||
                 strstr(prod_lo, "coyote") != NULL)) {
                p = bar ? bar + 1 : NULL;
                continue;
            }

            /* Önek eşleşmesi: sonraki karakter ayırıcı olmalı */
            if (strncmp(prod_lo, al, alen) == 0) {
                char nxt = prod_lo[alen];
                if (nxt == '\0' || nxt == ' ' || nxt == '/' || nxt == '_' ||
                    nxt == '-' || nxt == '(')
                    return 1;
            }

            /* Kelime sınırı içinde geçiş (örn. "microsoft-iis" içinde "iis"
             * veya "bind/isc dns" içinde "bind"; en az 4 harf) */
            if (alen >= 4) {
                const char *hit = strstr(prod_lo, al);
                if (hit) {
                    int left_ok = (hit == prod_lo) ||
                                  !isalnum((unsigned char)hit[-1]);
                    char rc = hit[alen];
                    int right_ok = (rc == '\0') ||
                                   !isalnum((unsigned char)rc);
                    if (left_ok && right_ok) return 1;
                }
            }
        }
        p = bar ? bar + 1 : NULL;
    }
    return 0;
}

static int service_matches_hints(const char *svc_lo, const char *hints_lo) {
    if (!hints_lo || !hints_lo[0] || strcmp(hints_lo, "*") == 0) return 1;
    /* Servis bilinmiyorsa (standart dışı port) ürünü reddetme */
    if (!svc_lo || !svc_lo[0] || strcmp(svc_lo, "unknown") == 0) return 1;

    char buf[96];
    copy_str(buf, sizeof(buf), hints_lo);
    char *p = buf;
    while (p && *p) {
        char *bar = strchr(p, '|');
        if (bar) *bar = '\0';
        char *h = trim_inplace(p);
        if (strcmp(h, "*") == 0 || strcmp(h, svc_lo) == 0) return 1;
        p = bar ? bar + 1 : NULL;
    }
    return 0;
}

/* ================= TSV Yükleyici ================= */

static void db_clear_locked(void) {
    free(g_rules);
    g_rules = NULL;
    g_rule_count = 0;
    g_rule_cap = 0;
    memset(&g_info, 0, sizeof(g_info));
}

static int db_push_rule_locked(const CveRule *r, int allow_override) {
    /* Aynı (product_aliases ilk takma ad + cve_id) varsa kullanıcı katmanı
     * üstüne yazabilsin, ana dosyada mükerrer oluşmasın. */
    const char *rbar = strchr(r->product_aliases, '|');
    size_t rlen = rbar ? (size_t)(rbar - r->product_aliases)
                       : strlen(r->product_aliases);

    for (int i = 0; i < g_rule_count; i++) {
        if (strcmp(g_rules[i].cve_id, r->cve_id) != 0) continue;
        const char *ebar = strchr(g_rules[i].product_aliases, '|');
        size_t elen = ebar ? (size_t)(ebar - g_rules[i].product_aliases)
                           : strlen(g_rules[i].product_aliases);
        if (elen == rlen &&
            strncasecmp(g_rules[i].product_aliases, r->product_aliases, rlen) == 0) {
            if (allow_override) g_rules[i] = *r;
            return 1;
        }
    }

    if (g_rule_count >= g_rule_cap) {
        int nc = (g_rule_cap == 0) ? 128 : g_rule_cap * 2;
        CveRule *nr = (CveRule *)realloc(g_rules, (size_t)nc * sizeof(CveRule));
        if (!nr) return 0;
        g_rules = nr;
        g_rule_cap = nc;
    }
    g_rules[g_rule_count++] = *r;
    return 1;
}

static int db_parse_file_locked(const char *path, int is_user_layer) {
    FILE *fp = fopen(path, "r");
    if (!fp) return -1;

    char line[1024];
    int added = 0;
    while (fgets(line, sizeof(line), fp)) {
        char *nl = strpbrk(line, "\r\n");
        if (nl) *nl = '\0';

        char *s = line;
        while (*s == ' ' || *s == '\t') s++;
        if (!*s) continue;
        if (*s == '#') {
            if (!is_user_layer && strncmp(s, "# version:", 10) == 0) {
                char *v = trim_inplace(s + 10);
                copy_str(g_info.version, sizeof(g_info.version), v);
            }
            continue;
        }

        /* 8 TAB-ayrımlı sütun */
        char *cols[8];
        int nc = 0;
        char *cur = line;
        while (nc < 8 && cur) {
            cols[nc++] = cur;
            char *tab = strchr(cur, '\t');
            if (tab) {
                *tab = '\0';
                cur = tab + 1;
            } else {
                cur = NULL;
            }
        }
        if (nc != 8) {
            g_info.parse_errors++;
            continue;
        }

        for (int i = 0; i < 8; i++) cols[i] = trim_inplace(cols[i]);
        if (!cols[0][0] || !cols[2][0] || !cols[3][0]) {
            g_info.parse_errors++;
            continue;
        }

        char *endp = NULL;
        float cvss = strtof(cols[4], &endp);
        if (endp == cols[4] || cvss < 0.0f || cvss > 10.0f) {
            g_info.parse_errors++;
            continue;
        }

        CveRule r;
        memset(&r, 0, sizeof(r));
        to_lower_copy(r.product_aliases, sizeof(r.product_aliases), cols[0]);
        to_lower_copy(r.service_hints, sizeof(r.service_hints),
                      cols[1][0] ? cols[1] : "*");
        copy_str(r.version_range, sizeof(r.version_range), cols[2]);
        copy_str(r.cve_id, sizeof(r.cve_id), cols[3]);
        r.cvss = cvss;
        if (cols[5][0])
            copy_str(r.severity, sizeof(r.severity), cols[5]);
        else
            copy_str(r.severity, sizeof(r.severity), cve_db_severity_from_cvss(cvss));
        copy_str(r.description, sizeof(r.description), cols[6]);
        copy_str(r.recommendation, sizeof(r.recommendation), cols[7]);

        if (db_push_rule_locked(&r, is_user_layer)) added++;
    }

    fclose(fp);
    return added;
}

/* Çalıştırılabilir dosyanın klasörünü /proc/self/exe üzerinden çözer. */
static int get_exe_dir(char *out, size_t n) {
    ssize_t len = readlink("/proc/self/exe", out, n - 1);
    if (len <= 0 || (size_t)len >= n) return 0;
    out[len] = '\0';
    char *slash = strrchr(out, '/');
    if (!slash) return 0;
    slash[1] = '\0';
    return 1;
}

static int find_main_db_path(char *out, size_t n) {
    const char *env_path = getenv("ASHWIRE_CVE_DB");
    if (env_path && env_path[0] && access(env_path, R_OK) == 0) {
        copy_str(out, n, env_path);
        return 1;
    }

    char exe_dir[512];
    char cand[640];
    if (get_exe_dir(exe_dir, sizeof(exe_dir))) {
        snprintf(cand, sizeof(cand), "%s../assets/cve_db.tsv", exe_dir);
        if (access(cand, R_OK) == 0) { copy_str(out, n, cand); return 1; }

        snprintf(cand, sizeof(cand), "%sassets/cve_db.tsv", exe_dir);
        if (access(cand, R_OK) == 0) { copy_str(out, n, cand); return 1; }
    }

    static const char *const rels[] = {
        "assets/cve_db.tsv",
        "../assets/cve_db.tsv"
    };
    for (int i = 0; i < (int)(sizeof(rels) / sizeof(rels[0])); i++) {
        if (access(rels[i], R_OK) == 0) {
            copy_str(out, n, rels[i]);
            return 1;
        }
    }
    return 0;
}

static int db_reload_locked(void) {
    db_clear_locked();

    char main_path[256] = {0};
    if (find_main_db_path(main_path, sizeof(main_path))) {
        int n = db_parse_file_locked(main_path, 0);
        if (n >= 0) {
            g_info.loaded = 1;
            copy_str(g_info.source_path, sizeof(g_info.source_path), main_path);
        }
    }

    /* Kullanıcı ekleme / geçersiz kılma katmanı: ~/.config/ashwire/cve_db.tsv */
    const char *home = getenv("HOME");
    if (home && home[0]) {
        char upath[320];
        snprintf(upath, sizeof(upath), "%s/.config/ashwire/cve_db.tsv", home);
        if (access(upath, R_OK) == 0) {
            int un = db_parse_file_locked(upath, 1);
            if (un > 0) {
                g_info.loaded = 1;
                g_info.user_rule_count = un;
                copy_str(g_info.user_path, sizeof(g_info.user_path), upath);
            }
        }
    }

    g_info.rule_count = g_rule_count;
    if (!g_info.version[0] && g_info.loaded)
        copy_str(g_info.version, sizeof(g_info.version), "custom");
    return g_info.loaded ? g_rule_count : -1;
}

/* ================= Public API ================= */

int cve_db_init(void) {
    if (!g_db_lock_ready) {
        platform_mutex_init(&g_db_lock);
        g_db_lock_ready = 1;
    }
    platform_mutex_lock(&g_db_lock);
    int rc = db_reload_locked();
    platform_mutex_unlock(&g_db_lock);
    return rc;
}

void cve_db_cleanup(void) {
    if (!g_db_lock_ready) return;
    platform_mutex_lock(&g_db_lock);
    db_clear_locked();
    platform_mutex_unlock(&g_db_lock);
    platform_mutex_destroy(&g_db_lock);
    g_db_lock_ready = 0;
}

int cve_db_reload(void) {
    if (!g_db_lock_ready) return cve_db_init();
    platform_mutex_lock(&g_db_lock);
    int rc = db_reload_locked();
    platform_mutex_unlock(&g_db_lock);
    return rc;
}

int cve_db_load_file(const char *path) {
    if (!path || !path[0]) return -1;
    if (!g_db_lock_ready) {
        platform_mutex_init(&g_db_lock);
        g_db_lock_ready = 1;
    }
    platform_mutex_lock(&g_db_lock);
    db_clear_locked();
    int n = db_parse_file_locked(path, 0);
    if (n >= 0) {
        g_info.loaded = 1;
        g_info.rule_count = g_rule_count;
        copy_str(g_info.source_path, sizeof(g_info.source_path), path);
        if (!g_info.version[0])
            copy_str(g_info.version, sizeof(g_info.version), "custom");
    }
    int rc = (n >= 0) ? g_rule_count : -1;
    platform_mutex_unlock(&g_db_lock);
    return rc;
}

void cve_db_get_info(CveDbInfo *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!g_db_lock_ready) return;
    platform_mutex_lock(&g_db_lock);
    *out = g_info;
    platform_mutex_unlock(&g_db_lock);
}

/* Eşleşen kuralı CVSS azalan sırayla ekler, cve_id bazında tekilleştirir. */
static void collect_matches_locked(const char *prod_raw, const char *svc_raw,
                                   const char *ver_raw,
                                   VulnerabilityNote *out, int *found,
                                   int max_out) {
    if (!prod_raw || !prod_raw[0] || !ver_raw || !ver_raw[0]) return;
    SemVer v;
    if (!parse_semver(ver_raw, &v)) return;

    char prod_lo[96], svc_lo[48];
    to_lower_copy(prod_lo, sizeof(prod_lo), prod_raw);
    to_lower_copy(svc_lo, sizeof(svc_lo), svc_raw ? svc_raw : "");

    for (int i = 0; i < g_rule_count; i++) {
        const CveRule *r = &g_rules[i];
        if (!product_matches_aliases(prod_lo, r->product_aliases)) continue;
        if (!service_matches_hints(svc_lo, r->service_hints)) continue;
        if (!cve_db_version_in_range(ver_raw, r->version_range)) continue;

        /* Aynı CVE zaten eklendiyse atla */
        int dup = 0;
        for (int k = 0; k < *found; k++) {
            if (strcmp(out[k].cve_id, r->cve_id) == 0) { dup = 1; break; }
        }
        if (dup) continue;

        VulnerabilityNote note;
        memset(&note, 0, sizeof(note));
        copy_str(note.cve_id, sizeof(note.cve_id), r->cve_id);
        copy_str(note.description, sizeof(note.description), r->description);
        copy_str(note.severity, sizeof(note.severity), r->severity);
        copy_str(note.recommendation, sizeof(note.recommendation), r->recommendation);
        copy_str(note.affected_range, sizeof(note.affected_range), r->version_range);
        note.cvss = r->cvss;

        /* CVSS azalan sırayla yerleştir (max_out dolduysa daha düşük puanlıyı değiştir) */
        if (*found < max_out) {
            int pos = *found;
            while (pos > 0 && out[pos - 1].cvss < note.cvss) {
                out[pos] = out[pos - 1];
                pos--;
            }
            out[pos] = note;
            (*found)++;
        } else if (max_out > 0 && note.cvss > out[max_out - 1].cvss) {
            int pos = max_out - 1;
            while (pos > 0 && out[pos - 1].cvss < note.cvss) {
                out[pos] = out[pos - 1];
                pos--;
            }
            out[pos] = note;
        }
    }
}

/*
 * extra_info / banner içindeki açık "Ürün/Sürüm" ikililerini (örn.
 * "X-Powered-By: PHP/8.1.2" veya "OpenSSL/1.1.1k") yakalar.
 * Yalnızca "/" sonrası rakamla başlayan kesin belirteçler işlenir.
 */
static void scan_extra_tokens_locked(const char *extra, const char *svc_raw,
                                     VulnerabilityNote *out, int *found,
                                     int max_out) {
    if (!extra || !extra[0]) return;
    const char *p = extra;
    while (*p) {
        while (*p && (*p == ' ' || *p == '\t' || *p == ';' || *p == ',' ||
                      *p == '(' || *p == ')' || *p == ':'))
            p++;
        if (!*p) break;
        const char *start = p;
        while (*p && *p != ' ' && *p != '\t' && *p != ';' && *p != ',' &&
               *p != '(' && *p != ')' && *p != '\r' && *p != '\n')
            p++;
        size_t len = (size_t)(p - start);
        if (len >= 4 && len < 96) {
            char tok[96];
            memcpy(tok, start, len);
            tok[len] = '\0';
            char *slash = strchr(tok, '/');
            if (slash && slash > tok && isdigit((unsigned char)slash[1])) {
                *slash = '\0';
                collect_matches_locked(tok, svc_raw, slash + 1,
                                       out, found, max_out);
            }
        }
    }
}

int cve_db_match(const char *product, const char *service,
                 const char *version, const char *extra_info,
                 VulnerabilityNote *out, int max_out) {
    if (!out || max_out <= 0) return 0;
    if (!g_db_lock_ready) cve_db_init();

    int found = 0;
    platform_mutex_lock(&g_db_lock);
    if (g_rule_count > 0) {
        collect_matches_locked(product, service, version, out, &found, max_out);
        if (extra_info && extra_info[0])
            scan_extra_tokens_locked(extra_info, service, out, &found, max_out);
    }
    platform_mutex_unlock(&g_db_lock);
    return found;
}
