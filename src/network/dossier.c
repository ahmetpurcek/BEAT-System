/*
 * dossier.c — DOSSIER Cihaz 360 Derece Risk Profili & Tek Tik Rapor Motoru
 *
 * Tum Ashwire motorlarini birlestirir:
 *  - arp_scanner, arp_block, WARDEN (IDS + Incident), SONAR (Port + CVE),
 *    ARBITER (Kural + Gozlem + Olaylar + Rate Limit), AEGIS (SOAR), ATLAS (Canli Hiz)
 *  - Kalici cihaz analist notlari (~/.config/ashwire/dossier_notes.conf)
 *  - Kendi icinde tam HTML (SVG grafik + yazdirilabilir PDF temasi + JS filtre),
 *    Markdown (.md) ve yapisal JSON (.json) tek tik rapor uretimi.
 */
#include "dossier.h"
#include "arp_block.h"
#include "atlas.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/* ===== Kalici Analist Notlari Durumu ===== */
static platform_mutex_t g_dos_lock;
static int              g_dos_inited = 0;
static DossierNoteEntry g_dos_notes[DOSSIER_MAX_NOTES];
static int              g_dos_note_n = 0;
static char             g_dos_note_path[320] = "";

/* ===== Yardimci: Kullanici Ev Dizini (sudo altinda gercek kullaniciyi bulur) ===== */
static void dos_resolve_user_home(char *out, size_t sz, uid_t *uid_out, gid_t *gid_out) {
    if (uid_out) *uid_out = getuid();
    if (gid_out) *gid_out = getgid();
    const char *sudo_u = getenv("SUDO_USER");
    if (geteuid() == 0 && sudo_u && sudo_u[0] && strcmp(sudo_u, "root") != 0) {
        struct passwd *pw = getpwnam(sudo_u);
        if (pw && pw->pw_dir && pw->pw_dir[0]) {
            snprintf(out, sz, "%s", pw->pw_dir);
            if (uid_out) *uid_out = pw->pw_uid;
            if (gid_out) *gid_out = pw->pw_gid;
            return;
        }
    }
    const char *home = getenv("HOME");
    if (home && home[0]) {
        snprintf(out, sz, "%s", home);
        return;
    }
    snprintf(out, sz, "/tmp");
}

static void dos_fix_owner(const char *path) {
    if (geteuid() != 0 || !path || !path[0]) return;
    const char *su = getenv("SUDO_UID");
    const char *sg = getenv("SUDO_GID");
    if (su && sg && su[0] && sg[0]) {
        uid_t u = (uid_t)strtoul(su, NULL, 10);
        gid_t g = (gid_t)strtoul(sg, NULL, 10);
        if (u > 0) {
            if (chown(path, u, g) != 0) { /* best effort */ }
        }
    }
}

static int dos_mkdir_p(const char *dir) {
    if (!dir || !dir[0]) return -1;
    char tmp[320];
    snprintf(tmp, sizeof(tmp), "%.315s", dir);
    size_t len = strlen(tmp);
    while (len > 1 && tmp[len - 1] == '/') tmp[--len] = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) == 0) dos_fix_owner(tmp);
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) == 0) {
        dos_fix_owner(tmp);
        return 0;
    }
    struct stat st;
    if (stat(tmp, &st) == 0 && S_ISDIR(st.st_mode)) return 0;
    return -1;
}

static void dos_sanitize_pipe(const char *in, char *out, size_t sz) {
    if (!out || sz == 0) return;
    size_t j = 0;
    for (size_t i = 0; in && in[i] && j + 1 < sz; i++) {
        char c = in[i];
        if (c == '\n' || c == '\r' || c == '|') c = ' ';
        out[j++] = c;
    }
    out[j] = '\0';
}

/* ===== Kalici Analist Notlari API ===== */
static void dos_load_notes_locked(void) {
    g_dos_note_n = 0;
    if (!g_dos_note_path[0]) return;
    FILE *fp = fopen(g_dos_note_path, "r");
    if (!fp) return;
    char line[512];
    while (fgets(line, sizeof(line), fp) && g_dos_note_n < DOSSIER_MAX_NOTES) {
        size_t l = strlen(line);
        while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
        if (l == 0 || line[0] == '#') continue;
        char *p1 = strchr(line, '|');
        if (!p1) continue;
        *p1++ = '\0';
        char *p2 = strchr(p1, '|');
        if (!p2) continue;
        *p2++ = '\0';
        if (!line[0]) continue;
        DossierNoteEntry *e = &g_dos_notes[g_dos_note_n++];
        snprintf(e->key, sizeof(e->key), "%.63s", line);
        snprintf(e->tag, sizeof(e->tag), "%.39s", p1);
        snprintf(e->note, sizeof(e->note), "%.255s", p2);
    }
    fclose(fp);
}

static int dos_save_notes_locked(void) {
    if (!g_dos_note_path[0]) return -1;
    FILE *fp = fopen(g_dos_note_path, "w");
    if (!fp) return -1;
    fprintf(fp, "# Ashwire DOSSIER Analist Notlari (key|tag|note)\n");
    for (int i = 0; i < g_dos_note_n; i++) {
        char k[64], t[40], n[256];
        dos_sanitize_pipe(g_dos_notes[i].key, k, sizeof(k));
        dos_sanitize_pipe(g_dos_notes[i].tag, t, sizeof(t));
        dos_sanitize_pipe(g_dos_notes[i].note, n, sizeof(n));
        if (k[0] && (t[0] || n[0])) fprintf(fp, "%s|%s|%s\n", k, t, n);
    }
    fclose(fp);
    dos_fix_owner(g_dos_note_path);
    return 0;
}

void dossier_init(void) {
    if (g_dos_inited) return;
    platform_mutex_init(&g_dos_lock);
    g_dos_inited = 1;

    char home[220];
    dos_resolve_user_home(home, sizeof(home), NULL, NULL);
    char cfg_dir[260];
    snprintf(cfg_dir, sizeof(cfg_dir), "%.210s/.config/ashwire", home);
    dos_mkdir_p(cfg_dir);
    snprintf(g_dos_note_path, sizeof(g_dos_note_path), "%.255s/dossier_notes.conf", cfg_dir);

    platform_mutex_lock(&g_dos_lock);
    dos_load_notes_locked();
    platform_mutex_unlock(&g_dos_lock);
}

void dossier_cleanup(void) {
    if (!g_dos_inited) return;
    platform_mutex_destroy(&g_dos_lock);
    g_dos_inited = 0;
}

int dossier_set_note(const char *key, const char *tag, const char *note) {
    if (!g_dos_inited) dossier_init();
    if (!key || !key[0]) return -1;

    char sk[64], st[40], sn[256];
    dos_sanitize_pipe(key, sk, sizeof(sk));
    dos_sanitize_pipe(tag ? tag : "", st, sizeof(st));
    dos_sanitize_pipe(note ? note : "", sn, sizeof(sn));

    platform_mutex_lock(&g_dos_lock);
    int idx = -1;
    for (int i = 0; i < g_dos_note_n; i++) {
        if (strcasecmp(g_dos_notes[i].key, sk) == 0) {
            idx = i;
            break;
        }
    }
    if (!st[0] && !sn[0]) {
        if (idx >= 0) {
            for (int j = idx; j + 1 < g_dos_note_n; j++) g_dos_notes[j] = g_dos_notes[j + 1];
            g_dos_note_n--;
        }
    } else {
        if (idx < 0) {
            if (g_dos_note_n >= DOSSIER_MAX_NOTES) {
                platform_mutex_unlock(&g_dos_lock);
                return -1;
            }
            idx = g_dos_note_n++;
        }
        snprintf(g_dos_notes[idx].key, sizeof(g_dos_notes[idx].key), "%.63s", sk);
        snprintf(g_dos_notes[idx].tag, sizeof(g_dos_notes[idx].tag), "%.39s", st);
        snprintf(g_dos_notes[idx].note, sizeof(g_dos_notes[idx].note), "%.255s", sn);
    }
    int rc = dos_save_notes_locked();
    platform_mutex_unlock(&g_dos_lock);
    return rc;
}

int dossier_get_note(const char *mac, const char *ip,
                     char *tag_out, size_t tag_sz,
                     char *note_out, size_t note_sz) {
    if (tag_out && tag_sz) tag_out[0] = '\0';
    if (note_out && note_sz) note_out[0] = '\0';
    if (!g_dos_inited) dossier_init();

    platform_mutex_lock(&g_dos_lock);
    int found = -1;
    if (mac && mac[0]) {
        for (int i = 0; i < g_dos_note_n; i++) {
            if (strcasecmp(g_dos_notes[i].key, mac) == 0) { found = i; break; }
        }
    }
    if (found < 0 && ip && ip[0]) {
        for (int i = 0; i < g_dos_note_n; i++) {
            if (strcmp(g_dos_notes[i].key, ip) == 0) { found = i; break; }
        }
    }
    if (found >= 0) {
        if (tag_out && tag_sz) snprintf(tag_out, tag_sz, "%s", g_dos_notes[found].tag);
        if (note_out && note_sz) snprintf(note_out, note_sz, "%s", g_dos_notes[found].note);
    }
    platform_mutex_unlock(&g_dos_lock);
    return (found >= 0) ? 1 : 0;
}

void dossier_default_report_dir(char *out, size_t sz) {
    char home[220];
    dos_resolve_user_home(home, sizeof(home), NULL, NULL);
    snprintf(out, sz, "%.210s/ashwire_reports", home);
}

void dossier_default_export_opts(DossierExportOpts *opts) {
    if (!opts) return;
    memset(opts, 0, sizeof(*opts));
    opts->format = DOSSIER_FMT_HTML;
    opts->scope  = DOSSIER_SCOPE_NETWORK;
    snprintf(opts->title, sizeof(opts->title), "Ashwire Ağ Güvenlik Denetim Raporu");
    const char *u = getenv("SUDO_USER");
    if (!u || !u[0]) u = getenv("USER");
    snprintf(opts->analyst, sizeof(opts->analyst), "%.60s",
             (u && u[0]) ? u : "Güvenlik Analisti");
    dossier_default_report_dir(opts->output_dir, sizeof(opts->output_dir));
    opts->inc_inventory       = 1;
    opts->inc_warden          = 1;
    opts->inc_sonar           = 1;
    opts->inc_arbiter         = 1;
    opts->inc_aegis           = 1;
    opts->inc_timeline        = 1;
    opts->inc_recommendations = 1;
    opts->inc_notes           = 1;
}

/* ===== Yardimci Isimlendiriciler & Zaman Cozumleme ===== */
const char *dossier_risk_label(DossierRiskGrade g) {
    switch (g) {
    case DOSSIER_RISK_CRITICAL: return "KRİTİK";
    case DOSSIER_RISK_HIGH:     return "YÜKSEK";
    case DOSSIER_RISK_MEDIUM:   return "ORTA";
    case DOSSIER_RISK_LOW:      return "DÜŞÜK";
    default:                    return "TEMİZ";
    }
}

const char *dossier_source_label(DossierSourceKind s) {
    switch (s) {
    case DOSSIER_SRC_WARDEN:  return "WARDEN";
    case DOSSIER_SRC_SONAR:   return "SONAR";
    case DOSSIER_SRC_ARBITER: return "ARBITER";
    case DOSSIER_SRC_AEGIS:   return "AEGIS";
    default:                  return "ENVANTER";
    }
}

const char *dossier_sev_label(int sev) {
    if (sev >= 4) return "KRİTİK";
    if (sev == 3) return "YÜKSEK";
    if (sev == 2) return "ORTA";
    if (sev == 1) return "DÜŞÜK";
    return "BİLGİ";
}

const char *dossier_killchain_label(int kc) {
    if (kc >= 3) return "C2 / Etki";
    if (kc == 2) return "Sızma / Erişim";
    return "Keşif";
}

static int dos_sev_rank(const char *s) {
    if (!s || !s[0]) return 1;
    if (strcasecmp(s, "KRITIK") == 0 || strcasecmp(s, "KRİTİK") == 0 ||
        strcasecmp(s, "CRITICAL") == 0) return 4;
    if (strcasecmp(s, "YUKSEK") == 0 || strcasecmp(s, "YÜKSEK") == 0 ||
        strcasecmp(s, "HIGH") == 0) return 3;
    if (strcasecmp(s, "ORTA") == 0 || strcasecmp(s, "MEDIUM") == 0) return 2;
    return 1;
}

static DossierRiskGrade dos_score_to_grade(int sc) {
    if (sc >= 80) return DOSSIER_RISK_CRITICAL;
    if (sc >= 60) return DOSSIER_RISK_HIGH;
    if (sc >= 35) return DOSSIER_RISK_MEDIUM;
    if (sc >= 15) return DOSSIER_RISK_LOW;
    return DOSSIER_RISK_CLEAN;
}

static void dos_fmt_hms(time_t ts, char *out, size_t sz) {
    if (ts <= 0) { snprintf(out, sz, "-"); return; }
    struct tm tm_s;
    if (localtime_r(&ts, &tm_s))
        snprintf(out, sz, "%02d:%02d:%02d", tm_s.tm_hour, tm_s.tm_min, tm_s.tm_sec);
    else
        snprintf(out, sz, "-");
}

static void dos_fmt_dt(time_t ts, char *out, size_t sz) {
    if (ts <= 0) { snprintf(out, sz, "-"); return; }
    struct tm tm_s;
    if (localtime_r(&ts, &tm_s))
        strftime(out, sz, "%Y-%m-%d %H:%M:%S", &tm_s);
    else
        snprintf(out, sz, "-");
}

static time_t dos_parse_ts_str(const char *s, time_t fallback) {
    if (!s || !s[0]) return fallback;
    int Y = 0, M = 0, D = 0, h = 0, m = 0, sec = 0;
    struct tm tm_s;
    localtime_r(&fallback, &tm_s);
    if (sscanf(s, "%d-%d-%d %d:%d:%d", &Y, &M, &D, &h, &m, &sec) == 6) {
        tm_s.tm_year = Y - 1900;
        tm_s.tm_mon  = M - 1;
        tm_s.tm_mday = D;
        tm_s.tm_hour = h;
        tm_s.tm_min  = m;
        tm_s.tm_sec  = sec;
        time_t t = mktime(&tm_s);
        return (t > 0) ? t : fallback;
    }
    if (sscanf(s, "%d:%d:%d", &h, &m, &sec) == 3) {
        tm_s.tm_hour = h;
        tm_s.tm_min  = m;
        tm_s.tm_sec  = sec;
        time_t t = mktime(&tm_s);
        return (t > 0) ? t : fallback;
    }
    return fallback;
}

static void dos_fmt_ids_flags(uint32_t f, char *out, size_t sz) {
    out[0] = '\0';
    if (!f) return;
    static const struct { uint32_t bit; const char *name; } map[] = {
        { IDS_F_SCAN,       "Port Taraması" },
        { IDS_F_SWEEP,      "Ağ Taraması" },
        { IDS_F_BRUTEFORCE, "Brute Force" },
        { IDS_F_FLOOD,      "Flood / DoS" },
        { IDS_F_MALWARE,    "Malware / Exploit" },
        { IDS_F_ARPSPOOF,   "ARP Spoof" },
        { IDS_F_DNS,        "DNS Anomali" },
        { IDS_F_TUNNEL,     "DNS Tünel / C2" },
        { IDS_F_CRED,       "Düz Metin Parola" },
        { IDS_F_DHCP,       "Rogue DHCP" },
    };
    size_t pos = 0;
    for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
        if (f & map[i].bit) {
            int n = snprintf(out + pos, sz - pos, "%s%s", pos ? ", " : "", map[i].name);
            if (n < 0 || pos + (size_t)n >= sz) break;
            pos += (size_t)n;
        }
    }
}

static void dos_append_reason(char *buf, size_t sz, const char *part) {
    if (!part || !part[0]) return;
    size_t len = strlen(buf);
    if (len + 4 >= sz) return;
    snprintf(buf + len, sz - len, "%s%s", len ? " · " : "", part);
}

static int dos_is_risky_port(int port, const char **why_out, const char **fix_out) {
    switch (port) {
    case 23:
        if (why_out) *why_out = "Telnet (23) şifresiz uzaktan erişim açık";
        if (fix_out) *fix_out = "Telnet servisini kapatın ve yalnızca anahtar tabanlı SSH (22) kullanın.";
        return 3;
    case 21:
        if (why_out) *why_out = "FTP (21) düz metin kimlik bilgisi riski";
        if (fix_out) *fix_out = "Düz FTP yerine SFTP/FTPS kullanın veya gereksizse servisi devre dışı bırakın.";
        return 2;
    case 445:
        if (why_out) *why_out = "SMB (445) yanal hareket / fidye yazılım yüzeyi";
        if (fix_out) *fix_out = "SMBv1'i kapatın, SMB imzalamayı zorunlu kılın ve 445 erişimini güvenilir VLAN ile sınırlayın.";
        return 3;
    case 3389:
        if (why_out) *why_out = "RDP (3389) kaba kuvvet ve zafiyet hedefi";
        if (fix_out) *fix_out = "NLA (Network Level Auth) açın, RDP'yi VPN arkasına alın ve hesap kilitleme politikası uygulayın.";
        return 3;
    case 5900:
        if (why_out) *why_out = "VNC (5900) zayıf kimlik doğrulama riski";
        if (fix_out) *fix_out = "VNC'yi yalnızca SSH tüneli üzerinden erişilebilir yapın ve güçlü parola zorunlu kılın.";
        return 2;
    case 6379:
        if (why_out) *why_out = "Redis (6379) ağa açık bellek içi veritabanı";
        if (fix_out) *fix_out = "Redis'i 127.0.0.1'e bağlayın, ACL/requirepass ve protected-mode etkinleştirin.";
        return 3;
    case 3306:
    case 5432:
    case 27017:
        if (why_out) *why_out = "Veritabanı portu doğrudan LAN'a açık";
        if (fix_out) *fix_out = "Veritabanı dinleyicisini yalnızca uygulama sunucusu IP'siyle güvenlik duvarından kısıtlayın.";
        return 2;
    default:
        return 0;
    }
}

/* ===== Snapshot Ayirma & Birlesim ===== */
DossierSnapshot *dossier_alloc_snapshot(void) {
    return (DossierSnapshot *)calloc(1, sizeof(DossierSnapshot));
}

void dossier_free_snapshot(DossierSnapshot *snap) {
    free(snap);
}

static DossierHost *dos_find_or_add_host(DossierSnapshot *out, const char *ip) {
    if (!out || !ip || !ip[0]) return NULL;
    for (int i = 0; i < out->host_count; i++) {
        if (strcmp(out->hosts[i].ip, ip) == 0) return &out->hosts[i];
    }
    if (out->host_count >= DOSSIER_MAX_HOSTS) return NULL;
    DossierHost *h = &out->hosts[out->host_count++];
    memset(h, 0, sizeof(*h));
    snprintf(h->ip, sizeof(h->ip), "%.45s", ip);
    snprintf(h->device_type, sizeof(h->device_type), "Ağ Cihazı");
    snprintf(h->ids_status, sizeof(h->ids_status), "TEMİZ");
    return h;
}

static void dos_push_timeline(DossierSnapshot *out, time_t ts, DossierSourceKind src,
                              int sev, const char *host_ip,
                              const char *title, const char *detail) {
    if (!out || out->timeline_count >= DOSSIER_MAX_TIMELINE) return;
    DossierTimelineEvent *e = &out->timeline[out->timeline_count++];
    memset(e, 0, sizeof(*e));
    e->ts = ts;
    dos_fmt_hms(ts, e->time_str, sizeof(e->time_str));
    e->source = src;
    e->severity = sev;
    snprintf(e->host_ip, sizeof(e->host_ip), "%.45s", (host_ip && host_ip[0]) ? host_ip : "*");
    snprintf(e->title, sizeof(e->title), "%.79s", title ? title : "");
    snprintf(e->detail, sizeof(e->detail), "%.191s", detail ? detail : "");
}

static void dos_push_rec(DossierSnapshot *out, int prio, const char *cat,
                         const char *host_ip, const char *title, const char *action) {
    if (!out || out->rec_count >= DOSSIER_MAX_RECS || !title || !title[0]) return;
    /* Tekrarlayan (host_ip + title) onerileri tekillestir */
    for (int i = 0; i < out->rec_count; i++) {
        if (strcmp(out->recs[i].host_ip, host_ip ? host_ip : "*") == 0 &&
            strcmp(out->recs[i].title, title) == 0) {
            if (prio > out->recs[i].priority) out->recs[i].priority = prio;
            return;
        }
    }
    DossierRec *r = &out->recs[out->rec_count++];
    r->priority = prio;
    snprintf(r->category, sizeof(r->category), "%.23s", cat ? cat : "GENEL");
    snprintf(r->host_ip, sizeof(r->host_ip), "%.45s", (host_ip && host_ip[0]) ? host_ip : "*");
    snprintf(r->title, sizeof(r->title), "%.95s", title);
    snprintf(r->action, sizeof(r->action), "%.255s", action ? action : "");
}

static int dos_cmp_host_risk(const void *pa, const void *pb) {
    const DossierHost *a = (const DossierHost *)pa;
    const DossierHost *b = (const DossierHost *)pb;
    if (b->risk_total != a->risk_total) return b->risk_total - a->risk_total;
    if (b->alert_total != a->alert_total) return b->alert_total - a->alert_total;
    if (b->vuln_total != a->vuln_total) return b->vuln_total - a->vuln_total;
    if (b->open_ports_total != a->open_ports_total) return b->open_ports_total - a->open_ports_total;
    return strcmp(a->ip, b->ip);
}

static int dos_cmp_timeline_desc(const void *pa, const void *pb) {
    const DossierTimelineEvent *a = (const DossierTimelineEvent *)pa;
    const DossierTimelineEvent *b = (const DossierTimelineEvent *)pb;
    if (b->ts != a->ts) return (b->ts > a->ts) ? 1 : -1;
    if (b->severity != a->severity) return b->severity - a->severity;
    return strcmp(a->title, b->title);
}

static int dos_cmp_rec_desc(const void *pa, const void *pb) {
    const DossierRec *a = (const DossierRec *)pa;
    const DossierRec *b = (const DossierRec *)pb;
    if (b->priority != a->priority) return b->priority - a->priority;
    return strcmp(a->host_ip, b->host_ip);
}

static int dos_cmp_cve_desc(const void *pa, const void *pb) {
    const DossierCve *a = (const DossierCve *)pa;
    const DossierCve *b = (const DossierCve *)pb;
    if (b->cvss > a->cvss) return 1;
    if (b->cvss < a->cvss) return -1;
    return strcmp(a->cve_id, b->cve_id);
}

static int dos_cmp_dom_desc(const void *pa, const void *pb) {
    const DossierDomain *a = (const DossierDomain *)pa;
    const DossierDomain *b = (const DossierDomain *)pb;
    if (b->blocked != a->blocked) return b->blocked - a->blocked;
    if (b->count != a->count) return (b->count > a->count) ? 1 : -1;
    return strcmp(a->domain, b->domain);
}

static int dos_ip_in_mon(const char *ip, const char mon_ips[][MAX_IP_LEN], int mon_count) {
    if (!ip || !ip[0] || !mon_ips) return 0;
    for (int i = 0; i < mon_count; i++) {
        if (strcmp(mon_ips[i], ip) == 0) return 1;
    }
    return 0;
}

void dossier_build_snapshot(const ScanResults *scan,
                            const char mon_ips[][MAX_IP_LEN], int mon_count,
                            int capture_all, const char *capture_ip,
                            DossierSnapshot *out) {
    if (!out) return;
    if (!g_dos_inited) dossier_init();

    memset(out, 0, sizeof(*out));
    time_t now = time(NULL);
    out->generated_at = now;
    out->mon_count    = mon_count;
    out->mitm_active  = (capture_all && mon_count > 0) || (capture_ip && capture_ip[0]);

    if (scan) {
        snprintf(out->network_range, sizeof(out->network_range), "%.31s", scan->network_range);
        snprintf(out->local_iface, sizeof(out->local_iface), "%.31s", scan->local_iface);
        snprintf(out->gateway_ip, sizeof(out->gateway_ip), "%.45s", scan->gateway_ip);
        snprintf(out->gateway_mac, sizeof(out->gateway_mac), "%.17s", scan->gateway_mac);
        snprintf(out->local_ip, sizeof(out->local_ip), "%.45s", scan->local_ip);
        snprintf(out->local_mac, sizeof(out->local_mac), "%.17s", scan->local_mac);
    }

    /* 1. Envanter cihazlari (arp_scanner) */
    if (scan) {
        for (int i = 0; i < scan->device_count; i++) {
            const Device *d = &scan->devices[i];
            if (!d->ip[0]) continue;
            DossierHost *h = dos_find_or_add_host(out, d->ip);
            if (!h) continue;
            snprintf(h->mac, sizeof(h->mac), "%.17s", d->mac);
            snprintf(h->vendor, sizeof(h->vendor), "%.63s", d->vendor);
            snprintf(h->hostname, sizeof(h->hostname), "%.63s", d->hostname);
            if (d->type[0]) snprintf(h->device_type, sizeof(h->device_type), "%.63s", d->type);
            h->discovered_at = d->discovered_at;
            h->last_seen     = d->last_seen;
            h->is_gateway    = d->is_gateway || (scan->gateway_ip[0] && strcmp(d->ip, scan->gateway_ip) == 0);
            h->is_local      = d->is_local || (scan->local_ip[0] && strcmp(d->ip, scan->local_ip) == 0);
            if (d->discovered_at > 0) {
                char det[160];
                snprintf(det, sizeof(det), "%.20s · %.48s · %.48s",
                         d->mac[0] ? d->mac : "-",
                         d->vendor[0] ? d->vendor : "Üretici bilinmiyor",
                         h->device_type);
                dos_push_timeline(out, d->discovered_at, DOSSIER_SRC_INVENTORY, 0,
                                  d->ip, "Cihaz ağda keşfedildi", det);
            }
        }
    }

    /* 2. Motor anlik goruntuleri (heap/static — stack tasmasini onler) */
    IdsHostThreatSnapshot *ids_hosts = (IdsHostThreatSnapshot *)calloc(1, sizeof(IdsHostThreatSnapshot));
    IdsGuiAlert           *ids_alerts = (IdsGuiAlert *)calloc(IDS_MAX_GUI_ALERTS, sizeof(IdsGuiAlert));
    IdsIncident           *ids_incs = (IdsIncident *)calloc(64, sizeof(IdsIncident));
    ArbiterObs            *arb_obs = (ArbiterObs *)calloc(256, sizeof(ArbiterObs));
    AegisEvent            *aeg_evs = (AegisEvent *)calloc(AEGIS_MAX_EVENTS, sizeof(AegisEvent));
    AtlasHostRate         *rates = (AtlasHostRate *)calloc(160, sizeof(AtlasHostRate));

    int ids_alert_n = ids_alerts ? ids_get_alerts_snapshot(ids_alerts, IDS_MAX_GUI_ALERTS) : 0;
    int ids_inc_n   = ids_incs ? ids_get_incidents_snapshot(ids_incs, 64) : 0;
    int arb_obs_n   = arb_obs ? arbiter_observations(arb_obs, 256) : 0;
    int aeg_ev_n    = aeg_evs ? aegis_get_events(aeg_evs, AEGIS_MAX_EVENTS) : 0;
    int rate_n      = rates ? atlas_get_host_rates(rates, 160) : 0;
    if (ids_hosts) ids_get_host_threat_snapshot(ids_hosts);

    AegisStats aeg_st;
    aegis_get_stats(&aeg_st);
    out->aegis_mode = aeg_st.mode;

    /* WARDEN host tehdit skorlari */
    if (ids_hosts) {
        for (int i = 0; i < ids_hosts->count; i++) {
            const IdsHostThreat *ht = &ids_hosts->hosts[i];
            if (!ht->ip[0]) continue;
            DossierHost *h = dos_find_or_add_host(out, ht->ip);
            if (!h) continue;
            h->attack_score = ht->attack_score;
            h->victim_score = ht->victim_score;
            h->ids_flags    = ht->flags;
            if (ht->status[0]) snprintf(h->ids_status, sizeof(h->ids_status), "%.23s", ht->status);
            if (!h->hostname[0] && ht->hostname[0])
                snprintf(h->hostname, sizeof(h->hostname), "%.63s", ht->hostname);
            if (ht->last_seen > h->last_seen) h->last_seen = ht->last_seen;
        }
    }

    /* WARDEN alarmlari */
    for (int i = 0; i < ids_alert_n; i++) {
        const IdsGuiAlert *a = &ids_alerts[i];
        int sr = dos_sev_rank(a->severity);
        int is_fp = (a->status == IDS_ALERT_STATUS_FALSEPOS);
        time_t ets = dos_parse_ts_str(a->timestamp, now);

        if (!is_fp) {
            out->total_alerts++;
            char det[192];
            snprintf(det, sizeof(det), "%.40s -> %.40s:%u (Güven %%%u) · %.72s",
                     a->src_ip, a->dst_ip, (unsigned)a->dst_port,
                     (unsigned)a->confidence, a->description);
            dos_push_timeline(out, ets, DOSSIER_SRC_WARDEN, sr,
                              a->src_ip[0] ? a->src_ip : a->dst_ip,
                              a->sig_name, det);
        }

        const char *ips[2] = { a->src_ip, a->dst_ip };
        for (int side = 0; side < 2; side++) {
            const char *hip = ips[side];
            if (!hip || !hip[0]) continue;
            if (side == 1 && strcmp(a->src_ip, a->dst_ip) == 0) continue;
            /* Sadece mevcut LAN/izlenen cihazlara ekle (rastgele dis IP'lerle listeyi sisirme) */
            DossierHost *h = NULL;
            for (int k = 0; k < out->host_count; k++) {
                if (strcmp(out->hosts[k].ip, hip) == 0) { h = &out->hosts[k]; break; }
            }
            if (!h) continue;

            if (is_fp) {
                h->alert_fp++;
            } else {
                h->alert_total++;
                if (sr >= 4) h->alert_crit++;
                else if (sr == 3) h->alert_high++;
                else if (sr == 2) h->alert_med++;
                else h->alert_low++;
            }
            if (h->alert_count < DOSSIER_HOST_ALERTS) {
                DossierAlert *da = &h->alerts[h->alert_count++];
                snprintf(da->sig_name, sizeof(da->sig_name), "%.63s", a->sig_name);
                snprintf(da->other_ip, sizeof(da->other_ip), "%.45s",
                         side == 0 ? a->dst_ip : a->src_ip);
                da->is_attacker = (side == 0) ? 1 : 0;
                da->dst_port    = a->dst_port;
                snprintf(da->severity, sizeof(da->severity), "%.15s", a->severity);
                da->sev_rank    = sr;
                da->confidence  = a->confidence;
                da->status      = a->status;
                snprintf(da->timestamp, sizeof(da->timestamp), "%.31s", a->timestamp);
                da->ts_epoch    = ets;
                snprintf(da->description, sizeof(da->description), "%.127s", a->description);
                snprintf(da->note, sizeof(da->note), "%.127s", a->note);
            }
        }
    }

    /* WARDEN korelasyonlu olaylar (Killchain Incidents) */
    out->total_incidents = ids_inc_n;
    for (int i = 0; i < ids_inc_n; i++) {
        const IdsIncident *inc = &ids_incs[i];
        int sr = dos_sev_rank(inc->worst_severity);
        char det[192];
        snprintf(det, sizeof(det), "%.40s -> %.40s · %u uyarı · Aşama: %s · %.48s",
                 inc->attacker_ip, inc->victim_ip, inc->alert_count,
                 dossier_killchain_label(inc->killchain), inc->last_sig);
        dos_push_timeline(out, inc->last_seen > 0 ? inc->last_seen : now,
                          DOSSIER_SRC_WARDEN, sr, inc->attacker_ip,
                          "Korelasyonlu Saldırı Olayı", det);

        for (int k = 0; k < out->host_count; k++) {
            DossierHost *h = &out->hosts[k];
            if (strcmp(h->ip, inc->attacker_ip) == 0 || strcmp(h->ip, inc->victim_ip) == 0) {
                if (h->incident_count < DOSSIER_HOST_INCIDENTS) {
                    DossierIncident *di = &h->incidents[h->incident_count++];
                    snprintf(di->attacker_ip, sizeof(di->attacker_ip), "%.45s", inc->attacker_ip);
                    snprintf(di->victim_ip, sizeof(di->victim_ip), "%.45s", inc->victim_ip);
                    di->alert_count = inc->alert_count;
                    di->flags       = inc->flags;
                    di->killchain   = inc->killchain;
                    snprintf(di->worst_severity, sizeof(di->worst_severity), "%.15s", inc->worst_severity);
                    di->max_score   = inc->max_score;
                    snprintf(di->last_sig, sizeof(di->last_sig), "%.63s", inc->last_sig);
                    di->first_seen  = inc->first_seen;
                    di->last_seen   = inc->last_seen;
                }
            }
        }
    }

    /* ARBITER kurallari */
    int rcnt = arbiter_rule_count();
    out->total_arb_rules = rcnt;
    for (int i = 0; i < rcnt; i++) {
        ArbiterRule rl;
        if (arbiter_get_rule(i, &rl) != 0) continue;
        out->total_arb_hits += rl.hits;
        for (int k = 0; k < out->host_count; k++) {
            DossierHost *h = &out->hosts[k];
            if (strcmp(rl.ip, h->ip) == 0) {
                h->arb_rule_count++;
                h->arb_hits += rl.hits;
            }
        }
    }

    /* ARBITER domain gozlemleri & son olay zaman damgalari */
    for (int i = 0; i < arb_obs_n; i++) {
        const ArbiterObs *o = &arb_obs[i];
        if (!o->ip[0] || !o->domain[0]) continue;
        DossierHost *h = NULL;
        for (int k = 0; k < out->host_count; k++) {
            if (strcmp(out->hosts[k].ip, o->ip) == 0) { h = &out->hosts[k]; break; }
        }
        if (!h) continue;
        h->domain_total++;
        if (o->blocked) h->domain_blocked++;

        /* En guncel olay zaman damgasini cek */
        ArbiterObsEvent evs[2];
        int ev_ret = 0, ev_tot = 0;
        time_t dts = now;
        if (arbiter_obs_events(o->ip, o->domain, evs, 2, &ev_ret, &ev_tot) && ev_ret > 0) {
            if (evs[0].ts > 0) dts = evs[0].ts;
            if (o->blocked) {
                char det[192];
                snprintf(det, sizeof(det), "Alan adı: %.80s -> %.40s (x%lu)",
                         o->domain, evs[0].resolved_ip[0] ? evs[0].resolved_ip : "-", o->count);
                dos_push_timeline(out, dts, DOSSIER_SRC_ARBITER, 2, o->ip,
                                  "ARBITER Erişim Engellendi", det);
            }
        }

        if (h->domain_count < DOSSIER_HOST_DOMAINS) {
            DossierDomain *dd = &h->domains[h->domain_count++];
            snprintf(dd->domain, sizeof(dd->domain), "%.95s", o->domain);
            dd->count   = o->count;
            dd->blocked = o->blocked;
            dd->kind    = o->kind;
            dd->last_ts = dts;
        }
    }

    /* AEGIS olaylari */
    for (int i = 0; i < aeg_ev_n; i++) {
        const AegisEvent *ae = &aeg_evs[i];
        int sev = (ae->status == AEGIS_EV_ACTIVE) ? 3
                  : (ae->status == AEGIS_EV_PENDING ? 3
                     : (ae->status == AEGIS_EV_FAILED ? 2 : 1));
        char ttl_t[80];
        snprintf(ttl_t, sizeof(ttl_t), "AEGIS: %.56s [%s]",
                 ae->rule_name, aegis_status_name(ae->status));
        dos_push_timeline(out, ae->created_ts > 0 ? ae->created_ts : now,
                          DOSSIER_SRC_AEGIS, sev, ae->target_ip, ttl_t,
                          ae->detail[0] ? ae->detail : ae->outcome);

        if (ae->status == AEGIS_EV_ACTIVE) out->total_aegis_active++;
        if (ae->status == AEGIS_EV_PENDING) out->total_aegis_pending++;

        if (!ae->target_ip[0]) continue;
        for (int k = 0; k < out->host_count; k++) {
            DossierHost *h = &out->hosts[k];
            if (strcmp(h->ip, ae->target_ip) != 0) continue;
            if (ae->status == AEGIS_EV_ACTIVE) {
                h->aegis_active_count++;
                if (ae->expires_ts > now) {
                    int rem = (int)(ae->expires_ts - now);
                    if (h->aegis_ttl_rem_sec == 0 || rem < h->aegis_ttl_rem_sec)
                        h->aegis_ttl_rem_sec = rem;
                }
            } else if (ae->status == AEGIS_EV_PENDING) {
                h->aegis_pending_count++;
            }
            if (h->aegis_event_count < DOSSIER_HOST_AEGIS) {
                DossierAegisEv *de = &h->aegis_events[h->aegis_event_count++];
                de->id              = ae->id;
                de->created_ts      = ae->created_ts;
                de->expires_ts      = ae->expires_ts;
                de->status          = ae->status;
                snprintf(de->rule_name, sizeof(de->rule_name), "%.63s", ae->rule_name);
                de->trigger         = ae->trigger;
                de->actions         = ae->actions;
                de->applied_actions = ae->applied_actions;
                snprintf(de->domain, sizeof(de->domain), "%.95s", ae->domain);
                snprintf(de->detail, sizeof(de->detail), "%.159s", ae->detail);
                snprintf(de->outcome, sizeof(de->outcome), "%.95s", ae->outcome);
                snprintf(de->pcap_path, sizeof(de->pcap_path), "%.159s", ae->pcap_path);
            }
        }
    }

    /* 3. Her cihaz icin SONAR, Rate Limit, ATLAS hiz, ARP KES, AEGIS koruma, Not & Risk */
    int risk_sum = 0;
    int unscanned_count = 0;

    for (int i = 0; i < out->host_count; i++) {
        DossierHost *h = &out->hosts[i];

        h->is_monitored    = dos_ip_in_mon(h->ip, mon_ips, mon_count);
        h->is_mitm_target  = (capture_all && h->is_monitored && !h->is_gateway && !h->is_local) ||
                             (capture_ip && capture_ip[0] && strcmp(capture_ip, h->ip) == 0);
        h->is_arp_blocked  = arp_block_is_blocked(h->ip);
        if (h->is_arp_blocked) out->total_arp_blocked++;
        h->aegis_protected = aegis_is_protected(h->ip, h->mac, out->gateway_ip, out->local_ip);

        /* Canli trafik (ATLAS) */
        for (int r = 0; r < rate_n; r++) {
            if (strcmp(rates[r].ip, h->ip) == 0) {
                h->bps_in  = rates[r].bps_in;
                h->bps_out = rates[r].bps_out;
                h->pps     = rates[r].pps;
                break;
            }
        }

        /* ARBITER hiz limiti */
        ArbiterRateLimitRule rl;
        if (arbiter_ratelimit_get(h->ip, &rl) && rl.enabled) {
            h->is_rate_limited = 1;
            h->rl_down_kbps    = rl.down_kbps;
            h->rl_up_kbps      = rl.up_kbps;
        }

        /* Domainleri sirala (engelliler + en sik) */
        if (h->domain_count > 1)
            qsort(h->domains, (size_t)h->domain_count, sizeof(DossierDomain), dos_cmp_dom_desc);

        /* SONAR sonuclari (bellek sizintisiz) */
        PortScanResults psr;
        memset(&psr, 0, sizeof(psr));
        if (portscan_get_results(h->ip, &psr)) {
            h->sonar_scanned        = (psr.scan_complete || psr.total_scanned > 0 || psr.open_count > 0);
            h->sonar_scanning       = psr.is_scanning;
            h->open_ports_total     = psr.open_count;
            h->filtered_ports_total = psr.filtered_count;
            h->vuln_total           = psr.total_vulns_found;
            h->vuln_crit            = psr.crit_vuln_count;
            h->vuln_high            = psr.high_vuln_count;
            h->vuln_med             = psr.med_vuln_count;
            h->vuln_low             = psr.low_vuln_count;
            h->max_cvss             = psr.max_cvss;
            if (psr.os_guess[0]) {
                snprintf(h->os_guess, sizeof(h->os_guess), "%.63s", psr.os_guess);
                h->os_confidence = psr.os_confidence;
            }
            out->total_open_ports += psr.open_count;
            out->total_vulns      += psr.total_vulns_found;
            out->total_crit_vulns += psr.crit_vuln_count;

            for (int p = 0; p < psr.ports_count; p++) {
                const PortResult *pr = &psr.ports[p];
                if (pr->status != PORT_OPEN && pr->status != PORT_OPEN_FILTERED) continue;
                if (h->port_count < DOSSIER_HOST_PORTS) {
                    DossierPort *dp = &h->ports[h->port_count++];
                    dp->port   = pr->port;
                    dp->status = pr->status;
                    dp->is_ssl = pr->is_ssl;
                    snprintf(dp->service, sizeof(dp->service), "%.23s",
                             pr->service[0] ? pr->service : portscan_service_name(pr->port));
                    snprintf(dp->product, sizeof(dp->product), "%.47s", pr->product);
                    snprintf(dp->version, sizeof(dp->version), "%.31s", pr->version);
                    snprintf(dp->info, sizeof(dp->info), "%.95s", pr->info);
                }
                for (int v = 0; v < pr->vuln_count && h->cve_count < DOSSIER_HOST_CVES; v++) {
                    const VulnerabilityNote *vn = &pr->vulns[v];
                    /* Ayni CVE cift yazilmasin */
                    int dup = 0;
                    for (int c = 0; c < h->cve_count; c++) {
                        if (strcmp(h->cves[c].cve_id, vn->cve_id) == 0 &&
                            h->cves[c].port == pr->port) { dup = 1; break; }
                    }
                    if (dup) continue;
                    DossierCve *dc = &h->cves[h->cve_count++];
                    dc->port = pr->port;
                    snprintf(dc->cve_id, sizeof(dc->cve_id), "%.23s", vn->cve_id);
                    snprintf(dc->severity, sizeof(dc->severity), "%.11s", vn->severity);
                    dc->cvss = vn->cvss;
                    snprintf(dc->description, sizeof(dc->description), "%.191s", vn->description);
                    snprintf(dc->recommendation, sizeof(dc->recommendation), "%.191s", vn->recommendation);
                    snprintf(dc->affected_range, sizeof(dc->affected_range), "%.47s", vn->affected_range);

                    int vsr = dos_sev_rank(vn->severity);
                    if (vsr >= 3) {
                        char tdet[192];
                        snprintf(tdet, sizeof(tdet), "Port %d/%s · CVSS %.1f · %.100s",
                                 pr->port, pr->service[0] ? pr->service : "tcp",
                                 vn->cvss, vn->description);
                        dos_push_timeline(out, h->last_seen > 0 ? h->last_seen : now,
                                          DOSSIER_SRC_SONAR, vsr, h->ip, vn->cve_id, tdet);
                    }
                    char rtitle[96];
                    snprintf(rtitle, sizeof(rtitle), "%s (Port %d · CVSS %.1f)",
                             vn->cve_id, pr->port, vn->cvss);
                    dos_push_rec(out, vsr, "SONAR", h->ip, rtitle,
                                 vn->recommendation[0] ? vn->recommendation : vn->description);
                }
            }
            if (h->cve_count > 1)
                qsort(h->cves, (size_t)h->cve_count, sizeof(DossierCve), dos_cmp_cve_desc);
            portscan_free_results(&psr);
        }
        if (!h->sonar_scanned && !h->is_local) unscanned_count++;

        /* Analist notu */
        dossier_get_note(h->mac, h->ip,
                         h->analyst_tag, sizeof(h->analyst_tag),
                         h->analyst_note, sizeof(h->analyst_note));

        /* ===== 4. Seffaf 0-100 Risk Kirilimi ===== */
        /* 4a. WARDEN (0-40) */
        int rw = (int)(h->attack_score * 30 / 100);
        rw += h->alert_crit * 14 + h->alert_high * 8 + h->alert_med * 3 + h->alert_low;
        if (h->ids_flags & (IDS_F_ARPSPOOF | IDS_F_MALWARE | IDS_F_TUNNEL | IDS_F_DHCP)) rw += 12;
        if (h->ids_flags & (IDS_F_CRED | IDS_F_BRUTEFORCE)) rw += 8;
        if (h->ids_flags & (IDS_F_SCAN | IDS_F_SWEEP | IDS_F_FLOOD)) rw += 5;
        if (h->incident_count > 0) rw += 8;
        if (rw > 40) rw = 40;
        h->risk_warden = rw;

        /* 4b. SONAR (0-35) */
        int rs = h->vuln_crit * 16 + h->vuln_high * 9 + h->vuln_med * 4 + h->vuln_low;
        if (h->max_cvss >= 9.0f && rs < 22) rs = 22;
        else if (h->max_cvss >= 7.0f && rs < 14) rs = 14;
        int risky_p_pts = 0;
        for (int p = 0; p < h->port_count; p++) {
            const char *why = NULL, *fix = NULL;
            int rlvl = dos_is_risky_port(h->ports[p].port, &why, &fix);
            if (rlvl > 0) {
                risky_p_pts += (rlvl >= 3) ? 6 : 3;
                dos_push_rec(out, rlvl, "SONAR", h->ip, why, fix);
            }
        }
        rs += risky_p_pts;
        if (h->open_ports_total >= 12) rs += 5;
        else if (h->open_ports_total >= 5) rs += 2;
        if (rs > 35) rs = 35;
        h->risk_sonar = rs;

        /* 4c. ARBITER (0-15) */
        int ra = 0;
        if (h->domain_blocked > 0) ra += 4 + (h->domain_blocked > 5 ? 5 : h->domain_blocked);
        if (h->arb_hits > 0) ra += (h->arb_hits >= 20) ? 6 : 3;
        if (h->is_rate_limited) ra += 4;
        if (h->arb_rule_count > 0 && ra < 3) ra = 3;
        if (ra > 15) ra = 15;
        h->risk_arbiter = ra;

        /* 4d. AEGIS & Durum (0-10) */
        int rg = 0;
        if (h->is_arp_blocked) rg += 6;
        if (h->aegis_active_count > 0) rg += 6;
        if (h->aegis_pending_count > 0) rg += 4;
        if (rg > 10) rg = 10;
        h->risk_aegis = rg;

        h->risk_total = rw + rs + ra + rg;
        if (h->risk_total > 100) h->risk_total = 100;
        h->risk_grade = dos_score_to_grade(h->risk_total);

        /* Okunakli risk gerekcesi */
        h->risk_reasons[0] = '\0';
        char rtmp[64];
        if (h->vuln_crit > 0) {
            snprintf(rtmp, sizeof(rtmp), "%d kritik CVE", h->vuln_crit);
            dos_append_reason(h->risk_reasons, sizeof(h->risk_reasons), rtmp);
        } else if (h->vuln_high > 0) {
            snprintf(rtmp, sizeof(rtmp), "%d yüksek CVE", h->vuln_high);
            dos_append_reason(h->risk_reasons, sizeof(h->risk_reasons), rtmp);
        }
        if (h->alert_crit + h->alert_high > 0) {
            snprintf(rtmp, sizeof(rtmp), "%d kritik/yüksek IDS alarmı", h->alert_crit + h->alert_high);
            dos_append_reason(h->risk_reasons, sizeof(h->risk_reasons), rtmp);
        }
        if (h->ids_flags) {
            char fbuf[80];
            dos_fmt_ids_flags(h->ids_flags, fbuf, sizeof(fbuf));
            dos_append_reason(h->risk_reasons, sizeof(h->risk_reasons), fbuf);
        }
        if (h->is_arp_blocked)
            dos_append_reason(h->risk_reasons, sizeof(h->risk_reasons), "ARP KES aktif");
        if (h->aegis_active_count > 0)
            dos_append_reason(h->risk_reasons, sizeof(h->risk_reasons), "AEGIS müdahalesi aktif");
        if (!h->risk_reasons[0]) {
            if (h->open_ports_total > 0) {
                snprintf(h->risk_reasons, sizeof(h->risk_reasons), "%d açık port (kritik bulgu yok)", h->open_ports_total);
            } else {
                snprintf(h->risk_reasons, sizeof(h->risk_reasons), "Belirgin tehdit bulgusu yok");
            }
        }

        /* WARDEN bayraklarina gore otomatik sikilastirma onerileri */
        if (h->ids_flags & IDS_F_ARPSPOOF) {
            dos_push_rec(out, 4, "WARDEN", h->ip, "ARP Spoofing / MITM şüphesi",
                         "Switch üzerinde Dynamic ARP Inspection (DAI) açın, cihazı inceleyene kadar AEGIS/ARP KES ile izole edin.");
        }
        if (h->ids_flags & IDS_F_CRED) {
            dos_push_rec(out, 4, "WARDEN", h->ip, "Düz metin kimlik bilgisi sızıntısı",
                         "HTTP/FTP/Telnet/IMAP düz metin oturumlarını kapatıp TLS/HTTPS zorunlu kılın ve sızan parolaları değiştirin.");
        }
        if (h->ids_flags & IDS_F_DHCP) {
            dos_push_rec(out, 4, "WARDEN", h->ip, "Yetkisiz (Rogue) DHCP sunucu tespiti",
                         "Switch portlarında DHCP Snooping etkinleştirin ve yalnızca yetkili DHCP portunu trusted işaretleyin.");
        }
        if (h->ids_flags & (IDS_F_TUNNEL | IDS_F_MALWARE)) {
            dos_push_rec(out, 4, "WARDEN", h->ip, "DNS Tünel / C2 veya zararlı trafik bulgusu",
                         "Cihazı karantinaya alın, adli PCAP kaydı başlatın ve dış DNS çıkışlarını yalnızca kurumsal çözümleyiciye sınırlayın.");
        }
        if (h->ids_flags & IDS_F_BRUTEFORCE) {
            dos_push_rec(out, 3, "WARDEN", h->ip, "Kaba kuvvet (Brute Force) denemesi",
                         "Fail2ban / hesap kilitleme eşiği uygulayın, SSH için parola girişini kapatıp anahtar kimlik doğrulamaya geçin.");
        }
        if (h->ids_flags & (IDS_F_SCAN | IDS_F_SWEEP)) {
            dos_push_rec(out, 2, "WARDEN", h->ip, "Ağ/Port keşif taraması tespit edildi",
                         "Tarama yetkili pentest değilse cihazı izleme listesine alın ve gereksiz dahili VLAN erişimlerini daraltın.");
        }

        /* Ag ozet dagilimi */
        risk_sum += h->risk_total;
        if (h->risk_total > out->risk_max) out->risk_max = h->risk_total;
        switch (h->risk_grade) {
        case DOSSIER_RISK_CRITICAL: out->cnt_critical++; break;
        case DOSSIER_RISK_HIGH:     out->cnt_high++; break;
        case DOSSIER_RISK_MEDIUM:   out->cnt_medium++; break;
        case DOSSIER_RISK_LOW:      out->cnt_low++; break;
        default:                    out->cnt_clean++; break;
        }
    }

    /* Ag geneli oneriler */
    if (unscanned_count > 0) {
        char rt[96], ra[256];
        snprintf(rt, sizeof(rt), "%d cihazda SONAR port/CVE taraması eksik", unscanned_count);
        snprintf(ra, sizeof(ra),
                 "Eksik görünürlüğü kapatmak için SONAR sekmesinden Top 100 + servis/sürüm taraması çalıştırın.");
        dos_push_rec(out, 1, "ENVANTER", "*", rt, ra);
    }
    if (out->total_aegis_pending > 0) {
        char rt[96];
        snprintf(rt, sizeof(rt), "%d AEGIS otonom müdahale onay bekliyor", out->total_aegis_pending);
        dos_push_rec(out, 3, "AEGIS", "*", rt,
                     "AEGIS > ONAY & GEÇMİŞ sekmesinde bekleyen müdahale önerilerini inceleyip onaylayın veya reddedin.");
    }
    if (out->aegis_mode == AEGIS_MODE_OFF && (out->cnt_critical > 0 || out->cnt_high > 0)) {
        dos_push_rec(out, 2, "AEGIS", "*", "Yüksek riskli bulgular varken AEGIS kapalı",
                     "En azından AEGIS'i ONAY BEKLE veya GÖZLEM moduna alarak kritik alarmlarda hızlı tepki hazırlayın.");
    }

    /* Ag durusu puani ve harf notu */
    out->risk_avg = (out->host_count > 0) ? (risk_sum / out->host_count) : 0;
    int posture_sc = (out->risk_max * 6 + out->risk_avg * 4) / 10;
    if (out->cnt_critical > 0 || posture_sc >= 75)      snprintf(out->posture_letter, 4, "F");
    else if (out->cnt_high > 0 || posture_sc >= 55)     snprintf(out->posture_letter, 4, "D");
    else if (out->cnt_medium > 0 || posture_sc >= 32)   snprintf(out->posture_letter, 4, "C");
    else if (out->cnt_low > 0 || posture_sc >= 14)      snprintf(out->posture_letter, 4, "B");
    else                                                snprintf(out->posture_letter, 4, "A");

    /* Sirala */
    if (out->host_count > 1)
        qsort(out->hosts, (size_t)out->host_count, sizeof(DossierHost), dos_cmp_host_risk);
    if (out->timeline_count > 1)
        qsort(out->timeline, (size_t)out->timeline_count, sizeof(DossierTimelineEvent), dos_cmp_timeline_desc);
    if (out->rec_count > 1)
        qsort(out->recs, (size_t)out->rec_count, sizeof(DossierRec), dos_cmp_rec_desc);

    free(ids_hosts);
    free(ids_alerts);
    free(ids_incs);
    free(arb_obs);
    free(aeg_evs);
    free(rates);
}

/* ===== Kacis Yardimcilari (HTML / Markdown / JSON) ===== */
static void dos_fputs_html(FILE *fp, const char *s) {
    if (!s) return;
    for (const char *p = s; *p; p++) {
        switch (*p) {
        case '&':  fputs("&amp;", fp); break;
        case '<':  fputs("&lt;", fp); break;
        case '>':  fputs("&gt;", fp); break;
        case '"':  fputs("&quot;", fp); break;
        case '\'': fputs("&#39;", fp); break;
        default:   fputc(*p, fp); break;
        }
    }
}

static void dos_fputs_md(FILE *fp, const char *s) {
    if (!s) return;
    for (const char *p = s; *p; p++) {
        if (*p == '|') fputs("\\|", fp);
        else if (*p == '\n' || *p == '\r') fputc(' ', fp);
        else fputc(*p, fp);
    }
}

static void dos_fputs_json(FILE *fp, const char *s) {
    fputc('"', fp);
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            switch (*p) {
            case '"':  fputs("\\\"", fp); break;
            case '\\': fputs("\\\\", fp); break;
            case '\b': fputs("\\b", fp); break;
            case '\f': fputs("\\f", fp); break;
            case '\n': fputs("\\n", fp); break;
            case '\r': fputs("\\r", fp); break;
            case '\t': fputs("\\t", fp); break;
            default:
                if (*p < 0x20) fprintf(fp, "\\u%04x", (unsigned)*p);
                else fputc(*p, fp);
                break;
            }
        }
    }
    fputc('"', fp);
}

static const char *dos_grade_css(DossierRiskGrade g) {
    switch (g) {
    case DOSSIER_RISK_CRITICAL: return "crit";
    case DOSSIER_RISK_HIGH:     return "high";
    case DOSSIER_RISK_MEDIUM:   return "med";
    case DOSSIER_RISK_LOW:      return "low";
    default:                    return "clean";
    }
}

static const char *dos_sev_css(int sev) {
    if (sev >= 4) return "crit";
    if (sev == 3) return "high";
    if (sev == 2) return "med";
    if (sev == 1) return "low";
    return "info";
}

static void dos_auto_exec_summary(const DossierSnapshot *snap,
                                  const DossierHost *single,
                                  char *out, size_t sz) {
    if (single) {
        snprintf(out, sz,
                 "%.45s (%.32s%s%.32s) cihazı için oluşturulan 360° güvenlik değerlendirmesinde birleşik risk skoru "
                 "%d/100 (%s) olarak hesaplanmıştır. Cihazda %d açık port, %d CVE (%d kritik), "
                 "%d WARDEN IDS alarmı, %d ARBITER domain gözlemi (%d engelli) ve %d AEGIS olayı kaydedilmiştir. "
                 "Temel risk etkeni: %.120s.",
                 single->ip, single->device_type,
                 single->vendor[0] ? " / " : "", single->vendor,
                 single->risk_total, dossier_risk_label(single->risk_grade),
                 single->open_ports_total, single->vuln_total, single->vuln_crit,
                 single->alert_total, single->domain_total, single->domain_blocked,
                 single->aegis_event_count, single->risk_reasons);
    } else {
        snprintf(out, sz,
                 "%.31s ağı (%.24s) üzerinde toplam %d cihaz analiz edilmiştir. Genel ağ güvenlik duruş notu '%s' "
                 "(ortalama risk %d/100, en yüksek %d/100) olup %d kritik ve %d yüksek riskli cihaz saptanmıştır. "
                 "Tüm motorlar toplamda %d açık port, %d CVE (%d kritik), %d WARDEN alarmı, %d korelasyonlu olay, "
                 "%lu ARBITER engelleme ve %d aktif AEGIS müdahalesi raporlamıştır.",
                 snap->network_range[0] ? snap->network_range : "Yerel LAN",
                 snap->local_iface[0] ? snap->local_iface : "-",
                 snap->host_count, snap->posture_letter,
                 snap->risk_avg, snap->risk_max, snap->cnt_critical, snap->cnt_high,
                 snap->total_open_ports, snap->total_vulns, snap->total_crit_vulns,
                 snap->total_alerts, snap->total_incidents, snap->total_arb_hits,
                 snap->total_aegis_active);
    }
}

/* ===== 1. HTML Rapor Uretici (Kendi Icinde Tam + SVG + PDF Print + JS Filtre) ===== */
static int dos_export_html(FILE *fp, const DossierSnapshot *snap,
                           const DossierExportOpts *opts, const DossierHost *single) {
    char gen_dt[32];
    dos_fmt_dt(snap->generated_at, gen_dt, sizeof(gen_dt));

    char auto_sum[768];
    const char *exec_txt = opts->exec_summary[0] ? opts->exec_summary : auto_sum;
    if (!opts->exec_summary[0]) dos_auto_exec_summary(snap, single, auto_sum, sizeof(auto_sum));

    int gauge_val = single ? single->risk_total : snap->risk_max;
    double circ = 2.0 * 3.14159265 * 44.0;
    double dash = circ * (1.0 - ((double)gauge_val / 100.0));
    const char *gauge_col = (gauge_val >= 80) ? "#f54844"
                            : (gauge_val >= 60 ? "#ff842c"
                               : (gauge_val >= 35 ? "#fab024" : "#26d67e"));

    fputs("<!DOCTYPE html>\n<html lang=\"tr\">\n<head>\n<meta charset=\"utf-8\">\n"
          "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>", fp);
    dos_fputs_html(fp, opts->title[0] ? opts->title : "Ashwire DOSSIER Raporu");
    fputs("</title>\n<style>\n"
          ":root{--bg:#121216;--panel:#1c1c21;--surf:#24242a;--bd:#3c3836;--txt:#ece8e2;"
          "--sec:#bcb6ae;--dim:#8a847e;--red:#f0343a;--amb:#fab024;--grn:#26d67e;--org:#ff842c;}\n"
          "body.light{--bg:#f6f7f9;--panel:#ffffff;--surf:#f1f3f5;--bd:#d8dce2;--txt:#181a1f;"
          "--sec:#464b54;--dim:#6a707c;}\n"
          "*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--txt);"
          "font:14px/1.55 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;padding:24px}\n"
          ".wrap{max-width:1160px;margin:0 auto}\n"
          ".hdr{background:var(--panel);border:1px solid var(--bd);border-top:3px solid var(--red);"
          "border-radius:10px;padding:22px 24px;display:flex;justify-content:space-between;gap:20px;align-items:center;flex-wrap:wrap}\n"
          ".brand{font-size:11px;letter-spacing:2.4px;color:var(--red);font-weight:700;text-transform:uppercase}\n"
          "h1{margin:4px 0 8px;font-size:24px;line-height:1.25}\n"
          ".meta{color:var(--sec);font-size:12.5px;display:flex;flex-wrap:wrap;gap:14px}\n"
          ".actions{display:flex;gap:8px;margin-top:12px}\n"
          ".btn{background:var(--surf);color:var(--txt);border:1px solid var(--bd);padding:6px 12px;"
          "border-radius:6px;cursor:pointer;font-size:12px;font-weight:600}\n"
          ".btn:hover{border-color:var(--amb);color:var(--amb)}\n"
          ".btn.pri{border-color:var(--red);color:var(--red)}\n"
          ".gauge{display:flex;align-items:center;gap:14px;background:var(--surf);padding:12px 16px;border-radius:10px;border:1px solid var(--bd)}\n"
          ".kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:18px 0}\n"
          ".kpi{background:var(--panel);border:1px solid var(--bd);border-radius:8px;padding:14px 16px}\n"
          ".kpi .k{font-size:11px;letter-spacing:1px;color:var(--dim);text-transform:uppercase}\n"
          ".kpi .v{font-size:24px;font-weight:700;margin:4px 0 2px}.kpi .s{font-size:12px;color:var(--sec)}\n"
          ".sec{background:var(--panel);border:1px solid var(--bd);border-radius:10px;padding:18px 20px;margin:16px 0}\n"
          "h2{margin:0 0 12px;font-size:15px;letter-spacing:1px;text-transform:uppercase;display:flex;align-items:center;gap:8px}\n"
          "h2::before{content:'';width:4px;height:15px;background:var(--red);border-radius:2px;display:inline-block}\n"
          "h3{margin:14px 0 8px;font-size:13px;color:var(--amb);text-transform:uppercase;letter-spacing:.7px}\n"
          ".pill{display:inline-block;padding:2px 8px;border-radius:99px;font-size:11px;font-weight:700;letter-spacing:.4px}\n"
          ".crit{background:rgba(245,72,68,.18);color:#f54844;border:1px solid rgba(245,72,68,.45)}\n"
          ".high{background:rgba(255,132,44,.18);color:#ff842c;border:1px solid rgba(255,132,44,.45)}\n"
          ".med{background:rgba(250,176,36,.18);color:#fab024;border:1px solid rgba(250,176,36,.45)}\n"
          ".low{background:rgba(38,214,126,.14);color:#26d67e;border:1px solid rgba(38,214,126,.35)}\n"
          ".clean,.info{background:rgba(138,132,126,.16);color:var(--sec);border:1px solid rgba(138,132,126,.35)}\n"
          "table{width:100%;border-collapse:collapse;font-size:12.5px}\n"
          "th,td{padding:8px 10px;text-align:left;border-bottom:1px solid var(--bd);vertical-align:top}\n"
          "th{font-size:11px;text-transform:uppercase;letter-spacing:.6px;color:var(--dim);background:var(--surf)}\n"
          ".bar-bg{height:8px;background:var(--bg);border-radius:99px;overflow:hidden;border:1px solid var(--bd)}\n"
          ".bar-fg{height:100%;border-radius:99px}\n"
          ".rbreak{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px;margin:10px 0}\n"
          ".rb-item{background:var(--surf);padding:10px 12px;border-radius:8px;border:1px solid var(--bd)}\n"
          ".host-card{background:var(--surf);border:1px solid var(--bd);border-radius:9px;padding:16px;margin:14px 0;page-break-inside:avoid}\n"
          ".host-top{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;border-bottom:1px solid var(--bd);padding-bottom:10px;margin-bottom:10px}\n"
          ".filter-bar{display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap}\n"
          ".filter-bar input,.filter-bar select{background:var(--surf);color:var(--txt);border:1px solid var(--bd);border-radius:6px;padding:6px 10px;font-size:12.5px}\n"
          ".note-box{background:rgba(250,176,36,.09);border-left:3px solid var(--amb);padding:10px 12px;border-radius:4px;margin:8px 0;font-size:13px}\n"
          ".mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px}\n"
          ".footer{text-align:center;color:var(--dim);font-size:11.5px;margin-top:26px;padding-top:12px;border-top:1px solid var(--bd)}\n"
          "@media print{body{background:#fff;color:#111;padding:0;--bg:#fff;--panel:#fff;--surf:#f5f6f8;--bd:#d0d5dd;--txt:#111;--sec:#444;--dim:#666}"
          ".actions,.filter-bar{display:none!important}.sec,.hdr,.host-card{box-shadow:none}}\n"
          "</style>\n</head>\n<body>\n<div class=\"wrap\">\n", fp);

    /* Baslik + SVG Risk Gostergesi */
    fputs("<div class=\"hdr\"><div><div class=\"brand\">ASHWIRE · DOSSIER 360° RAPORU</div><h1>", fp);
    dos_fputs_html(fp, opts->title[0] ? opts->title : "Ashwire Güvenlik Raporu");
    fputs("</h1><div class=\"meta\"><span><b>Tarih:</b> ", fp);
    dos_fputs_html(fp, gen_dt);
    fputs("</span><span><b>Analist:</b> ", fp);
    dos_fputs_html(fp, opts->analyst[0] ? opts->analyst : "-");
    fputs("</span><span><b>Ağ:</b> ", fp);
    dos_fputs_html(fp, snap->network_range[0] ? snap->network_range : "-");
    fputs(" (", fp);
    dos_fputs_html(fp, snap->local_iface[0] ? snap->local_iface : "-");
    fputs(")</span><span><b>Kapsam:</b> ", fp);
    if (single) {
        fputs("Tekil Cihaz (", fp);
        dos_fputs_html(fp, single->ip);
        fputs(")", fp);
    } else {
        fputs("Tüm Yerel Ağ", fp);
    }
    fputs("</span></div><div class=\"actions\">"
          "<button class=\"btn pri\" onclick=\"window.print()\">PDF / Yazdır</button>"
          "<button class=\"btn\" onclick=\"document.body.classList.toggle('light')\">Koyu / Açık Tema</button>"
          "</div></div>\n", fp);

    fprintf(fp,
            "<div class=\"gauge\">"
            "<svg width=\"104\" height=\"104\" viewBox=\"0 0 104 104\">"
            "<circle cx=\"52\" cy=\"52\" r=\"44\" fill=\"none\" stroke=\"#2b2d34\" stroke-width=\"9\"/>"
            "<circle cx=\"52\" cy=\"52\" r=\"44\" fill=\"none\" stroke=\"%s\" stroke-width=\"9\" "
            "stroke-linecap=\"round\" stroke-dasharray=\"%.2f\" stroke-dashoffset=\"%.2f\" "
            "transform=\"rotate(-90 52 52)\"/>"
            "<text x=\"52\" y=\"50\" text-anchor=\"middle\" fill=\"currentColor\" font-size=\"22\" font-weight=\"700\">%d</text>"
            "<text x=\"52\" y=\"67\" text-anchor=\"middle\" fill=\"#8a847e\" font-size=\"10\">/ 100 RİSK</text>"
            "</svg><div><div style=\"font-size:11px;color:var(--dim);text-transform:uppercase\">%s</div>"
            "<div style=\"font-size:26px;font-weight:800;color:%s\">%s</div>"
            "<div style=\"font-size:12px;color:var(--sec)\">%s</div></div></div></div>\n",
            gauge_col, circ, dash, gauge_val,
            single ? "CİHAZ SEVİYESİ" : "AĞ DURUŞ NOTU",
            gauge_col,
            single ? dossier_risk_label(single->risk_grade) : snap->posture_letter,
            single ? single->device_type : (snap->mitm_active ? "Aktif MITM İzleme" : "Pasif Analiz"));

    /* Yonetici Ozeti */
    fputs("<div class=\"sec\"><h2>Yönetici Özeti</h2><p style=\"margin:0;color:var(--sec)\">", fp);
    dos_fputs_html(fp, exec_txt);
    fputs("</p></div>\n", fp);

    /* KPI Kartlari */
    if (!single) {
        fprintf(fp,
                "<div class=\"kpi-grid\">"
                "<div class=\"kpi\"><div class=\"k\">Toplam Cihaz</div><div class=\"v\">%d</div><div class=\"s\">%d izleme listesinde</div></div>"
                "<div class=\"kpi\"><div class=\"k\">Kritik / Yüksek</div><div class=\"v\" style=\"color:%s\">%d / %d</div><div class=\"s\">Ort. Risk: %d/100</div></div>"
                "<div class=\"kpi\"><div class=\"k\">WARDEN Alarmlar</div><div class=\"v\" style=\"color:%s\">%d</div><div class=\"s\">%d korelasyonlu olay</div></div>"
                "<div class=\"kpi\"><div class=\"k\">SONAR Port / CVE</div><div class=\"v\" style=\"color:%s\">%d / %d</div><div class=\"s\">%d kritik CVE</div></div>"
                "<div class=\"kpi\"><div class=\"k\">ARBITER / AEGIS</div><div class=\"v\" style=\"color:#fab024\">%lu / %d</div><div class=\"s\">blok / aktif müdahale</div></div>"
                "</div>\n",
                snap->host_count, snap->mon_count,
                (snap->cnt_critical > 0) ? "#f54844" : "#26d67e",
                snap->cnt_critical, snap->cnt_high, snap->risk_avg,
                (snap->total_alerts > 0) ? "#ff842c" : "#26d67e",
                snap->total_alerts, snap->total_incidents,
                (snap->total_crit_vulns > 0) ? "#f54844" : "#fab024",
                snap->total_open_ports, snap->total_vulns, snap->total_crit_vulns,
                snap->total_arb_hits, snap->total_aegis_active);

        /* SVG Risk Dagilimi Cubugu */
        int tot_h = snap->host_count > 0 ? snap->host_count : 1;
        fputs("<div class=\"sec\"><h2>Ağ Risk Dağılımı</h2>"
              "<svg width=\"100%\" height=\"26\" viewBox=\"0 0 600 26\" preserveAspectRatio=\"none\" style=\"border-radius:6px;overflow:hidden\">\n", fp);
        double x = 0.0;
        const int cnts[5] = { snap->cnt_critical, snap->cnt_high, snap->cnt_medium, snap->cnt_low, snap->cnt_clean };
        const char *cols[5] = { "#f54844", "#ff842c", "#fab024", "#5eb878", "#26d67e" };
        for (int c = 0; c < 5; c++) {
            double w = 600.0 * ((double)cnts[c] / (double)tot_h);
            if (w > 0.5) {
                fprintf(fp, "<rect x=\"%.1f\" y=\"0\" width=\"%.1f\" height=\"26\" fill=\"%s\"/>", x, w, cols[c]);
                x += w;
            }
        }
        fprintf(fp, "</svg><div class=\"meta\" style=\"margin-top:8px\">"
                    "<span class=\"pill crit\">KRİTİK: %d</span>"
                    "<span class=\"pill high\">YÜKSEK: %d</span>"
                    "<span class=\"pill med\">ORTA: %d</span>"
                    "<span class=\"pill low\">DÜŞÜK: %d</span>"
                    "<span class=\"pill clean\">TEMİZ: %d</span></div></div>\n",
                snap->cnt_critical, snap->cnt_high, snap->cnt_medium, snap->cnt_low, snap->cnt_clean);
    }

    /* Envanter Ozeti Tablosu (Tum ag kapsaminda) */
    if (!single && opts->inc_inventory) {
        fputs("<div class=\"sec\"><h2>Ağ Envanteri & Risk Sıralaması</h2>"
              "<div class=\"filter-bar\">"
              "<input id=\"invQ\" placeholder=\"IP, MAC, üretici, hostname ara...\" oninput=\"fltInv()\">"
              "<select id=\"invG\" onchange=\"fltInv()\">"
              "<option value=\"\">Tüm Risk Seviyeleri</option>"
              "<option value=\"crit\">Kritik</option><option value=\"high\">Yüksek</option>"
              "<option value=\"med\">Orta</option><option value=\"low\">Düşük</option>"
              "<option value=\"clean\">Temiz</option></select></div>"
              "<table id=\"invTbl\"><thead><tr><th>Cihaz / IP</th><th>MAC & Üretici</th><th>Tip / OS</th>"
              "<th>Risk</th><th>Port / CVE</th><th>IDS</th><th>Durum</th></tr></thead><tbody>\n", fp);
        for (int i = 0; i < snap->host_count; i++) {
            const DossierHost *h = &snap->hosts[i];
            fprintf(fp, "<tr data-g=\"%s\"><td><b class=\"mono\">", dos_grade_css(h->risk_grade));
            dos_fputs_html(fp, h->ip);
            fputs("</b>", fp);
            if (h->hostname[0]) {
                fputs("<br><span style=\"color:var(--dim)\">", fp);
                dos_fputs_html(fp, h->hostname);
                fputs("</span>", fp);
            }
            if (opts->inc_notes && h->analyst_tag[0]) {
                fputs(" <span class=\"pill med\">", fp);
                dos_fputs_html(fp, h->analyst_tag);
                fputs("</span>", fp);
            }
            fputs("</td><td class=\"mono\">", fp);
            dos_fputs_html(fp, h->mac[0] ? h->mac : "-");
            fputs("<br><span style=\"color:var(--sec);font-family:inherit\">", fp);
            dos_fputs_html(fp, h->vendor[0] ? h->vendor : "-");
            fputs("</span></td><td>", fp);
            dos_fputs_html(fp, h->device_type);
            if (h->os_guess[0]) {
                fputs("<br><span style=\"color:var(--dim)\">", fp);
                dos_fputs_html(fp, h->os_guess);
                fputs("</span>", fp);
            }
            fprintf(fp, "</td><td><span class=\"pill %s\">%d · %s</span></td>"
                        "<td>%d port · %d CVE</td><td>%d alarm</td><td>%s%s%s%s</td></tr>\n",
                    dos_grade_css(h->risk_grade), h->risk_total, dossier_risk_label(h->risk_grade),
                    h->open_ports_total, h->vuln_total, h->alert_total,
                    h->is_gateway ? "GW " : "",
                    h->is_local ? "YEREL " : "",
                    h->is_arp_blocked ? "ARP-KES " : "",
                    h->aegis_active_count > 0 ? "AEGIS " : (h->is_monitored ? "İZLEME" : "PASİF"));
        }
        fputs("</tbody></table></div>\n", fp);
    }

    /* Detayli 360 Cihaz Profilleri */
    fputs("<div class=\"sec\"><h2>Cihaz 360° Güvenlik Profilleri</h2>\n", fp);
    for (int i = 0; i < snap->host_count; i++) {
        const DossierHost *h = &snap->hosts[i];
        if (single && h != single) continue;
        /* Tum ag raporunda temiz & hic bulgusu olmayan cihazlari cok sisirmeden goster */
        fputs("<div class=\"host-card\"><div class=\"host-top\"><div>"
              "<span class=\"mono\" style=\"font-size:16px;font-weight:700\">", fp);
        dos_fputs_html(fp, h->ip);
        fputs("</span> ", fp);
        if (h->hostname[0]) {
            fputs("<span style=\"color:var(--sec)\">(", fp);
            dos_fputs_html(fp, h->hostname);
            fputs(")</span> ", fp);
        }
        if (h->is_gateway) fputs("<span class=\"pill med\">AĞ GEÇİDİ</span> ", fp);
        if (h->is_local)   fputs("<span class=\"pill low\">BU CİHAZ</span> ", fp);
        if (h->is_arp_blocked) fputs("<span class=\"pill crit\">ARP KES</span> ", fp);
        if (h->aegis_protected) fputs("<span class=\"pill low\">AEGIS KORUMALI</span> ", fp);
        if (opts->inc_notes && h->analyst_tag[0]) {
            fputs("<span class=\"pill med\">", fp);
            dos_fputs_html(fp, h->analyst_tag);
            fputs("</span> ", fp);
        }
        fputs("<div style=\"font-size:12px;color:var(--dim);margin-top:3px\">", fp);
        dos_fputs_html(fp, h->device_type);
        if (h->mac[0]) { fputs(" · ", fp); dos_fputs_html(fp, h->mac); }
        if (h->vendor[0]) { fputs(" · ", fp); dos_fputs_html(fp, h->vendor); }
        if (h->os_guess[0]) { fputs(" · OS: ", fp); dos_fputs_html(fp, h->os_guess); }
        fprintf(fp, "</div></div><div><span class=\"pill %s\" style=\"font-size:13px\">RİSK %d/100 · %s</span></div></div>\n",
                dos_grade_css(h->risk_grade), h->risk_total, dossier_risk_label(h->risk_grade));

        /* 4-bilesenli risk kirilimi */
        fprintf(fp,
                "<div class=\"rbreak\">"
                "<div class=\"rb-item\"><div style=\"display:flex;justify-content:space-between;font-size:12px\"><b>WARDEN IDS</b><span>%d / 40</span></div>"
                "<div class=\"bar-bg\" style=\"margin-top:5px\"><div class=\"bar-fg\" style=\"width:%d%%;background:#f54844\"></div></div></div>"
                "<div class=\"rb-item\"><div style=\"display:flex;justify-content:space-between;font-size:12px\"><b>SONAR Port & CVE</b><span>%d / 35</span></div>"
                "<div class=\"bar-bg\" style=\"margin-top:5px\"><div class=\"bar-fg\" style=\"width:%d%%;background:#ff842c\"></div></div></div>"
                "<div class=\"rb-item\"><div style=\"display:flex;justify-content:space-between;font-size:12px\"><b>ARBITER Politika</b><span>%d / 15</span></div>"
                "<div class=\"bar-bg\" style=\"margin-top:5px\"><div class=\"bar-fg\" style=\"width:%d%%;background:#fab024\"></div></div></div>"
                "<div class=\"rb-item\"><div style=\"display:flex;justify-content:space-between;font-size:12px\"><b>AEGIS & Durum</b><span>%d / 10</span></div>"
                "<div class=\"bar-bg\" style=\"margin-top:5px\"><div class=\"bar-fg\" style=\"width:%d%%;background:#26d67e\"></div></div></div>"
                "</div><div style=\"font-size:12px;color:var(--sec);margin-bottom:6px\"><b>Risk Özeti:</b> ",
                h->risk_warden, (h->risk_warden * 100) / 40,
                h->risk_sonar,  (h->risk_sonar  * 100) / 35,
                h->risk_arbiter,(h->risk_arbiter* 100) / 15,
                h->risk_aegis,  (h->risk_aegis  * 100) / 10);
        dos_fputs_html(fp, h->risk_reasons);
        fputs("</div>\n", fp);

        if (opts->inc_notes && h->analyst_note[0]) {
            fputs("<div class=\"note-box\"><b>Analist Notu:</b> ", fp);
            dos_fputs_html(fp, h->analyst_note);
            fputs("</div>\n", fp);
        }

        /* SONAR Port & CVE */
        if (opts->inc_sonar && (h->port_count > 0 || h->cve_count > 0)) {
            fputs("<h3>SONAR · Açık Portlar & Zafiyetler</h3>", fp);
            if (h->port_count > 0) {
                fputs("<table><thead><tr><th>Port</th><th>Servis</th><th>Ürün / Sürüm</th><th>Detay</th></tr></thead><tbody>", fp);
                for (int p = 0; p < h->port_count; p++) {
                    const DossierPort *dp = &h->ports[p];
                    fprintf(fp, "<tr><td class=\"mono\"><b>%d</b>%s</td><td>", dp->port, dp->is_ssl ? " (TLS)" : "");
                    dos_fputs_html(fp, dp->service);
                    fputs("</td><td>", fp);
                    dos_fputs_html(fp, dp->product[0] ? dp->product : "-");
                    if (dp->version[0]) { fputc(' ', fp); dos_fputs_html(fp, dp->version); }
                    fputs("</td><td style=\"color:var(--sec)\">", fp);
                    dos_fputs_html(fp, dp->info[0] ? dp->info : "-");
                    fputs("</td></tr>\n", fp);
                }
                fputs("</tbody></table>\n", fp);
            }
            if (h->cve_count > 0) {
                fputs("<table style=\"margin-top:8px\"><thead><tr><th>CVE</th><th>CVSS</th><th>Port</th><th>Açıklama & Çözüm</th></tr></thead><tbody>", fp);
                for (int c = 0; c < h->cve_count; c++) {
                    const DossierCve *dc = &h->cves[c];
                    fprintf(fp, "<tr><td class=\"mono\"><b>%s</b></td><td><span class=\"pill %s\">%.1f</span></td><td class=\"mono\">%d</td><td>",
                            dc->cve_id, dos_sev_css(dos_sev_rank(dc->severity)), dc->cvss, dc->port);
                    dos_fputs_html(fp, dc->description);
                    if (dc->recommendation[0]) {
                        fputs("<br><span style=\"color:var(--grn)\"><b>Öneri:</b> ", fp);
                        dos_fputs_html(fp, dc->recommendation);
                        fputs("</span>", fp);
                    }
                    fputs("</td></tr>\n", fp);
                }
                fputs("</tbody></table>\n", fp);
            }
        }

        /* WARDEN Alarmlar & Incidents */
        if (opts->inc_warden && (h->alert_count > 0 || h->incident_count > 0)) {
            fputs("<h3>WARDEN · IDS Alarmları & Korelasyon</h3>", fp);
            if (h->alert_count > 0) {
                fputs("<table><thead><tr><th>Zaman</th><th>Önem</th><th>İmza</th><th>Karşı IP</th><th>Güven</th><th>Açıklama</th></tr></thead><tbody>", fp);
                for (int a = 0; a < h->alert_count; a++) {
                    const DossierAlert *da = &h->alerts[a];
                    fprintf(fp, "<tr><td class=\"mono\">%s</td><td><span class=\"pill %s\">%s</span></td><td><b>",
                            da->timestamp[0] ? da->timestamp : "-", dos_sev_css(da->sev_rank), da->severity);
                    dos_fputs_html(fp, da->sig_name);
                    fprintf(fp, "</b></td><td class=\"mono\">%s %s</td><td>%%%u</td><td>",
                            da->is_attacker ? "→" : "←", da->other_ip, (unsigned)da->confidence);
                    dos_fputs_html(fp, da->description);
                    fputs("</td></tr>\n", fp);
                }
                fputs("</tbody></table>\n", fp);
            }
        }

        /* ARBITER Domainler */
        if (opts->inc_arbiter && (h->domain_count > 0 || h->is_rate_limited || h->arb_rule_count > 0)) {
            fprintf(fp, "<h3>ARBITER · Domain Gözlemleri (%d) & Politikalar (%d kural · %lu blok%s)</h3>",
                    h->domain_total, h->arb_rule_count, h->arb_hits,
                    h->is_rate_limited ? " · Hız Limiti Aktif" : "");
            if (h->domain_count > 0) {
                fputs("<table><thead><tr><th>Alan Adı</th><th>Erişim</th><th>Durum</th></tr></thead><tbody>", fp);
                for (int d = 0; d < h->domain_count; d++) {
                    fputs("<tr><td class=\"mono\">", fp);
                    dos_fputs_html(fp, h->domains[d].domain);
                    fprintf(fp, "</td><td>%lu</td><td><span class=\"pill %s\">%s</span></td></tr>\n",
                            h->domains[d].count,
                            h->domains[d].blocked ? "crit" : "clean",
                            h->domains[d].blocked ? "ENGELLİ" : "İZİN");
                }
                fputs("</tbody></table>\n", fp);
            }
        }

        /* AEGIS Otonom Mudahale */
        if (opts->inc_aegis && h->aegis_event_count > 0) {
            fputs("<h3>AEGIS · Otonom Müdahale Geçmişi</h3>"
                  "<table><thead><tr><th>Zaman</th><th>Kural</th><th>Durum</th><th>Detay</th></tr></thead><tbody>", fp);
            for (int e = 0; e < h->aegis_event_count; e++) {
                char et[16];
                dos_fmt_hms(h->aegis_events[e].created_ts, et, sizeof(et));
                fprintf(fp, "<tr><td class=\"mono\">%s</td><td><b>", et);
                dos_fputs_html(fp, h->aegis_events[e].rule_name);
                fputs("</b></td><td><span class=\"pill med\">", fp);
                dos_fputs_html(fp, aegis_status_name(h->aegis_events[e].status));
                fputs("</span></td><td>", fp);
                dos_fputs_html(fp, h->aegis_events[e].detail[0] ? h->aegis_events[e].detail : h->aegis_events[e].outcome);
                fputs("</td></tr>\n", fp);
            }
            fputs("</tbody></table>\n", fp);
        }

        fputs("</div>\n", fp);
    }
    fputs("</div>\n", fp);

    /* Otomatik Sikilastirma & Duzeltme Onerileri */
    if (opts->inc_recommendations) {
        fputs("<div class=\"sec\"><h2>Öncelikli Sıkılaştırma & Düzeltme Önerileri</h2>", fp);
        int shown = 0;
        fputs("<table><thead><tr><th>Öncelik</th><th>Kaynak</th><th>Hedef</th><th>Bulgu & Önerilen Aksiyon</th></tr></thead><tbody>\n", fp);
        for (int i = 0; i < snap->rec_count; i++) {
            const DossierRec *r = &snap->recs[i];
            if (single && strcmp(r->host_ip, single->ip) != 0 && strcmp(r->host_ip, "*") != 0) continue;
            shown++;
            fprintf(fp, "<tr><td><span class=\"pill %s\">%s</span></td><td>%s</td><td class=\"mono\">%s</td><td><b>",
                    dos_sev_css(r->priority), dossier_sev_label(r->priority), r->category, r->host_ip);
            dos_fputs_html(fp, r->title);
            fputs("</b><br><span style=\"color:var(--sec)\">", fp);
            dos_fputs_html(fp, r->action);
            fputs("</span></td></tr>\n", fp);
        }
        if (shown == 0) {
            fputs("<tr><td colspan=\"4\" style=\"color:var(--grn)\">Kritik veya acil sıkılaştırma gerektiren bulgu saptanmadı.</td></tr>\n", fp);
        }
        fputs("</tbody></table></div>\n", fp);
    }

    /* Birlesik Kronolojik Zaman Cizelgesi */
    if (opts->inc_timeline) {
        fputs("<div class=\"sec\"><h2>Birleşik Olay Zaman Çizelgesi</h2>"
              "<div class=\"filter-bar\">"
              "<input id=\"tlQ\" placeholder=\"Zaman çizelgesinde ara...\" oninput=\"fltTl()\">"
              "<select id=\"tlS\" onchange=\"fltTl()\">"
              "<option value=\"\">Tüm Kaynaklar</option>"
              "<option value=\"WARDEN\">WARDEN</option><option value=\"SONAR\">SONAR</option>"
              "<option value=\"ARBITER\">ARBITER</option><option value=\"AEGIS\">AEGIS</option>"
              "<option value=\"ENVANTER\">ENVANTER</option></select></div>"
              "<table id=\"tlTbl\"><thead><tr><th>Zaman</th><th>Kaynak</th><th>Önem</th><th>Cihaz</th><th>Olay</th><th>Detay</th></tr></thead><tbody>\n", fp);
        int shown = 0;
        for (int i = 0; i < snap->timeline_count; i++) {
            const DossierTimelineEvent *ev = &snap->timeline[i];
            if (single && strcmp(ev->host_ip, single->ip) != 0) continue;
            shown++;
            const char *sl = dossier_source_label(ev->source);
            fprintf(fp, "<tr data-s=\"%s\"><td class=\"mono\">%s</td><td><b>%s</b></td>"
                        "<td><span class=\"pill %s\">%s</span></td><td class=\"mono\">%s</td><td><b>",
                    sl, ev->time_str, sl, dos_sev_css(ev->severity),
                    dossier_sev_label(ev->severity), ev->host_ip);
            dos_fputs_html(fp, ev->title);
            fputs("</b></td><td style=\"color:var(--sec)\">", fp);
            dos_fputs_html(fp, ev->detail);
            fputs("</td></tr>\n", fp);
        }
        if (shown == 0) {
            fputs("<tr><td colspan=\"6\" style=\"color:var(--dim)\">Kayıtlı zaman çizelgesi olayı bulunmuyor.</td></tr>\n", fp);
        }
        fputs("</tbody></table></div>\n", fp);
    }

    fputs("<div class=\"footer\">Ashwire DOSSIER 360° Denetim Motoru tarafından yerel olarak üretildi · ", fp);
    dos_fputs_html(fp, gen_dt);
    fputs("</div></div>\n<script>\n"
          "function fltInv(){var q=(document.getElementById('invQ').value||'').toLowerCase();"
          "var g=document.getElementById('invG').value;document.querySelectorAll('#invTbl tbody tr').forEach(function(r){"
          "var ok=(!g||r.dataset.g===g)&&(!q||r.textContent.toLowerCase().indexOf(q)>=0);r.style.display=ok?'':'none';});}\n"
          "function fltTl(){var q=(document.getElementById('tlQ').value||'').toLowerCase();"
          "var s=document.getElementById('tlS').value;document.querySelectorAll('#tlTbl tbody tr').forEach(function(r){"
          "var ok=(!s||r.dataset.s===s)&&(!q||r.textContent.toLowerCase().indexOf(q)>=0);r.style.display=ok?'':'none';});}\n"
          "</script>\n</body>\n</html>\n", fp);
    return 0;
}

/* ===== 2. Markdown (.md) Rapor Uretici ===== */
static int dos_export_md(FILE *fp, const DossierSnapshot *snap,
                         const DossierExportOpts *opts, const DossierHost *single) {
    char gen_dt[32], auto_sum[768];
    dos_fmt_dt(snap->generated_at, gen_dt, sizeof(gen_dt));
    const char *exec_txt = opts->exec_summary[0] ? opts->exec_summary : auto_sum;
    if (!opts->exec_summary[0]) dos_auto_exec_summary(snap, single, auto_sum, sizeof(auto_sum));

    fprintf(fp, "# %s\n\n", opts->title[0] ? opts->title : "Ashwire DOSSIER Raporu");
    fprintf(fp, "- **Üretim Tarihi:** %s\n", gen_dt);
    fprintf(fp, "- **Analist:** %s\n", opts->analyst[0] ? opts->analyst : "-");
    fprintf(fp, "- **Ağ / Arayüz:** `%s` (`%s`)\n",
            snap->network_range[0] ? snap->network_range : "-",
            snap->local_iface[0] ? snap->local_iface : "-");
    if (single) {
        fprintf(fp, "- **Kapsam:** Tekil Cihaz (`%s` · Risk `%d/100` — **%s**)\n\n",
                single->ip, single->risk_total, dossier_risk_label(single->risk_grade));
    } else {
        fprintf(fp, "- **Kapsam:** Tüm Ağ (%d cihaz · Duruş Notu **%s** · Ort. Risk `%d/100` · Maks `%d/100`)\n\n",
                snap->host_count, snap->posture_letter, snap->risk_avg, snap->risk_max);
    }

    fprintf(fp, "## Yönetici Özeti\n\n%s\n\n", exec_txt);

    if (!single) {
        fprintf(fp, "| Metrik | Değer |\n|---|---|\n");
        fprintf(fp, "| Toplam Cihaz / İzleme | %d / %d |\n", snap->host_count, snap->mon_count);
        fprintf(fp, "| Risk Dağılımı | Kritik: %d · Yüksek: %d · Orta: %d · Düşük: %d · Temiz: %d |\n",
                snap->cnt_critical, snap->cnt_high, snap->cnt_medium, snap->cnt_low, snap->cnt_clean);
        fprintf(fp, "| WARDEN Alarmlar / Olaylar | %d / %d |\n", snap->total_alerts, snap->total_incidents);
        fprintf(fp, "| SONAR Açık Port / CVE | %d / %d (%d kritik) |\n",
                snap->total_open_ports, snap->total_vulns, snap->total_crit_vulns);
        fprintf(fp, "| ARBITER Kural / Engel | %d / %lu |\n", snap->total_arb_rules, snap->total_arb_hits);
        fprintf(fp, "| AEGIS Mod / Aktif Müdahale | %s / %d |\n\n",
                aegis_mode_name(snap->aegis_mode), snap->total_aegis_active);
    }

    if (!single && opts->inc_inventory) {
        fprintf(fp, "## Ağ Envanteri\n\n"
                    "| IP | MAC | Üretici / Tip | Risk | Port/CVE | IDS | Durum |\n"
                    "|---|---|---|---|---|---|---|\n");
        for (int i = 0; i < snap->host_count; i++) {
            const DossierHost *h = &snap->hosts[i];
            fprintf(fp, "| `%s` | `%s` | ", h->ip, h->mac[0] ? h->mac : "-");
            dos_fputs_md(fp, h->vendor[0] ? h->vendor : h->device_type);
            fprintf(fp, " | **%d** (%s) | %d / %d | %d | %s |\n",
                    h->risk_total, dossier_risk_label(h->risk_grade),
                    h->open_ports_total, h->vuln_total, h->alert_total,
                    h->is_arp_blocked ? "ARP KES" : (h->is_monitored ? "İZLEME" : "PASİF"));
        }
        fputc('\n', fp);
    }

    fprintf(fp, "## Cihaz 360° Profilleri\n\n");
    for (int i = 0; i < snap->host_count; i++) {
        const DossierHost *h = &snap->hosts[i];
        if (single && h != single) continue;
        fprintf(fp, "### `%s` — %s (Risk: %d/100 · %s)\n\n",
                h->ip, h->device_type, h->risk_total, dossier_risk_label(h->risk_grade));
        fprintf(fp, "- **Kimlik:** MAC `%s` · Üretici: %s · Hostname: %s · OS: %s\n",
                h->mac[0] ? h->mac : "-", h->vendor[0] ? h->vendor : "-",
                h->hostname[0] ? h->hostname : "-", h->os_guess[0] ? h->os_guess : "-");
        fprintf(fp, "- **Risk Kırılımı:** WARDEN `%d/40` · SONAR `%d/35` · ARBITER `%d/15` · AEGIS `%d/10` (%s)\n",
                h->risk_warden, h->risk_sonar, h->risk_arbiter, h->risk_aegis, h->risk_reasons);
        if (opts->inc_notes && (h->analyst_tag[0] || h->analyst_note[0])) {
            fprintf(fp, "- **Analist Etiket / Not:** `%s` — %s\n",
                    h->analyst_tag[0] ? h->analyst_tag : "-",
                    h->analyst_note[0] ? h->analyst_note : "-");
        }
        fputc('\n', fp);

        if (opts->inc_sonar && h->port_count > 0) {
            fprintf(fp, "#### Açık Portlar & Servisler\n| Port | Servis | Ürün / Sürüm | Bilgi |\n|---|---|---|---|\n");
            for (int p = 0; p < h->port_count; p++) {
                fprintf(fp, "| `%d` | ", h->ports[p].port);
                dos_fputs_md(fp, h->ports[p].service);
                fputs(" | ", fp);
                dos_fputs_md(fp, h->ports[p].product[0] ? h->ports[p].product : "-");
                if (h->ports[p].version[0]) { fputc(' ', fp); dos_fputs_md(fp, h->ports[p].version); }
                fputs(" | ", fp);
                dos_fputs_md(fp, h->ports[p].info[0] ? h->ports[p].info : "-");
                fputs(" |\n", fp);
            }
            fputc('\n', fp);
        }
        if (opts->inc_sonar && h->cve_count > 0) {
            fprintf(fp, "#### Eşleşen CVE Bulguları\n| CVE | CVSS | Port | Açıklama | Öneri |\n|---|---|---|---|---|\n");
            for (int c = 0; c < h->cve_count; c++) {
                fprintf(fp, "| `%s` | %.1f | %d | ", h->cves[c].cve_id, h->cves[c].cvss, h->cves[c].port);
                dos_fputs_md(fp, h->cves[c].description);
                fputs(" | ", fp);
                dos_fputs_md(fp, h->cves[c].recommendation);
                fputs(" |\n", fp);
            }
            fputc('\n', fp);
        }
        if (opts->inc_warden && h->alert_count > 0) {
            fprintf(fp, "#### WARDEN IDS Alarmları\n| Zaman | Önem | İmza | Karşı IP | Güven |\n|---|---|---|---|---|\n");
            for (int a = 0; a < h->alert_count; a++) {
                fprintf(fp, "| %s | %s | ", h->alerts[a].timestamp, h->alerts[a].severity);
                dos_fputs_md(fp, h->alerts[a].sig_name);
                fprintf(fp, " | `%s` | %%%u |\n", h->alerts[a].other_ip, (unsigned)h->alerts[a].confidence);
            }
            fputc('\n', fp);
        }
        if (opts->inc_arbiter && h->domain_count > 0) {
            fprintf(fp, "#### ARBITER Gözlemlenen Alan Adları\n| Domain | Erişim | Durum |\n|---|---|---|\n");
            for (int d = 0; d < h->domain_count; d++) {
                fputs("| `", fp);
                dos_fputs_md(fp, h->domains[d].domain);
                fprintf(fp, "` | %lu | %s |\n", h->domains[d].count, h->domains[d].blocked ? "ENGELLİ" : "İZİN");
            }
            fputc('\n', fp);
        }
        if (opts->inc_aegis && h->aegis_event_count > 0) {
            fprintf(fp, "#### AEGIS Otonom Müdahaleler\n| Zaman | Kural | Durum | Detay |\n|---|---|---|---|\n");
            for (int e = 0; e < h->aegis_event_count; e++) {
                char et[16];
                dos_fmt_hms(h->aegis_events[e].created_ts, et, sizeof(et));
                fprintf(fp, "| %s | ", et);
                dos_fputs_md(fp, h->aegis_events[e].rule_name);
                fprintf(fp, " | %s | ", aegis_status_name(h->aegis_events[e].status));
                dos_fputs_md(fp, h->aegis_events[e].detail[0] ? h->aegis_events[e].detail : h->aegis_events[e].outcome);
                fputs(" |\n", fp);
            }
            fputc('\n', fp);
        }
    }

    if (opts->inc_recommendations) {
        fprintf(fp, "## Öncelikli Sıkılaştırma & Düzeltme Önerileri\n\n");
        int n = 0;
        for (int i = 0; i < snap->rec_count; i++) {
            const DossierRec *r = &snap->recs[i];
            if (single && strcmp(r->host_ip, single->ip) != 0 && strcmp(r->host_ip, "*") != 0) continue;
            n++;
            fprintf(fp, "%d. **[%s · %s · `%s`]** **%s** — %s\n",
                    n, dossier_sev_label(r->priority), r->category, r->host_ip, r->title, r->action);
        }
        if (n == 0) fprintf(fp, "_Acil düzeltme gerektiren kritik bulgu saptanmadı._\n");
        fputc('\n', fp);
    }

    if (opts->inc_timeline) {
        fprintf(fp, "## Birleşik Olay Zaman Çizelgesi\n\n"
                    "| Zaman | Kaynak | Önem | Cihaz | Olay | Detay |\n"
                    "|---|---|---|---|---|---|\n");
        for (int i = 0; i < snap->timeline_count; i++) {
            const DossierTimelineEvent *ev = &snap->timeline[i];
            if (single && strcmp(ev->host_ip, single->ip) != 0) continue;
            fprintf(fp, "| %s | %s | %s | `%s` | ",
                    ev->time_str, dossier_source_label(ev->source),
                    dossier_sev_label(ev->severity), ev->host_ip);
            dos_fputs_md(fp, ev->title);
            fputs(" | ", fp);
            dos_fputs_md(fp, ev->detail);
            fputs(" |\n", fp);
        }
        fputc('\n', fp);
    }
    return 0;
}

/* ===== 3. JSON (.json) Rapor Uretici ===== */
static int dos_export_json(FILE *fp, const DossierSnapshot *snap,
                           const DossierExportOpts *opts, const DossierHost *single) {
    char gen_dt[32], auto_sum[768];
    dos_fmt_dt(snap->generated_at, gen_dt, sizeof(gen_dt));
    const char *exec_txt = opts->exec_summary[0] ? opts->exec_summary : auto_sum;
    if (!opts->exec_summary[0]) dos_auto_exec_summary(snap, single, auto_sum, sizeof(auto_sum));

    fputs("{\n  \"meta\": {\n    \"generator\": \"Ashwire DOSSIER\",\n    \"generated_at\": ", fp);
    dos_fputs_json(fp, gen_dt);
    fputs(",\n    \"title\": ", fp);
    dos_fputs_json(fp, opts->title);
    fputs(",\n    \"analyst\": ", fp);
    dos_fputs_json(fp, opts->analyst);
    fputs(",\n    \"scope\": ", fp);
    dos_fputs_json(fp, single ? "host" : "network");
    fputs(",\n    \"target_ip\": ", fp);
    dos_fputs_json(fp, single ? single->ip : "*");
    fputs(",\n    \"executive_summary\": ", fp);
    dos_fputs_json(fp, exec_txt);
    fputs("\n  },\n  \"network\": {\n    \"range\": ", fp);
    dos_fputs_json(fp, snap->network_range);
    fputs(",\n    \"interface\": ", fp);
    dos_fputs_json(fp, snap->local_iface);
    fputs(",\n    \"gateway_ip\": ", fp);
    dos_fputs_json(fp, snap->gateway_ip);
    fputs(",\n    \"local_ip\": ", fp);
    dos_fputs_json(fp, snap->local_ip);
    fprintf(fp, ",\n    \"posture_grade\": \"%s\",\n    \"risk_avg\": %d,\n    \"risk_max\": %d,\n"
                "    \"host_count\": %d,\n    \"alerts_total\": %d,\n    \"incidents_total\": %d,\n"
                "    \"open_ports_total\": %d,\n    \"vulns_total\": %d,\n    \"crit_vulns_total\": %d,\n"
                "    \"arbiter_hits\": %lu,\n    \"aegis_active\": %d\n  },\n",
            snap->posture_letter, snap->risk_avg, snap->risk_max,
            snap->host_count, snap->total_alerts, snap->total_incidents,
            snap->total_open_ports, snap->total_vulns, snap->total_crit_vulns,
            snap->total_arb_hits, snap->total_aegis_active);

    fputs("  \"hosts\": [\n", fp);
    int hfirst = 1;
    for (int i = 0; i < snap->host_count; i++) {
        const DossierHost *h = &snap->hosts[i];
        if (single && h != single) continue;
        if (!hfirst) fputs(",\n", fp);
        hfirst = 0;
        fputs("    {\n      \"ip\": ", fp); dos_fputs_json(fp, h->ip);
        fputs(", \"mac\": ", fp); dos_fputs_json(fp, h->mac);
        fputs(", \"vendor\": ", fp); dos_fputs_json(fp, h->vendor);
        fputs(", \"hostname\": ", fp); dos_fputs_json(fp, h->hostname);
        fputs(", \"device_type\": ", fp); dos_fputs_json(fp, h->device_type);
        fputs(", \"os_guess\": ", fp); dos_fputs_json(fp, h->os_guess);
        fprintf(fp, ",\n      \"risk\": {\"total\": %d, \"grade\": \"%s\", \"warden\": %d, \"sonar\": %d, \"arbiter\": %d, \"aegis\": %d, \"reasons\": ",
                h->risk_total, dossier_risk_label(h->risk_grade),
                h->risk_warden, h->risk_sonar, h->risk_arbiter, h->risk_aegis);
        dos_fputs_json(fp, h->risk_reasons);
        fputs("},\n", fp);
        if (opts->inc_notes) {
            fputs("      \"analyst\": {\"tag\": ", fp); dos_fputs_json(fp, h->analyst_tag);
            fputs(", \"note\": ", fp); dos_fputs_json(fp, h->analyst_note);
            fputs("},\n", fp);
        }
        /* SONAR */
        fputs("      \"ports\": [", fp);
        if (opts->inc_sonar) {
            for (int p = 0; p < h->port_count; p++) {
                if (p > 0) fputs(", ", fp);
                fprintf(fp, "{\"port\": %d, \"service\": ", h->ports[p].port);
                dos_fputs_json(fp, h->ports[p].service);
                fputs(", \"product\": ", fp); dos_fputs_json(fp, h->ports[p].product);
                fputs(", \"version\": ", fp); dos_fputs_json(fp, h->ports[p].version);
                fputc('}', fp);
            }
        }
        fputs("],\n      \"cves\": [", fp);
        if (opts->inc_sonar) {
            for (int c = 0; c < h->cve_count; c++) {
                if (c > 0) fputs(", ", fp);
                fputs("{\"id\": ", fp); dos_fputs_json(fp, h->cves[c].cve_id);
                fprintf(fp, ", \"port\": %d, \"cvss\": %.1f, \"severity\": ", h->cves[c].port, h->cves[c].cvss);
                dos_fputs_json(fp, h->cves[c].severity);
                fputs(", \"recommendation\": ", fp); dos_fputs_json(fp, h->cves[c].recommendation);
                fputc('}', fp);
            }
        }
        fputs("],\n      \"alerts\": [", fp);
        if (opts->inc_warden) {
            for (int a = 0; a < h->alert_count; a++) {
                if (a > 0) fputs(", ", fp);
                fputs("{\"timestamp\": ", fp); dos_fputs_json(fp, h->alerts[a].timestamp);
                fputs(", \"severity\": ", fp); dos_fputs_json(fp, h->alerts[a].severity);
                fputs(", \"signature\": ", fp); dos_fputs_json(fp, h->alerts[a].sig_name);
                fprintf(fp, ", \"confidence\": %u}", (unsigned)h->alerts[a].confidence);
            }
        }
        fputs("],\n      \"domains\": [", fp);
        if (opts->inc_arbiter) {
            for (int d = 0; d < h->domain_count; d++) {
                if (d > 0) fputs(", ", fp);
                fputs("{\"domain\": ", fp); dos_fputs_json(fp, h->domains[d].domain);
                fprintf(fp, ", \"count\": %lu, \"blocked\": %s}",
                        h->domains[d].count, h->domains[d].blocked ? "true" : "false");
            }
        }
        fputs("],\n      \"aegis_events\": [", fp);
        if (opts->inc_aegis) {
            for (int e = 0; e < h->aegis_event_count; e++) {
                if (e > 0) fputs(", ", fp);
                fputs("{\"rule\": ", fp); dos_fputs_json(fp, h->aegis_events[e].rule_name);
                fputs(", \"status\": ", fp); dos_fputs_json(fp, aegis_status_name(h->aegis_events[e].status));
                fputs(", \"detail\": ", fp); dos_fputs_json(fp, h->aegis_events[e].detail);
                fputc('}', fp);
            }
        }
        fputs("]\n    }", fp);
    }
    fputs("\n  ],\n  \"recommendations\": [\n", fp);
    if (opts->inc_recommendations) {
        int rfirst = 1;
        for (int i = 0; i < snap->rec_count; i++) {
            const DossierRec *r = &snap->recs[i];
            if (single && strcmp(r->host_ip, single->ip) != 0 && strcmp(r->host_ip, "*") != 0) continue;
            if (!rfirst) fputs(",\n", fp);
            rfirst = 0;
            fputs("    {\"priority\": ", fp); dos_fputs_json(fp, dossier_sev_label(r->priority));
            fputs(", \"category\": ", fp); dos_fputs_json(fp, r->category);
            fputs(", \"host_ip\": ", fp); dos_fputs_json(fp, r->host_ip);
            fputs(", \"title\": ", fp); dos_fputs_json(fp, r->title);
            fputs(", \"action\": ", fp); dos_fputs_json(fp, r->action);
            fputc('}', fp);
        }
    }
    fputs("\n  ],\n  \"timeline\": [\n", fp);
    if (opts->inc_timeline) {
        int tfirst = 1;
        for (int i = 0; i < snap->timeline_count; i++) {
            const DossierTimelineEvent *ev = &snap->timeline[i];
            if (single && strcmp(ev->host_ip, single->ip) != 0) continue;
            if (!tfirst) fputs(",\n", fp);
            tfirst = 0;
            fputs("    {\"time\": ", fp); dos_fputs_json(fp, ev->time_str);
            fputs(", \"source\": ", fp); dos_fputs_json(fp, dossier_source_label(ev->source));
            fputs(", \"severity\": ", fp); dos_fputs_json(fp, dossier_sev_label(ev->severity));
            fputs(", \"host_ip\": ", fp); dos_fputs_json(fp, ev->host_ip);
            fputs(", \"title\": ", fp); dos_fputs_json(fp, ev->title);
            fputs(", \"detail\": ", fp); dos_fputs_json(fp, ev->detail);
            fputc('}', fp);
        }
    }
    fputs("\n  ]\n}\n", fp);
    return 0;
}

/* ===== Genel Disa Aktarma Giris Noktasi ===== */
int dossier_export_report(const DossierSnapshot *snap,
                          const DossierExportOpts *opts,
                          char *out_path, size_t out_path_sz,
                          char *err_out, size_t err_sz) {
    if (out_path && out_path_sz) out_path[0] = '\0';
    if (err_out && err_sz) err_out[0] = '\0';
    if (!snap || !opts) {
        if (err_out) snprintf(err_out, err_sz, "Geçersiz rapor parametreleri.");
        return -1;
    }

    const DossierHost *single = NULL;
    if (opts->scope == DOSSIER_SCOPE_HOST) {
        for (int i = 0; i < snap->host_count; i++) {
            if (strcmp(snap->hosts[i].ip, opts->target_ip) == 0) {
                single = &snap->hosts[i];
                break;
            }
        }
        if (!single) {
            if (err_out) snprintf(err_out, err_sz, "Seçili cihaz anlık görüntüde bulunamadı.");
            return -1;
        }
    }

    char dir[260];
    if (opts->output_dir[0]) {
        if (opts->output_dir[0] == '~' && (opts->output_dir[1] == '/' || opts->output_dir[1] == '\0')) {
            char home[200];
            dos_resolve_user_home(home, sizeof(home), NULL, NULL);
            snprintf(dir, sizeof(dir), "%.180s%.75s", home, opts->output_dir + 1);
        } else {
            snprintf(dir, sizeof(dir), "%.255s", opts->output_dir);
        }
    } else {
        dossier_default_report_dir(dir, sizeof(dir));
    }

    if (dos_mkdir_p(dir) != 0) {
        if (err_out) snprintf(err_out, err_sz, "Kayıt klasörü oluşturulamadı: %.120s", dir);
        return -1;
    }

    time_t now = time(NULL);
    struct tm tmv;
    localtime_r(&now, &tmv);
    char ts[24];
    strftime(ts, sizeof(ts), "%Y%m%d_%H%M%S", &tmv);

    const char *ext = (opts->format == DOSSIER_FMT_HTML) ? "html"
                      : (opts->format == DOSSIER_FMT_MARKDOWN ? "md" : "json");

    char fname[128];
    if (single) {
        char sip[48];
        size_t j = 0;
        for (size_t i = 0; single->ip[i] && j + 1 < sizeof(sip); i++) {
            char c = single->ip[i];
            sip[j++] = (isalnum((unsigned char)c)) ? c : '_';
        }
        sip[j] = '\0';
        snprintf(fname, sizeof(fname), "ashwire_cihaz_%.40s_%s.%s", sip, ts, ext);
    } else {
        snprintf(fname, sizeof(fname), "ashwire_ag_raporu_%s.%s", ts, ext);
    }

    char full[400];
    size_t dlen = strlen(dir);
    while (dlen > 1 && dir[dlen - 1] == '/') dir[--dlen] = '\0';
    snprintf(full, sizeof(full), "%.255s/%.127s", dir, fname);

    FILE *fp = fopen(full, "w");
    if (!fp) {
        if (err_out) snprintf(err_out, err_sz, "Dosya yazılamadı: %s", strerror(errno));
        return -1;
    }

    int rc = 0;
    if (opts->format == DOSSIER_FMT_HTML)          rc = dos_export_html(fp, snap, opts, single);
    else if (opts->format == DOSSIER_FMT_MARKDOWN) rc = dos_export_md(fp, snap, opts, single);
    else                                           rc = dos_export_json(fp, snap, opts, single);

    fclose(fp);
    dos_fix_owner(full);
    if (out_path && out_path_sz) snprintf(out_path, out_path_sz, "%s", full);
    return rc;
}

/* ===== Olusturulan HTML/Raporu Tarayicida Ac (Non-blocking, double-fork, sudo-safe) ===== */
int dossier_open_in_browser(const char *path) {
    if (!path || !path[0]) return -1;
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        setsid();
        pid_t gp = fork();
        if (gp != 0) _exit(0);
        /* sudo altindaysa gercek kullanici oturumuna dus */
        if (geteuid() == 0) {
            const char *su = getenv("SUDO_USER");
            if (su && su[0] && strcmp(su, "root") != 0) {
                struct passwd *pw = getpwnam(su);
                if (pw) {
                    if (setgid(pw->pw_gid) == 0 && setuid(pw->pw_uid) == 0) {
                        setenv("HOME", pw->pw_dir, 1);
                        setenv("USER", pw->pw_name, 1);
                    }
                }
            }
        }
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > 2) close(devnull);
        }
        execlp("xdg-open", "xdg-open", path, (char *)NULL);
        _exit(127);
    }
    waitpid(pid, NULL, 0);
    return 0;
}
