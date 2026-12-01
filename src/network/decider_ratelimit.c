/*
 * decider_ratelimit.c — Decider per-IP bant genisligi sinirlama.
 *
 * TEK YOL: tc/HTB + iptables mangle MARK. Userspace token-bucket yok,
 * sessiz fallback yok. Komutlar decider.c'deki tek yurutme yolundan
 * (dc_exec: fork + execv, kabuk yok) gecer.
 *
 * Kurulan yapi (LAN arayuzu = <if>):
 *
 *   INDIRME (gateway -> istemci)
 *     iptables -t mangle -A POSTROUTING -o <if> -d <ip> -j MARK --set-mark <m>
 *     tc qdisc  add dev <if> root handle 1: htb            (yoksa)
 *     tc class  replace dev <if> parent 1: classid 1:<s> htb rate <d>kbit ceil <d>kbit
 *     tc filter add dev <if> parent 1: protocol all handle <m> fw flowid 1:<s>
 *
 *   YUKLEME (istemci -> gateway)
 *     tc qdisc  add dev <if> handle ffff: ingress           (yoksa)
 *     tc filter add dev <if> parent ffff: pref 1 protocol all \
 *                u32 match u32 0 0 action mirred egress redirect dev ifb0
 *     tc qdisc  add dev ifb0 root handle 2: htb             (yoksa)
 *     tc class  replace dev ifb0 parent 2: classid 2:<s> htb rate <u>kbit ceil <u>kbit
 *     iptables -t mangle -A PREROUTING -i <if> -s <ip> -j MARK --set-mark <m>
 *     tc filter add dev ifb0 parent 2: protocol all handle <m> fw flowid 2:<s>
 *
 *   ifb0 secimi: tc ingress qdisc'i yalnizca police/drop yapabilir, HTB ile
 *   gercek sekillendirme yapamaz. Bu yuzden yukleme yonu ifb0'a yonlendirilip
 *   oradaki HTB class'i ile sinirlanir. ifb0 modulu/cihazi yoksa olusturulur;
 *   basarisiz olursa islem TAMAMEN geri alinir ve DEC_RL_ERR_IFB doner
 *   (kismi uygulama birakilmaz).
 *
 * Kaldirma: mark kurallari, filtreler ve class'lar tek tek silinir. Sonuc
 * tablo bosaldiginda bizim kurdugumuz kok qdisc / ingress / ifb0 de kaldirilir;
 * baska bir aracin kurdugu qdisc'e dokunulmaz (sahiplik bayraklari).
 *
 * Kilit: tek bir dc_rl_lock tabloyu, kompaksiyonu ve cekirdek durumunu
 * korur. Kayit basina ayri mutex KULLANILMAZ: kaldirma sirasinda dizi
 * sikistirildigi icin kayit basina kilit, tasinan kayitla yarisirdi.
 * Kilit altinda canli bir kayit memset ile sifirlanmaz; yalnizca yeni
 * ayrilan slot sifirlanir.
 */
#include "decider.h"
#include "decider_ratelimit.h"
#include "decider_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>
#include <limits.h>
#include <arpa/inet.h>

#define RL_TAG "[DECIDER][RL]"

/* tc class minor = mark'in alt 16 biti: 1..DEC_RL_MAX */
#define DEC_RL_MARK_BASE 0xDEC00000u
#define DEC_RL_IFB       "ifb0"
#define DEC_RL_IFB_QDISC "2:"
#define DEC_RL_LAN_QDISC "1:"

static DeciderRateLimitRule dc_rl[DEC_RL_MAX];
static int dc_rl_count = 0;
static platform_mutex_t dc_rl_lock;
static platform_mutex_t dc_rl_boot = PTHREAD_MUTEX_INITIALIZER;
static int dc_rl_inited = 0;

/* Arac yollari (bir kez cozulur): 0 = bilinmiyor, 1 = var, -1 = yok */
static char dc_tc_path[PATH_MAX];
static int  dc_tc_state = 0;
static char dc_ip_path[PATH_MAX];
static int  dc_ip_state = 0;
static char dc_mp_path[PATH_MAX];
static int  dc_mp_state = 0;

/* Cekirdek tarafinda BIZIM kurdugumuz nesneler (temizlikte yalnizca bunlar
 * kaldirilir; onceden var olan qdisc/ifb cihazina dokunulmaz). */
static int dc_rl_own_root = 0;
static int dc_rl_own_ingress = 0;
static int dc_rl_have_redirect = 0;
static int dc_rl_ifb_ready = 0;
static int dc_rl_own_ifb_dev = 0;
static int dc_rl_own_ifb_root = 0;

/* ==================================================================
 *   Arac cozumleme + komut yurutme
 * ================================================================== */

static int dc_rl_tool(const char *name, char *out, size_t outsz) {
    static const char *dirs[] = {
        "/usr/sbin", "/sbin", "/usr/bin", "/bin",
        "/usr/local/sbin", "/usr/local/bin", NULL
    };
    char cand[PATH_MAX];
    for (int i = 0; dirs[i]; i++) {
        snprintf(cand, sizeof(cand), "%s/%s", dirs[i], name);
        if (access(cand, X_OK) == 0) {
            strncpy(out, cand, outsz - 1);
            out[outsz - 1] = '\0';
            return 0;
        }
    }
    const char *path = getenv("PATH");
    if (path) {
        char buf[4096];
        strncpy(buf, path, sizeof(buf) - 1);
        buf[sizeof(buf) - 1] = '\0';
        char *save = NULL;
        for (char *d = strtok_r(buf, ":", &save); d; d = strtok_r(NULL, ":", &save)) {
            if (!d[0]) continue;
            snprintf(cand, sizeof(cand), "%s/%s", d, name);
            if (access(cand, X_OK) == 0) {
                strncpy(out, cand, outsz - 1);
                out[outsz - 1] = '\0';
                return 0;
            }
        }
    }
    return -1;
}

/* tc bulunamazsa NULL: cagiran taraf DEC_RL_ERR_TC dondurur (sessiz yutma yok). */
static const char *dc_rl_tc(void) {
    if (dc_tc_state == 0) {
        if (dc_rl_tool("tc", dc_tc_path, sizeof(dc_tc_path)) == 0) {
            dc_tc_state = 1;
        } else {
            dc_tc_state = -1;
            fprintf(stderr, "%s tc binary bulunamadi — rate limit uygulanamaz\n", RL_TAG);
        }
    }
    return dc_tc_state == 1 ? dc_tc_path : NULL;
}

static const char *dc_rl_ip_tool(void) {
    if (dc_ip_state == 0) {
        dc_ip_state = (dc_rl_tool("ip", dc_ip_path, sizeof(dc_ip_path)) == 0) ? 1 : -1;
    }
    return dc_ip_state == 1 ? dc_ip_path : NULL;
}

static const char *dc_rl_modprobe(void) {
    if (dc_mp_state == 0) {
        dc_mp_state = (dc_rl_tool("modprobe", dc_mp_path, sizeof(dc_mp_path)) == 0) ? 1 : -1;
    }
    return dc_mp_state == 1 ? dc_mp_path : NULL;
}

/* dc_exec uzerinden tc komutu; basarisizlikta -1 (komut stderr'e loglanir). */
static int dc_tc_exec(char *const argv[]) {
    int rc = dc_exec(argv);
    if (rc != 0) {
        fprintf(stderr, "%s komut basarisiz (rc=%d):", RL_TAG, rc);
        for (int i = 0; argv[i] && i < 7; i++) fprintf(stderr, " %s", argv[i]);
        fprintf(stderr, "\n");
        return -1;
    }
    return 0;
}

/* tc <obj> <op> dev <dev> <serbest argumanlar...> (NULL ile biter) */
static int dc_tc_cmd(const char *tc, const char *obj, const char *op,
                     const char *dev, ...) {
    char *argv[24];
    int n = 0;
    argv[n++] = (char *)tc;
    argv[n++] = (char *)obj;
    argv[n++] = (char *)op;
    if (dev && dev[0]) {
        argv[n++] = (char *)"dev";
        argv[n++] = (char *)dev;
    }
    va_list ap;
    va_start(ap, dev);
    const char *a;
    while ((a = va_arg(ap, const char *)) != NULL && n < 23) argv[n++] = (char *)a;
    va_end(ap);
    argv[n] = NULL;
    return dc_tc_exec(argv);
}

/* mangle MARK kurali ekle/sil. dir_flag "-o"/"-i", ip_flag "-d"/"-s".
 * Eklemeden once ayni kural silinir: tekrar uygulamada cift kayit olusmaz. */
static int dc_ipt_mark(const char *bin, int add, const char *chain,
                       const char *dir_flag, const char *iface,
                       const char *ip_flag, const char *ip, unsigned mark) {
    char ms[16];
    snprintf(ms, sizeof(ms), "0x%08x", mark);
    char *a[] = {
        (char *)bin, "-t", "mangle", (char *)(add ? "-A" : "-D"), (char *)chain,
        (char *)dir_flag, (char *)iface, (char *)ip_flag, (char *)ip,
        "-j", "MARK", "--set-mark", ms, NULL
    };
    return dc_exec(a) == 0 ? 0 : -1;
}

static void dc_ipt_mark_del_all(const char *bin, const char *chain,
                                const char *dir_flag, const char *iface,
                                const char *ip_flag, const char *ip,
                                unsigned mark) {
    /* Nadir de olsa cift kayit kalmis olabilir: iki kez dene. */
    for (int i = 0; i < 2; i++) {
        if (dc_ipt_mark(bin, 0, chain, dir_flag, iface, ip_flag, ip, mark) != 0)
            break;
    }
}

/* Mark kuralini tekille: once varsa sil, sonra ekle (onceki calismadan
 * kalan yetim kural varsa cift kayit olusmaz). */
static int dc_ipt_mark_set(const char *bin, const char *chain,
                           const char *dir_flag, const char *iface,
                           const char *ip_flag, const char *ip, unsigned mark) {
    dc_ipt_mark_del_all(bin, chain, dir_flag, iface, ip_flag, ip, mark);
    return dc_ipt_mark(bin, 1, chain, dir_flag, iface, ip_flag, ip, mark);
}

/* ==================================================================
 *   Kok qdisc / ifb hatti
 * ================================================================== */

static int dc_rl_ensure_root(const char *tc, const char *iface) {
    char out[2048];
    char *show[] = {(char *)tc, "qdisc", "show", "dev", (char *)iface, NULL};
    if (dc_exec_out(show, out, sizeof(out)) != 0) return -1;

    if (!strstr(out, "htb 1:")) {
        /* Kok qdisc yoksa kur. Baska bir aracin qdisc'i varsa "add" hata
         * verir; bu durumda sessizce uzerine YAZILMAZ, hata dondurulur. */
        if (dc_tc_cmd(tc, "qdisc", "add", iface, "root", "handle", "1:",
                      "htb", NULL) != 0)
            return -1;
        dc_rl_own_root = 1;
    }
    return 0;
}

/* ifb0 + ingress yonlendirmesi (yukleme yonu icin). Basarisizsa -1. */
static int dc_rl_ensure_ifb(const char *tc, const char *iface) {
    if (dc_rl_ifb_ready) return 0;

    /* ifb modulu (built-in olabilir; modprobe yoksa da denenir) */
    const char *mp = dc_rl_modprobe();
    if (mp) {
        char *a[] = {(char *)mp, "ifb", NULL};
        dc_exec(a);
    }

    const char *iptool = dc_rl_ip_tool();
    if (!iptool) {
        fprintf(stderr, "%s 'ip' binary bulunamadi — ifb kurulamaz\n", RL_TAG);
        return -1;
    }

    char out[2048];
    char *show_ifb[] = {(char *)iptool, "link", "show", (char *)DEC_RL_IFB, NULL};
    if (dc_exec_out(show_ifb, out, sizeof(out)) != 0) {
        char *add[] = {(char *)iptool, "link", "add", (char *)DEC_RL_IFB,
                       "type", "ifb", NULL};
        if (dc_exec(add) != 0) return -1;
        dc_rl_own_ifb_dev = 1;
    }
    {
        char *up[] = {(char *)iptool, "link", "set", (char *)DEC_RL_IFB, "up", NULL};
        if (dc_exec(up) != 0) return -1;
    }

    /* LAN ingress qdisc'i (yoksa) */
    char *qshow[] = {(char *)tc, "qdisc", "show", "dev", (char *)iface, NULL};
    if (dc_exec_out(qshow, out, sizeof(out)) != 0) return -1;
    if (!strstr(out, "ingress")) {
        if (dc_tc_cmd(tc, "qdisc", "add", iface, "handle", "ffff:",
                      "ingress", NULL) != 0)
            return -1;
        dc_rl_own_ingress = 1;
    }

    /* Tum ingress'i ifb0'a yonlendir. pref 1 kullanilir ki temizlikte
     * yalnizca BU filtre silinsin (baskasinin ingress filtresi kalmasin).
     * Once ayni pref varsa sil: onceki calismadan kalan filtre EEXIST
     * yuzunden yeniden kurulumu engellemesin. */
    dc_tc_cmd(tc, "filter", "del", iface, "parent", "ffff:", "pref", "1", NULL);
    if (dc_tc_cmd(tc, "filter", "add", iface, "parent", "ffff:", "pref", "1",
                  "protocol", "all", "u32", "match", "u32", "0", "0",
                  "action", "mirred", "egress", "redirect", "dev", DEC_RL_IFB,
                  NULL) != 0)
        return -1;
    dc_rl_have_redirect = 1;

    /* ifb0 kok htb (yoksa) */
    char *show2[] = {(char *)tc, "qdisc", "show", "dev", (char *)DEC_RL_IFB, NULL};
    if (dc_exec_out(show2, out, sizeof(out)) != 0) return -1;
    if (!strstr(out, "htb 2:")) {
        if (dc_tc_cmd(tc, "qdisc", "add", DEC_RL_IFB, "root", "handle", "2:",
                      "htb", NULL) != 0)
            return -1;
        dc_rl_own_ifb_root = 1;
    }

    dc_rl_ifb_ready = 1;
    return 0;
}

/* Tablo bosaldiginda: yalnizca bizim kurdugumuz nesneleri kaldir. */
static void dc_rl_teardown(void) {
    char iface[64] = {0};
    int have_iface = (dc_get_iface(iface, sizeof(iface)) == 0);
    const char *tc = dc_rl_tc();

    if (tc && have_iface && dc_rl_have_redirect) {
        dc_tc_cmd(tc, "filter", "del", iface, "parent", "ffff:", "pref", "1", NULL);
        dc_rl_have_redirect = 0;
    }
    if (tc && dc_rl_own_ifb_root) {
        dc_tc_cmd(tc, "qdisc", "del", DEC_RL_IFB, "root", NULL);
        dc_rl_own_ifb_root = 0;
    }
    if (tc && have_iface && dc_rl_own_ingress) {
        dc_tc_cmd(tc, "qdisc", "del", iface, "ingress", NULL);
        dc_rl_own_ingress = 0;
    }
    if (dc_rl_own_ifb_dev) {
        const char *iptool = dc_rl_ip_tool();
        if (iptool) {
            char *down[] = {(char *)iptool, "link", "set", (char *)DEC_RL_IFB,
                            "down", NULL};
            char *del[]  = {(char *)iptool, "link", "del", (char *)DEC_RL_IFB, NULL};
            dc_exec(down);
            dc_exec(del);
        }
        dc_rl_own_ifb_dev = 0;
    }
    dc_rl_ifb_ready = 0;
    if (tc && have_iface && dc_rl_own_root) {
        dc_tc_cmd(tc, "qdisc", "del", iface, "root", NULL);
        dc_rl_own_root = 0;
    }
}

/* ==================================================================
 *   Cekirdek kural kur / sok  (dc_rl_lock tutulur)
 * ================================================================== */

static int dc_rl_kernel_apply(const char *tc, const char *ipt,
                              const char *iface, DeciderRateLimitRule *r) {
    unsigned slot = r->mark & 0xFFFFu;
    char cls_lan[32], cls_ifb[32], rate[32], mstr[16];

    snprintf(mstr, sizeof(mstr), "0x%08x", r->mark);
    snprintf(cls_lan, sizeof(cls_lan), "1:%u", slot);
    snprintf(cls_ifb, sizeof(cls_ifb), "2:%u", slot);

    /* --- Indirme: LAN kok htb + class + fw filtresi + mangle mark --- */
    if (dc_rl_ensure_root(tc, iface) != 0) return DEC_RL_ERR_TC;

    snprintf(rate, sizeof(rate), "%dkbit", r->down_kbps);
    if (dc_tc_cmd(tc, "class", "replace", iface, "parent", "1:",
                  "classid", cls_lan, "htb", "rate", rate, "ceil", rate,
                  NULL) != 0)
        return DEC_RL_ERR_TC;

    if (dc_ipt_mark_set(ipt, "POSTROUTING", "-o", iface, "-d", r->target_ip,
                        r->mark) != 0)
        return DEC_RL_ERR_IPTABLES;

    dc_tc_cmd(tc, "filter", "del", iface, "parent", "1:", "handle", mstr,
              "fw", NULL);
    if (dc_tc_cmd(tc, "filter", "add", iface, "parent", "1:", "protocol",
                  "all", "handle", mstr, "fw", "flowid", cls_lan, NULL) != 0)
        return DEC_RL_ERR_TC;
    r->down_eff_kbps = r->down_kbps;

    /* --- Yukleme (istenmisse): ifb0 hatti --- */
    if (r->up_kbps > 0) {
        if (dc_rl_ensure_ifb(tc, iface) != 0) return DEC_RL_ERR_IFB;

        snprintf(rate, sizeof(rate), "%dkbit", r->up_kbps);
        if (dc_tc_cmd(tc, "class", "replace", DEC_RL_IFB, "parent", "2:",
                      "classid", cls_ifb, "htb", "rate", rate, "ceil", rate,
                      NULL) != 0)
            return DEC_RL_ERR_IFB;

        if (dc_ipt_mark_set(ipt, "PREROUTING", "-i", iface, "-s",
                            r->target_ip, r->mark) != 0)
            return DEC_RL_ERR_IPTABLES;

        dc_tc_cmd(tc, "filter", "del", DEC_RL_IFB, "parent", "2:", "handle",
                  mstr, "fw", NULL);
        if (dc_tc_cmd(tc, "filter", "add", DEC_RL_IFB, "parent", "2:",
                      "protocol", "all", "handle", mstr, "fw", "flowid",
                      cls_ifb, NULL) != 0)
            return DEC_RL_ERR_IFB;
        r->up_eff_kbps = r->up_kbps;
    }
    return DEC_RL_OK;
}

/* Kaydin cekirdek tarafini tamamen sok. iface NULL ise iptables adimi atlanir
 * (arayuz kaybolduysa en azindan tc tarafi temizlenir). */
static void dc_rl_kernel_clear(const char *tc, const char *ipt,
                               const char *iface, DeciderRateLimitRule *r) {
    if (!r->mark) {
        r->applied = 0;
        r->down_eff_kbps = 0;
        r->up_eff_kbps = 0;
        return;
    }

    unsigned slot = r->mark & 0xFFFFu;
    char cls_lan[32], cls_ifb[32], mstr[16];
    snprintf(mstr, sizeof(mstr), "0x%08x", r->mark);
    snprintf(cls_lan, sizeof(cls_lan), "1:%u", slot);
    snprintf(cls_ifb, sizeof(cls_ifb), "2:%u", slot);

    if (ipt && iface && iface[0]) {
        dc_ipt_mark_del_all(ipt, "POSTROUTING", "-o", iface, "-d",
                            r->target_ip, r->mark);
        if (r->up_kbps > 0)
            dc_ipt_mark_del_all(ipt, "PREROUTING", "-i", iface, "-s",
                                r->target_ip, r->mark);
    }

    if (tc && iface && iface[0]) {
        dc_tc_cmd(tc, "filter", "del", iface, "parent", "1:", "handle", mstr,
                  "fw", NULL);
        dc_tc_cmd(tc, "class", "del", iface, "parent", "1:", "classid",
                  cls_lan, NULL);
        if (r->up_kbps > 0) {
            dc_tc_cmd(tc, "filter", "del", DEC_RL_IFB, "parent", "2:",
                      "handle", mstr, "fw", NULL);
            dc_tc_cmd(tc, "class", "del", DEC_RL_IFB, "parent", "2:",
                      "classid", cls_ifb, NULL);
        }
    }

    r->applied = 0;
    r->down_eff_kbps = 0;
    r->up_eff_kbps = 0;
    r->mark = 0;
}

/* ==================================================================
 *   Tablo yardimcilari (dc_rl_lock tutulur)
 * ================================================================== */

static int dc_rl_find_locked(const char *ip) {
    for (int i = 0; i < dc_rl_count; i++)
        if (strcmp(dc_rl[i].target_ip, ip) == 0) return i;
    return -1;
}

/* Kullanilmayan en kucuk class minor'ini bul (1..DEC_RL_MAX). */
static unsigned dc_rl_alloc_slot_locked(void) {
    for (unsigned s = 1; s <= (unsigned)DEC_RL_MAX; s++) {
        int used = 0;
        for (int i = 0; i < dc_rl_count; i++) {
            if ((dc_rl[i].mark & 0xFFFFu) == s) { used = 1; break; }
        }
        if (!used) return s;
    }
    return 0;
}

static void dc_rl_remove_locked(const char *ip, const char *tc,
                                const char *ipt, const char *iface) {
    int i = dc_rl_find_locked(ip);
    if (i < 0) return;
    dc_rl_kernel_clear(tc, ipt, iface, &dc_rl[i]);
    /* Dizi sikistirma: kayitlar kopyalanir, canli kayit sifirlanmaz. */
    for (int k = i; k < dc_rl_count - 1; k++) dc_rl[k] = dc_rl[k + 1];
    dc_rl_count--;
    if (dc_rl_count == 0) dc_rl_teardown();
}

static int dc_rl_valid_ip(const char *ip) {
    struct in_addr a;
    return ip && ip[0] && inet_pton(AF_INET, ip, &a) == 1;
}

/* ==================================================================
 *   Yasam dongusu
 * ================================================================== */

void decider_ratelimit_init(void) {
    platform_mutex_lock(&dc_rl_boot);
    if (!dc_rl_inited) {
        memset(dc_rl, 0, sizeof(dc_rl));   /* tablo henuz kimseye acik degil */
        dc_rl_count = 0;
        platform_mutex_init(&dc_rl_lock);
        dc_rl_inited = 1;
    }
    platform_mutex_unlock(&dc_rl_boot);
}

void decider_ratelimit_cleanup(void) {
    if (!dc_rl_inited) return;

    char iface[64] = {0};
    int have_iface = (dc_get_iface(iface, sizeof(iface)) == 0);
    const char *tc = dc_rl_tc();
    const char *ipt = dc_ipt_path();

    platform_mutex_lock(&dc_rl_lock);
    for (int i = 0; i < dc_rl_count; i++)
        dc_rl_kernel_clear(tc, ipt, have_iface ? iface : NULL, &dc_rl[i]);
    dc_rl_count = 0;
    dc_rl_teardown();
    platform_mutex_unlock(&dc_rl_lock);
}

/* ==================================================================
 *   Public API
 * ================================================================== */

int decider_ratelimit_set(const char *ip, int down_kbps, int up_kbps) {
    decider_ratelimit_init();
    if (!dc_rl_valid_ip(ip)) return DEC_RL_ERR_ARGS;
    if (down_kbps < 0 || up_kbps < 0) return DEC_RL_ERR_ARGS;
    if (down_kbps > DEC_RL_MAX_KBPS || up_kbps > DEC_RL_MAX_KBPS)
        return DEC_RL_ERR_ARGS;
    if (down_kbps == 0 && up_kbps == 0) {
        decider_ratelimit_remove(ip);
        return DEC_RL_OK;
    }

    char iface[64] = {0};
    int have_iface = (dc_get_iface(iface, sizeof(iface)) == 0);
    const char *tc  = dc_rl_tc();
    const char *ipt = dc_ipt_path();

    int rc = DEC_RL_OK;
    platform_mutex_lock(&dc_rl_lock);

    int idx = dc_rl_find_locked(ip);
    int existed = (idx >= 0);
    if (!existed) {
        if (dc_rl_count >= DEC_RL_MAX) {
            platform_mutex_unlock(&dc_rl_lock);
            return DEC_RL_ERR_FULL;
        }
        idx = dc_rl_count++;
        DeciderRateLimitRule *n = &dc_rl[idx];
        memset(n, 0, sizeof(*n));          /* YENI slot: kimse okumuyor */
        strncpy(n->target_ip, ip, sizeof(n->target_ip) - 1);
        n->enabled = 1;
    }

    DeciderRateLimitRule *r = &dc_rl[idx];

    /* Once ESKI degerlerle cekirdek kurallarini sok: boylece up_kbps 0'a
     * cekildiginde de eski yukleme class'i kaldirilir. */
    if (existed) dc_rl_kernel_clear(tc, ipt, have_iface ? iface : NULL, r);

    /* Mark/slot her zaman dolu olmali (onceki temizlik sifirlamis olabilir). */
    if (!r->mark) r->mark = DEC_RL_MARK_BASE | dc_rl_alloc_slot_locked();

    r->down_kbps = down_kbps;
    r->up_kbps = up_kbps;
    r->enabled = 1;
    r->error = DEC_RL_OK;
    r->applied = 0;

    if (!have_iface) {
        rc = DEC_RL_ERR_IFACE;
    } else if (!tc) {
        rc = DEC_RL_ERR_TC;
    } else if (!ipt || access(ipt, X_OK) != 0) {
        rc = DEC_RL_ERR_IPTABLES;
    } else {
        rc = dc_rl_kernel_apply(tc, ipt, iface, r);
        if (rc == DEC_RL_OK) {
            r->applied = 1;
        } else {
            /* Kismi kurulum birakma: ne varsa geri al. */
            dc_rl_kernel_clear(tc, ipt, iface, r);
        }
    }

    if (rc != DEC_RL_OK) r->error = rc;

    platform_mutex_unlock(&dc_rl_lock);

    if (rc == DEC_RL_OK) {
        fprintf(stderr, "%s %s -> indirme %dkbit / yukleme %dkbit\n",
                RL_TAG, ip, down_kbps, up_kbps);
    }
    return rc;
}

int decider_ratelimit_get(const char *ip, DeciderRateLimitRule *out) {
    decider_ratelimit_init();
    if (!ip || !out) return 0;
    platform_mutex_lock(&dc_rl_lock);
    int i = dc_rl_find_locked(ip);
    if (i >= 0) *out = dc_rl[i];           /* kilit altinda kopyala */
    platform_mutex_unlock(&dc_rl_lock);
    return i >= 0 ? 1 : 0;
}

void decider_ratelimit_remove(const char *ip) {
    decider_ratelimit_init();
    if (!ip || !ip[0]) return;

    char iface[64] = {0};
    int have_iface = (dc_get_iface(iface, sizeof(iface)) == 0);
    const char *tc = dc_rl_tc();
    const char *ipt = dc_ipt_path();

    platform_mutex_lock(&dc_rl_lock);
    dc_rl_remove_locked(ip, tc, ipt, have_iface ? iface : NULL);
    platform_mutex_unlock(&dc_rl_lock);
}

void decider_ratelimit_clear_all(void) {
    decider_ratelimit_init();

    char iface[64] = {0};
    int have_iface = (dc_get_iface(iface, sizeof(iface)) == 0);
    const char *tc = dc_rl_tc();
    const char *ipt = dc_ipt_path();

    platform_mutex_lock(&dc_rl_lock);
    for (int i = 0; i < dc_rl_count; i++)
        dc_rl_kernel_clear(tc, ipt, have_iface ? iface : NULL, &dc_rl[i]);
    dc_rl_count = 0;
    dc_rl_teardown();
    platform_mutex_unlock(&dc_rl_lock);
}

int decider_ratelimit_list(DeciderRateLimitRule *out, int max, int *count) {
    decider_ratelimit_init();
    if (count) *count = 0;

    platform_mutex_lock(&dc_rl_lock);
    int n = 0;
    if (out && max > 0) {
        n = dc_rl_count < max ? dc_rl_count : max;
        if (n > 0) memcpy(out, dc_rl, (size_t)n * sizeof(*out));
    }
    if (count) *count = dc_rl_count;
    platform_mutex_unlock(&dc_rl_lock);
    return n;
}

int decider_ratelimit_apply_bulk(const char **ips, int count,
                                 int down_kbps, int up_kbps) {
    if (!ips || count <= 0) return DEC_RL_ERR_ARGS;
    int first = DEC_RL_OK;
    for (int i = 0; i < count; i++) {
        if (!ips[i] || !ips[i][0]) continue;
        int rc = decider_ratelimit_set(ips[i], down_kbps, up_kbps);
        if (rc != DEC_RL_OK && first == DEC_RL_OK) first = rc;
    }
    return first;
}

void decider_ratelimit_remove_bulk(const char **ips, int count) {
    if (!ips || count <= 0) return;
    for (int i = 0; i < count; i++) {
        if (ips[i] && ips[i][0]) decider_ratelimit_remove(ips[i]);
    }
}

const char *decider_ratelimit_strerror(int code) {
    switch (code) {
    case DEC_RL_OK:           return "tamam";
    case DEC_RL_ERR_ARGS:     return "gecersiz IP veya deger";
    case DEC_RL_ERR_TC:       return "tc bulunamadi / komut basarisiz";
    case DEC_RL_ERR_IPTABLES: return "iptables kullanilamadi";
    case DEC_RL_ERR_IFACE:    return "ag arayuzu bilinmiyor";
    case DEC_RL_ERR_IFB:      return "ifb/ingress hatti kurulamadi";
    case DEC_RL_ERR_FULL:     return "rate limit tablosu dolu";
    case DEC_RL_ERR_NOTFOUND: return "kayit bulunamadi";
    default:                  return "bilinmeyen hata";
    }
}
