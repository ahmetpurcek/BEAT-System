/*
 * arbiter_ratelimit.h — Arbiter per-IP bant genisligi sinirlama.
 *
 * TEK yol: Linux trafik kontrolu (tc/HTB) + iptables mangle MARK.
 *   - Indirme (gateway -> istemci): LAN arayuzunun KOK htb qdisc'i uzerinde
 *     IP basina bir class; paketler mangle POSTROUTING'de mark'lanir ve
 *     "tc filter ... fw" ile ilgili class'a yonlendirilir.
 *   - Yukleme (istemci -> gateway): LAN arayuzunun ingress trafigi ifb0'a
 *     yonlendirilir (mirred), ifb0 uzerindeki htb class'i ile sinirlanir;
 *     paketler mangle PREROUTING'de mark'lanir.
 *
 * Userspace token-bucket YOK, sessiz fallback YOK. tc/iptables yoksa veya
 * komut basarisiz olursa fonksiyon negatif hata kodu dondurur; kod
 * ArbiterRateLimitRule.error alaninda da saklanir ve arayuzde rozet olarak
 * gosterilir.
 *
 * Notlar / sinirlamalar:
 *   - Yalnizca IPv4 hedefler desteklenir (LAN izleme listesi IPv4'tur).
 *   - tc/HTB yalnizca cikis (egress) yonunde gercek sekillendirme yapar;
 *     yukleme yonu ifb0 uzerinden ayni mekanizmaya cevrilir.
 *   - Arayuz adi siphon tarafindan arbiter_set_iface() ile verilir.
 */
#ifndef ARBITER_RATELIMIT_H
#define ARBITER_RATELIMIT_H

#include "siphon.h"   /* MAX_IP_LEN */

#define ARB_RL_MAX          256      /* ayni anda izlenen IP kurali */
#define ARB_RL_IP_LEN       MAX_IP_LEN
#define ARB_RL_MAX_KBPS     100000000 /* 100 Gbit: ust sinir (kbit/s) */

/* Durum / hata kodlari (arbiter_ratelimit_set ve _apply_bulk donusu) */
enum {
    ARB_RL_OK           =  0,
    ARB_RL_ERR_ARGS     = -1,  /* gecersiz IP veya deger */
    ARB_RL_ERR_TC       = -2,  /* tc bulunamadi / komut basarisiz */
    ARB_RL_ERR_IPTABLES = -3,  /* iptables bulunamadi / komut basarisiz */
    ARB_RL_ERR_IFACE    = -4,  /* ag arayuzu henuz bilinmiyor */
    ARB_RL_ERR_IFB      = -5,  /* ifb/ingress hatti kurulamadi */
    ARB_RL_ERR_FULL     = -6,  /* kural tablosu dolu */
    ARB_RL_ERR_NOTFOUND = -7   /* kayit yok */
};

typedef struct {
    char target_ip[ARB_RL_IP_LEN];
    int  down_kbps;      /* indirme (gateway -> istemci), 0 = sinirsiz */
    int  up_kbps;        /* yukleme (istemci -> gateway), 0 = sinirsiz */
    int  enabled;

    /* --- Uygulama durumu (salt okunur; arayuz rozetleri icin) --- */
    int  applied;        /* 1 = tc/iptables kurallari aktif */
    int  error;          /* ARB_RL_OK veya ARB_RL_ERR_* */
    int  down_eff_kbps;  /* cekirdekte gercekten kurulu indirme limiti */
    int  up_eff_kbps;    /* cekirdekte gercekten kurulu yukleme limiti */
    unsigned mark;       /* tc fw mark (0 = kurulmadi) */
} ArbiterRateLimitRule;

/* ---- Yasam dongusu (arbiter_init/cleanup tarafindan cagrilir) ---- */
void arbiter_ratelimit_init(void);
void arbiter_ratelimit_cleanup(void);   /* tum tc/iptables kurallarini sok */

/* ---- Kural yonetimi ----------------------------------------------------
 * arbiter_ratelimit_set: 0 (ARB_RL_OK) veya negatif ARB_RL_ERR_* dondurur.
 *   Uygulama basarisiz olsa bile istenen degerler tabloda kalir (applied=0,
 *   error != 0) ki arayuz hatayi gosterebilsin.
 * arbiter_ratelimit_apply_bulk: tum IP'ler basariliysa ARB_RL_OK, aksi
 *   halde ilk hata kodu (her kaydin kendi error alani ayrica doludur).
 */
int  arbiter_ratelimit_set(const char *ip, int down_kbps, int up_kbps);
int  arbiter_ratelimit_get(const char *ip, ArbiterRateLimitRule *out);
void arbiter_ratelimit_remove(const char *ip);
void arbiter_ratelimit_clear_all(void);
int  arbiter_ratelimit_list(ArbiterRateLimitRule *out, int max, int *count);
int  arbiter_ratelimit_apply_bulk(const char **ips, int count,
                                  int down_kbps, int up_kbps);
void arbiter_ratelimit_remove_bulk(const char **ips, int count);

/* Arayuzde gosterilecek kisa Turkce hata metni. */
const char *arbiter_ratelimit_strerror(int code);

#endif /* ARBITER_RATELIMIT_H */
