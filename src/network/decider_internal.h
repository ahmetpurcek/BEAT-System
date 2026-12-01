/*
 * decider_internal.h — Decider alt modulleri arasinda paylasilan ic API.
 *
 * decider.c'deki tek komut yurutme yolu (fork + execv, kabuk yok) ve ag
 * baglami buradan disari acilir. Boylece decider_ratelimit.c ayni yolu
 * kullanir; ayri bir system()/popen() yolu ACILMAZ.
 */
#ifndef DECIDER_INTERNAL_H
#define DECIDER_INTERNAL_H

#include <stddef.h>

/* decider.c: fork+execv; argv[0] mutlak yol olmalidir. Cikis kodu doner,
 * exec basarisizsa 127. */
int dc_exec(char *const argv[]);

/* decider.c: dc_exec ile ayni yol; komutun stdout'unu out'a kopyalar
 * (yalnizca "tc qdisc show" gibi kisa durum sorgulari icin). */
int dc_exec_out(char *const argv[], char *out, size_t outsz);

/* decider.c: cozumlenen iptables yolu (bulunamazsa "iptables"). */
const char *dc_ipt_path(void);

/* decider.c: aktif yakalama arayuzunun adini kopyalar; 0 = basarili. */
int dc_get_iface(char *out, size_t outsz);

#endif /* DECIDER_INTERNAL_H */
