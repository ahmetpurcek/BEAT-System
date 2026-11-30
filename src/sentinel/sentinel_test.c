/*
 * sentinel_test.c — SENTINEL cekirdegi icin assert tabanli birim testleri
 *
 * Kapsam (AGDA TRAFIK URETMEZ; gercek kamera gerektirmez):
 *   - sn_cvss_base: bilinen CVSS 3.1 vektorleri
 *   - sn_surface_scan: kamera yokken 0 hedef, tekrarlanabilir
 *   - sn_exploit_decide: dogrulanmis kimlik yokken pivot/exploit bulgusu
 *     uretmemeli, cokmemeli
 *   - sn_set_* yapilandirma dogrulamalari
 *
 * Derleme: cmake -DBEAT_BUILD_SENTINEL_TESTS=ON .. && cmake --build .
 *          ./sentinel_tests
 */
#include "sentinel.h"
#include "sentinel_discovery.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, name)                                                  \
    do {                                                                   \
        if (cond) {                                                        \
            printf("PASS  %s\n", name);                                    \
        } else {                                                           \
            printf("FAIL  %s\n", name);                                    \
            g_fail++;                                                      \
        }                                                                  \
    } while (0)

static int near(double a, double b) { return fabs(a - b) < 0.05; }

static void test_cvss(void) {
    /* CVSS 3.1 spec ornekleri */
    CHECK(near(sn_cvss_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8),
          "cvss: tam etki 9.8");
    CHECK(near(sn_cvss_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"), 7.5),
          "cvss: bilgi sizintisi 7.5");
    CHECK(near(sn_cvss_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1),
          "cvss: scope changed 6.1");
    CHECK(near(sn_cvss_base("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"), 1.8),
          "cvss: dusuk etki 1.8");
    CHECK(sn_cvss_base("") == 0.0 && sn_cvss_base("bozuk") == 0.0,
          "cvss: gecersiz vektor 0.0");
}

static void test_surface_scan(void) {
    /* Kamera yok: hedef eklenmemeli ve cagri tekrarlanabilir olmali. */
    int n1 = sn_surface_scan();
    int n2 = sn_surface_scan();
    CHECK(n1 == 0 && n2 == 0, "surface_scan: kamera yokken 0 hedef, tekrarli cagri");

    SnTarget ts[SN_MAX_TARGETS];
    int nt = sn_get_targets(ts, SN_MAX_TARGETS);
    CHECK(nt == 0, "surface_scan: hedef listesi bos kaldi");
}

static void test_exploit_decide(void) {
    SnFinding before[SN_MAX_FINDINGS];
    int nb = sn_get_findings(before, SN_MAX_FINDINGS);

    /* Sahte hedef kurulmaz, aga cikilmaz: bos hedefte karar motoru
     * hicbir islem yapmadan reddetmeli. */
    SnTarget empty;
    memset(&empty, 0, sizeof(empty));
    CHECK(sn_exploit_decide(NULL) == -1, "exploit_decide: NULL hedef reddedildi");
    CHECK(sn_exploit_decide(&empty) == -1, "exploit_decide: bos hedef reddedildi");

    SnFinding after[SN_MAX_FINDINGS];
    int na = sn_get_findings(after, SN_MAX_FINDINGS);
    CHECK(na == nb, "exploit_decide: hedefsiz cagri bulgu uretmedi");
}

static void test_config(void) {
    CHECK(sn_set_aggressiveness(1) == 0 && sn_set_aggressiveness(3) == 0,
          "config: agresiflik 1-3 kabul");
    CHECK(sn_set_aggressiveness(0) == -1 && sn_set_aggressiveness(4) == -1,
          "config: agresiflik sinir disi reddedildi");
    CHECK(sn_set_pivot_enabled(1) == 0 && sn_set_pivot_enabled(0) == 0,
          "config: pivot ac/kapa");
    CHECK(sn_set_firmware_image("/tmp/does-not-need-to-exist.bin") == 0,
          "config: firmware yolu kabul");
    CHECK(sn_set_window("22:00-06:00") == 0, "config: gecerli zaman penceresi");
    CHECK(sn_set_window("99:00-06:00") == -1, "config: gecersiz saat reddedildi");
    CHECK(sn_set_fuzz_config(12, 500) == 0, "config: fuzz rate/max");

    int r = 0, m = 0;
    sn_get_fuzz_config(&r, &m);
    CHECK(r == 12 && m == 500, "config: fuzz degerleri geri okundu");
}

int main(void) {
    printf("=== SENTINEL birim testleri ===\n");

    if (sn_init(NULL) != 0) {
        printf("FAIL  sn_init(NULL)\n");
        return 1;
    }
    sentinel_discovery_init();

    test_cvss();
    test_surface_scan();
    test_exploit_decide();
    test_config();

    sn_shutdown();

    printf("=== %s (hata: %d) ===\n", g_fail ? "BASARISIZ" : "BASARILI", g_fail);
    return g_fail ? 1 : 0;
}
