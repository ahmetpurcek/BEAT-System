/*
 * cve_db.h — SONAR çevrimdışı CVE eşleştirme motoru
 *
 * Tek kaynaklı TSV tablosunu (assets/cve_db.tsv + opsiyonel kullanıcı
 * katmanı ~/.config/ashwire/cve_db.tsv) çalışma zamanında okur; ürün
 * takma adı + semantik sürüm aralığı karşılaştırmasıyla CVE + CVSS
 * eşleştirmesi yapar.
 */
#ifndef CVE_DB_H
#define CVE_DB_H

#include "sonar.h"
#include <stddef.h>

typedef struct {
    int  rule_count;            /* toplam yüklü kural sayısı */
    int  user_rule_count;       /* kullanıcı dosyasından eklenen/güncellenen */
    int  parse_errors;          /* atlanan hatalı satır sayısı */
    int  loaded;                /* 1 = en az bir kaynak yüklendi */
    char version[32];           /* TSV başlığındaki "# version: ..." */
    char source_path[256];      /* ana veritabanı yolu */
    char user_path[256];        /* kullanıcı katmanı yolu (varsa) */
} CveDbInfo;

/* Yaşam döngüsü (thread-safe) */
int  cve_db_init(void);
void cve_db_cleanup(void);

/* Diskteki TSV dosyalarını yeniden yükler (yeniden derleme gerekmez). */
int  cve_db_reload(void);

/* Belirli bir TSV dosyasını elle yükler (testler veya özel dosya için). */
int  cve_db_load_file(const char *path);

/* Yüklü veritabanı özet bilgisini doldurur. */
void cve_db_get_info(CveDbInfo *out);

/*
 * Semantik sürüm aralığı değerlendiricisi.
 *   range_expr: ',' = VE, '||' = VEYA; operatörler <, <=, >, >=, =, ==, !=
 *               Örn: "<4.4p1 || >=8.5p1,<9.8p1"
 *   version   : Hedef sürüm dizesi (örn. "8.9p1", "2.4.49", "10.6.12-MariaDB")
 * Dönüş: 1 = eşleşti, 0 = eşleşmedi veya geçersiz sürüm.
 */
int  cve_db_version_in_range(const char *version, const char *range_expr);

/*
 * Doğrulanmış ürün + sürüm eşleştirmesi (düşük yanlış pozitif):
 *   - version boş veya rakam içermiyorsa birincil eşleştirme yapılmaz.
 *   - extra_info içinde açık "Ürün/Sürüm" (örn. "X-Powered-By: PHP/8.1.2"
 *     veya "OpenSSL/1.1.1k") varsa ek olarak denetlenir.
 *   - Sonuçlar CVSS puanına göre büyükten küçüğe sıralanır ve cve_id
 *     bazında tekilleştirilir.
 * Dönüş: out içine yazılan eşleşme sayısı (0..max_out).
 */
int  cve_db_match(const char *product, const char *service,
                  const char *version, const char *extra_info,
                  VulnerabilityNote *out, int max_out);

/* CVSS puanından şiddet metni türetir ("CRITICAL"/"HIGH"/"MEDIUM"/"LOW"). */
const char *cve_db_severity_from_cvss(float cvss);

#endif /* CVE_DB_H */
