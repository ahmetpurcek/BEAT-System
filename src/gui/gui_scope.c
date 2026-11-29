/*
 * gui_scope.c — izleme listesi (kapsam) ve IDS alarm gorunumu
 *
 * src/gui.c'den bolunen BEAT System arayuz modulu.
 * Fonksiyon govipleri ve davranis DEGISTIRILMEDI; yalnizca dosya siniri,
 * include'lar ve paylasim icin extern/prototip bildirimleri duzenlendi.
 */
#include "gui_internal.h"


/* ========== Izleme Listesi (paket izleme kapsami) ==========
 * Paket izleme / ARP spoof / IDS uyari gosterimi YALNIZCA bu listedeki
 * IP'lere uygulanir. BOS liste = izleme KAPALI (hicbir sey izlenmez);
 * 'TUMUNU EKLE' butonu listeyi tarayici sonuclariyla doldurur. */

/* ===== Modul durumu ===== */
IdsGuiAlert g_ids_alerts_snapshot[IDS_MAX_GUI_ALERTS];
int g_ids_alert_count = 0;
char g_mon_ips[MON_LIST_MAX][MAX_IP_LEN];
int g_mon_count = 0;
char g_mon_notice[128] = {0};
double g_mon_notice_ts = 0;
int g_ids_alert_map[IDS_MAX_GUI_ALERTS];
int g_ids_alert_view_count = 0;
int g_ids_sev_filter = -1;

/* ===== Dosya ici prototipler ===== */
static int severity_rank(const char *sev);

void mon_notice_set(const char *msg) {
  if (!msg) return;
  strncpy(g_mon_notice, msg, sizeof(g_mon_notice) - 1);
  g_mon_notice_ts = GetTime();
}

int mon_list_has(const char *ip) {
  if (!ip || !ip[0]) return 0;
  for (int i = 0; i < g_mon_count; i++)
    if (strcmp(g_mon_ips[i], ip) == 0) return 1;
  return 0;
}

int mon_list_active(void) { return g_mon_count > 0; }

int mon_list_toggle(const char *ip) {
  int at = -1;
  for (int i = 0; i < g_mon_count; i++)
    if (strcmp(g_mon_ips[i], ip) == 0) { at = i; break; }
  if (at >= 0) {
    for (int i = at; i < g_mon_count - 1; i++)
      strncpy(g_mon_ips[i], g_mon_ips[i + 1], MAX_IP_LEN - 1);
    g_mon_ips[g_mon_count - 1][0] = '\0';
    g_mon_count--;
    mon_list_sync_scope();
    /* Son cihaz da cikti: bos liste = izleme kapsami yok -> aktif izleme
     * durdurulur (otomatik olarak tum ag izlenmeye devam edilmez). */
    if (g_mon_count == 0 && (g_capture_all || g_capture_active_ip[0]))
      capture_stop_all();
    return 0; /* listeden cikarildi */
  }
  if (g_mon_count >= MON_LIST_MAX) return -1; /* liste dolu */
  strncpy(g_mon_ips[g_mon_count], ip, MAX_IP_LEN - 1);
  g_mon_ips[g_mon_count][MAX_IP_LEN - 1] = '\0';
  g_mon_count++;
  mon_list_sync_scope();
  return 1; /* eklendi */
}

int mon_list_remove_at(int idx) {
  if (idx < 0 || idx >= g_mon_count) return 0;
  return mon_list_toggle(g_mon_ips[idx]);
}

static int severity_rank(const char *sev) {
  if (!sev) return 3;
  if (strcmp(sev, "KRITIK") == 0) return 0;
  if (strcmp(sev, "YUKSEK") == 0) return 1;
  if (strcmp(sev, "ORTA") == 0) return 2;
  return 3;
}

void ids_rebuild_alert_view(void) {
  g_ids_alert_view_count = 0;
  for (int i = 0; i < g_ids_alert_count; i++) {
    IdsGuiAlert *va = &g_ids_alerts_snapshot[i];
    /* Kapsam: iki uc da listede yoksa gosterme. BOS liste = kapsam yok
     * -> hicbir uyari gosterilmez (bos listeyken izleme yok). */
    if (!mon_list_has(va->src_ip) && !mon_list_has(va->dst_ip))
      continue;
    /* Onem derecesi filtresi: secili seviye disi kayitlari gizle. */
    if (g_ids_sev_filter >= 0 &&
        severity_rank(va->severity) != g_ids_sev_filter)
      continue;
    g_ids_alert_map[g_ids_alert_view_count++] = i;
  }
}

/* Izleme listesini IDS motor kapsamina yansitir. BOS liste = motor pasif
 * (hicbir paket islenmez); dolu liste = yalnizca listedeki IP'ler. */
void mon_list_sync_scope(void) {
  if (g_mon_count <= 0) {
    ids_scope_clear();
    /* Site karartma: bos izleme listesi = tum ag gozlenir (KURAL yoksa
     * yine de hicbir trafik karartilmaz; yalnizca gozlem toplanir). */
    site_block_clear_scope();
  } else {
    const char *ips[IDS_SCOPE_MAX];
    int n = 0;
    for (int i = 0; i < g_mon_count && n < IDS_SCOPE_MAX; i++)
      ips[n++] = g_mon_ips[i];
    ids_scope_set(ips, n);
    site_block_set_scope(ips, n);
  }
  ids_rebuild_alert_view();
}
