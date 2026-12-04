/*
 * gui_atlas.c — ATLAS Canli 3D Ag Topolojisi & Trafik Haritasi
 *
 * Ozellikler:
 *  - Ozel GLSL 330 metalik/rim/fog isiklandirma shader'i (yapay olmayan taktik 3D)
 *  - Cok parcali prosedurel 3D cihaz modelleri (Router/Gateway, Ashwire Komuta,
 *    PC/Workstation, Mobil, IP Kamera, IoT Hub, WAN Jeodezik Kure, Dis Uydu)
 *  - Canli 3D Bezier trafik yaylari + akan paket nabizlari + MITM rota gorsellestirme
 *  - Yumusak sonumlu serbest 3D kamera (orbit/pan/zoom/oto-don) + tek tik 2D Ustten
 *  - RenderTexture2D ile tam native DPI (1080p/2K/4K) netliginde 3D goruntuleme
 *  - 2D ekrana projekte edilen net TTF cihaz etiketleri + 3D ray picking
 *  - Sagda 360 derece Dugum Denetcisi + tum sekmelere tek tik aksiyonlar
 */
#include "gui_internal.h"
#include "raymath.h"
#include "rlgl.h"

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

/* ===== Ozel GLSL 330 Taktik Metalik + Fresnel Rim + Fog Shader ===== */
static const char *ATLAS_VS_330 =
    "#version 330\n"
    "in vec3 vertexPosition;\n"
    "in vec2 vertexTexCoord;\n"
    "in vec3 vertexNormal;\n"
    "in vec4 vertexColor;\n"
    "uniform mat4 mvp;\n"
    "uniform mat4 matModel;\n"
    "uniform mat4 matNormal;\n"
    "out vec3 fragPos;\n"
    "out vec3 fragNormal;\n"
    "out vec4 fragColor;\n"
    "void main() {\n"
    "    vec4 wp = matModel * vec4(vertexPosition, 1.0);\n"
    "    fragPos = wp.xyz;\n"
    "    fragNormal = normalize(vec3(matNormal * vec4(vertexNormal, 0.0)));\n"
    "    fragColor = vertexColor;\n"
    "    gl_Position = mvp * vec4(vertexPosition, 1.0);\n"
    "}\n";

static const char *ATLAS_FS_330 =
    "#version 330\n"
    "in vec3 fragPos;\n"
    "in vec3 fragNormal;\n"
    "in vec4 fragColor;\n"
    "uniform vec4 colDiffuse;\n"
    "uniform vec3 uViewPos;\n"
    "uniform vec3 uAccent;\n"
    "uniform float uEmissive;\n"
    "out vec4 finalColor;\n"
    "void main() {\n"
    "    vec3 base = colDiffuse.rgb * fragColor.rgb;\n"
    "    float alpha = colDiffuse.a * fragColor.a;\n"
    "    vec3 N = normalize(fragNormal);\n"
    "    vec3 V = normalize(uViewPos - fragPos);\n"
    "    /* Ana sicak-beyaz tepe isigi + soguk yan dolgu isigi */\n"
    "    vec3 L1 = normalize(vec3(0.55, 0.88, 0.42));\n"
    "    vec3 L2 = normalize(vec3(-0.68, 0.36, -0.58));\n"
    "    float d1 = max(dot(N, L1), 0.0);\n"
    "    float d2 = max(dot(N, L2), 0.0);\n"
    "    vec3 H1 = normalize(L1 + V);\n"
    "    float spec = pow(max(dot(N, H1), 0.0), 38.0);\n"
    "    /* Fresnel kenar pariltisi (koyu metalik govdeye keskin hat verir) */\n"
    "    float fres = pow(1.0 - max(dot(N, V), 0.0), 3.0);\n"
    "    float ao = mix(0.76, 1.08, clamp(fragPos.y * 0.32 + 0.32, 0.0, 1.0));\n"
    "    vec3 lit = base * (0.28 + 0.68 * d1 + 0.24 * d2) * ao\n"
    "             + vec3(0.95, 0.92, 0.88) * spec * 0.42\n"
    "             + mix(vec3(0.32, 0.36, 0.42), uAccent, 0.55) * fres * 0.42;\n"
    "    vec3 col = mix(lit, base * 1.18 + uAccent * 0.16, clamp(uEmissive, 0.0, 1.0));\n"
    "    /* Atmosferik derinlik sisi */\n"
    "    float dist = length(uViewPos - fragPos);\n"
    "    float fog = clamp((dist - 24.0) / 42.0, 0.0, 0.82);\n"
    "    vec3 fogCol = vec3(0.039, 0.043, 0.055);\n"
    "    col = mix(col, fogCol, fog);\n"
    "    finalColor = vec4(col, alpha);\n"
    "}\n";

/* ===== GPU kaynaklari (tek sefer olusturulur) ===== */
typedef struct {
    int             ready;
    Shader          sh;
    int             sh_ok;
    int             loc_view;
    int             loc_accent;
    int             loc_emissive;

    Model           m_box;
    Model           m_cyl;
    Model           m_cyl8;
    Model           m_sphere;
    Model           m_sphere_lo;
    Model           m_hemi;
    Model           m_torus;
    Model           m_cone;

    RenderTexture2D rt;
    int             rt_w;
    int             rt_h;
} AtlasGpu;

static AtlasGpu g_gpu = {0};

/* ===== Etkilesim & Kamera durumu ===== */
static AtlasGraph      g_at_graph;
static AtlasLayoutMode g_at_layout       = ATLAS_LAYOUT_ORBIT;
static int             g_at_show_ext     = 0;     /* varsayilan: tek WAN kuresi */
static int             g_at_show_labels  = 1;     /* 0=kapali, 1=tumu, 2=sadece secili/tehdit */
static int             g_at_show_flows   = 1;
static int             g_at_auto_orbit   = 0;
static int             g_at_top_down     = 0;     /* 0=3D Serbest, 1=2D Ustten */

/* Yumusak sonumlu yorunge kamerasi */
static float   g_cam_yaw       = 0.52f;
static float   g_cam_pitch     = 0.58f;           /* ~33 deg izometrik */
static float   g_cam_dist      = 17.5f;
static Vector3 g_cam_target    = {0.0f, 0.7f, 0.0f};

static float   g_t_yaw         = 0.52f;
static float   g_t_pitch       = 0.58f;
static float   g_t_dist        = 17.5f;
static Vector3 g_t_target      = {0.0f, 0.7f, 0.0f};
static float   g_saved_3d_pitch = 0.58f;
static float   g_saved_3d_dist  = 17.5f;

static int     g_vp_drag_mode  = 0;               /* 0=yok, 1=orbit, 2=pan */
static Vector2 g_vp_down_pos   = {0, 0};
static int     g_vp_dragged    = 0;
static double  g_vp_last_click = -10.0;
static int     g_vp_last_idx   = -1;

static char    g_sel_key[128]  = "";
static int     g_hover_idx     = -1;
static float   g_insp_scroll   = 0.0f;
static double  g_last_frame_ts = 0.0;

/* ===== Yardimci formatlayicilar ===== */
static void at_fmt_rate(float bps, char *out, size_t sz) {
    if (bps < 1.0f)               snprintf(out, sz, "0 B/s");
    else if (bps < 1024.0f)       snprintf(out, sz, "%.0f B/s", bps);
    else if (bps < 1024.0f * 1024.0f) snprintf(out, sz, "%.1f KB/s", bps / 1024.0f);
    else                          snprintf(out, sz, "%.2f MB/s", bps / (1024.0f * 1024.0f));
}

static void at_fmt_bytes(uint64_t b, char *out, size_t sz) {
    if (b < 1024ULL)                       snprintf(out, sz, "%llu B", (unsigned long long)b);
    else if (b < 1024ULL * 1024ULL)        snprintf(out, sz, "%.1f KB", (double)b / 1024.0);
    else if (b < 1024ULL * 1024ULL * 1024ULL) snprintf(out, sz, "%.2f MB", (double)b / (1024.0 * 1024.0));
    else                                   snprintf(out, sz, "%.2f GB", (double)b / (1024.0 * 1024.0 * 1024.0));
}

static Color at_node_accent(const AtlasNode *nd) {
    if (nd->kind == ATLAS_NODE_WAN)      return COLOR_GREEN;
    if (nd->kind == ATLAS_NODE_EXTERNAL) return nd->is_blocked ? COLOR_RED : COLOR_SOFT_ORANGE;
    if (nd->is_blocked)                  return COLOR_RED;
    if (nd->max_sev >= 4 || nd->attack_score >= 65) return COLOR_RED;
    if (nd->max_sev == 3 || nd->attack_score >= 35 || nd->crit_vulns > 0) return COLOR_ORANGE;
    if (nd->is_local)                    return COLOR_ACCENT;
    if (nd->is_gateway)                  return COLOR_ACCENT2;
    if (nd->is_mitm_target)              return COLOR_ACCENT2;
    if (nd->is_camera)                   return COLOR_SOFT_ORANGE;
    if (nd->is_monitored)                return COLOR_GREEN;
    return (Color){142, 148, 158, 255};
}

/* ===== GPU baslatma / temizlik ===== */
static void at_apply_shader(Model *m) {
    if (g_gpu.sh_ok && m && m->materialCount > 0) {
        m->materials[0].shader = g_gpu.sh;
    }
}

static void at_gpu_init(void) {
    if (g_gpu.ready) return;

    g_gpu.sh = LoadShaderFromMemory(ATLAS_VS_330, ATLAS_FS_330);
    g_gpu.sh_ok = IsShaderValid(g_gpu.sh) ? 1 : 0;
    if (g_gpu.sh_ok) {
        g_gpu.loc_view     = GetShaderLocation(g_gpu.sh, "uViewPos");
        g_gpu.loc_accent   = GetShaderLocation(g_gpu.sh, "uAccent");
        g_gpu.loc_emissive = GetShaderLocation(g_gpu.sh, "uEmissive");
    }

    g_gpu.m_box       = LoadModelFromMesh(GenMeshCube(1.0f, 1.0f, 1.0f));
    g_gpu.m_cyl       = LoadModelFromMesh(GenMeshCylinder(0.5f, 1.0f, 24));
    g_gpu.m_cyl8      = LoadModelFromMesh(GenMeshCylinder(0.5f, 1.0f, 8));
    g_gpu.m_sphere    = LoadModelFromMesh(GenMeshSphere(0.5f, 18, 24));
    g_gpu.m_sphere_lo = LoadModelFromMesh(GenMeshSphere(0.5f, 8, 12));
    g_gpu.m_hemi      = LoadModelFromMesh(GenMeshHemiSphere(0.5f, 12, 20));
    g_gpu.m_torus     = LoadModelFromMesh(GenMeshTorus(0.055f, 2.0f, 10, 44));
    g_gpu.m_cone      = LoadModelFromMesh(GenMeshCone(0.5f, 1.0f, 6));

    at_apply_shader(&g_gpu.m_box);
    at_apply_shader(&g_gpu.m_cyl);
    at_apply_shader(&g_gpu.m_cyl8);
    at_apply_shader(&g_gpu.m_sphere);
    at_apply_shader(&g_gpu.m_sphere_lo);
    at_apply_shader(&g_gpu.m_hemi);
    at_apply_shader(&g_gpu.m_torus);
    at_apply_shader(&g_gpu.m_cone);

    g_gpu.ready = 1;
}

static void at_ensure_rt(int pw, int ph) {
    if (pw < 64) pw = 64;
    if (ph < 64) ph = 64;
    if (g_gpu.rt.id > 0 && g_gpu.rt_w == pw && g_gpu.rt_h == ph) return;
    if (g_gpu.rt.id > 0) UnloadRenderTexture(g_gpu.rt);
    g_gpu.rt = LoadRenderTexture(pw, ph);
    if (g_gpu.rt.id > 0) {
        SetTextureFilter(g_gpu.rt.texture, TEXTURE_FILTER_BILINEAR);
    }
    g_gpu.rt_w = pw;
    g_gpu.rt_h = ph;
}

void gui_atlas_cleanup(void) {
    if (!g_gpu.ready) return;
    if (g_gpu.rt.id > 0) UnloadRenderTexture(g_gpu.rt);
    UnloadModel(g_gpu.m_box);
    UnloadModel(g_gpu.m_cyl);
    UnloadModel(g_gpu.m_cyl8);
    UnloadModel(g_gpu.m_sphere);
    UnloadModel(g_gpu.m_sphere_lo);
    UnloadModel(g_gpu.m_hemi);
    UnloadModel(g_gpu.m_torus);
    UnloadModel(g_gpu.m_cone);
    if (g_gpu.sh_ok) UnloadShader(g_gpu.sh);
    memset(&g_gpu, 0, sizeof(g_gpu));
}

/* ===== Shader uniform yardimcisi ===== */
static void at_set_mat(Color accent, float emissive) {
    if (!g_gpu.sh_ok) return;
    float ac[3] = { accent.r / 255.0f, accent.g / 255.0f, accent.b / 255.0f };
    SetShaderValue(g_gpu.sh, g_gpu.loc_accent, ac, SHADER_UNIFORM_VEC3);
    SetShaderValue(g_gpu.sh, g_gpu.loc_emissive, &emissive, SHADER_UNIFORM_FLOAT);
}

static void at_draw_part(Model *m, Matrix xf, Vector3 pos, Color tint,
                         Color accent, float emissive) {
    at_set_mat(accent, emissive);
    m->transform = xf;
    DrawModel(*m, pos, 1.0f, tint);
    m->transform = MatrixIdentity();
}

static void at_draw_flat_ring(Vector3 center, float radius, float thickness,
                              Color col, float emissive) {
    Matrix xf = MatrixMultiply(
        MatrixScale(radius, radius, radius * thickness),
        MatrixRotateX(90.0f * DEG2RAD));
    at_draw_part(&g_gpu.m_torus, xf, center, col, col, emissive);
}

/* ===== 3D Zemin Radari & Taktik Izgara ===== */
static void at_draw_floor(float t, int active_pulse) {
    /* Koyu obsidyen zemin diski (hafif derinlik hissi) */
    at_set_mat((Color){60, 64, 74, 255}, 0.0f);
    g_gpu.m_cyl.transform = MatrixScale(36.0f, 0.04f, 36.0f);
    DrawModel(g_gpu.m_cyl, (Vector3){0.0f, -0.05f, 0.0f}, 1.0f, (Color){16, 17, 21, 255});
    g_gpu.m_cyl.transform = MatrixIdentity();

    /* Konsantrik radar halkalari (rlgl ince yumusak cizgiler) */
    static const float rings[5] = { 3.2f, 6.4f, 9.8f, 13.5f, 17.5f };
    const int segs = 72;
    rlBegin(RL_LINES);
    for (int ri = 0; ri < 5; ri++) {
        float r = rings[ri];
        unsigned char a = (ri == 0) ? 55 : (ri == 1 ? 42 : (ri == 2 ? 32 : 20));
        rlColor4ub(98, 92, 86, a);
        for (int s = 0; s < segs; s++) {
            float a0 = (float)s * (2.0f * (float)M_PI / (float)segs);
            float a1 = (float)(s + 1) * (2.0f * (float)M_PI / (float)segs);
            rlVertex3f(cosf(a0) * r, 0.01f, sinf(a0) * r);
            rlVertex3f(cosf(a1) * r, 0.01f, sinf(a1) * r);
        }
    }

    /* 8 yonlu pusula eksenleri */
    for (int k = 0; k < 8; k++) {
        float ang = (float)k * ((float)M_PI / 4.0f);
        float c = cosf(ang), s = sinf(ang);
        rlColor4ub(88, 82, 78, (k % 2 == 0) ? 32 : 18);
        rlVertex3f(c * 1.4f, 0.01f, s * 1.4f);
        rlColor4ub(88, 82, 78, 0);
        rlVertex3f(c * 18.0f, 0.01f, s * 18.0f);
    }

    /* Ince kare taktik alt-izgara (sadece merkez bolgede soluklasan) */
    for (int g = -12; g <= 12; g += 3) {
        if (g == 0) continue;
        float fg = (float)g;
        float fade = 1.0f - fabsf(fg) / 15.0f;
        unsigned char a = (unsigned char)(14.0f * fade);
        rlColor4ub(75, 72, 70, a);
        rlVertex3f(fg, 0.008f, -12.0f);
        rlVertex3f(fg, 0.008f,  12.0f);
        rlVertex3f(-12.0f, 0.008f, fg);
        rlVertex3f( 12.0f, 0.008f, fg);
    }
    rlEnd();

    /* Yavas donen radar tarama izi (izleme/tarama aktifken belirginlesir) */
    float sweep = fmodf(t * (active_pulse ? 0.85f : 0.35f), 2.0f * (float)M_PI);
    Color sc = active_pulse ? COLOR_ACCENT2 : (Color){120, 114, 108, 255};
    rlBegin(RL_TRIANGLES);
    for (int k = 0; k < 14; k++) {
        float f0 = (float)k / 14.0f;
        float f1 = (float)(k + 1) / 14.0f;
        float a0 = sweep - f0 * 0.55f;
        float a1 = sweep - f1 * 0.55f;
        unsigned char al = (unsigned char)((active_pulse ? 26.0f : 11.0f) * (1.0f - f0));
        rlColor4ub(sc.r, sc.g, sc.b, 0);
        rlVertex3f(0.0f, 0.014f, 0.0f);
        rlColor4ub(sc.r, sc.g, sc.b, al);
        rlVertex3f(cosf(a0) * 13.5f, 0.014f, sinf(a0) * 13.5f);
        rlColor4ub(sc.r, sc.g, sc.b, (unsigned char)(al * 0.85f));
        rlVertex3f(cosf(a1) * 13.5f, 0.014f, sinf(a1) * 13.5f);
    }
    rlEnd();
}

/* ===== 3D Prosedurel Donanim Modelleri ===== */
static void at_draw_node_3d(const AtlasNode *nd, int selected, int hovered, float t) {
    Color acc = at_node_accent(nd);
    Color body_dark  = (Color){38, 40, 46, 255};
    Color body_mid   = (Color){56, 59, 68, 255};
    Color body_steel = (Color){82, 86, 98, 255};
    Vector3 p = {nd->x, nd->y, nd->z};

    /* 1. Zemin golge diski + durum halkasi */
    if (nd->kind != ATLAS_NODE_WAN && nd->kind != ATLAS_NODE_EXTERNAL) {
        Vector3 gp = {nd->x, 0.015f, nd->z};
        at_set_mat((Color){0, 0, 0, 255}, 0.0f);
        g_gpu.m_cyl.transform = MatrixScale(nd->radius * 2.15f, 0.01f, nd->radius * 2.15f);
        DrawModel(g_gpu.m_cyl, gp, 1.0f, (Color){4, 4, 6, 175});
        g_gpu.m_cyl.transform = MatrixIdentity();

        /* Durum halkasi */
        float pulse = 0.5f + 0.5f * sinf(t * 4.0f + nd->x);
        float ring_r = nd->radius * 1.18f;
        if (selected || hovered) {
            at_draw_flat_ring((Vector3){nd->x, 0.03f, nd->z},
                              ring_r * (selected ? 1.18f : 1.08f),
                              0.65f, selected ? COLOR_ACCENT2 : COLOR_TEXT, 0.9f);
        }
        if (nd->max_sev >= 3 || nd->attack_score >= 45 || nd->is_blocked) {
            Color hc = nd->is_blocked ? COLOR_RED : (nd->max_sev >= 4 ? COLOR_RED : COLOR_ORANGE);
            at_draw_flat_ring((Vector3){nd->x, 0.028f, nd->z},
                              ring_r * (1.0f + 0.14f * pulse), 0.7f, hc, 0.95f);
        } else if (nd->is_mitm_target || nd->is_monitored || nd->is_local || nd->is_gateway) {
            at_draw_flat_ring((Vector3){nd->x, 0.026f, nd->z},
                              ring_r, 0.55f, ui_alpha(acc, 210), 0.72f);
        }
    }

    /* 2. Cihaz turune ozel cok parcali 3D model */
    switch (nd->kind) {
    case ATLAS_NODE_WAN: {
        float bob = 0.14f * sinf(t * 1.4f);
        Vector3 wp = {p.x, p.y + bob, p.z};
        /* Koyu ic cekirdek */
        at_draw_part(&g_gpu.m_sphere, MatrixScale(1.62f, 1.62f, 1.62f),
                     wp, (Color){22, 28, 30, 230}, acc, 0.15f);
        /* Donen jeodezik kafes */
        at_set_mat(acc, 0.95f);
        g_gpu.m_sphere_lo.transform = MatrixMultiply(
            MatrixScale(1.88f, 1.88f, 1.88f),
            MatrixRotateY(t * 0.35f));
        DrawModelWires(g_gpu.m_sphere_lo, wp, 1.0f,
                       selected ? COLOR_ACCENT2 : ui_alpha(COLOR_GREEN, 200));
        g_gpu.m_sphere_lo.transform = MatrixIdentity();
        /* Egik yorunge halkasi */
        Matrix orb = MatrixMultiply(
            MatrixScale(1.42f, 1.42f, 0.75f),
            MatrixMultiply(MatrixRotateX(68.0f * DEG2RAD), MatrixRotateY(-t * 0.5f)));
        at_draw_part(&g_gpu.m_torus, orb, wp,
                     selected ? COLOR_ACCENT2 : ui_alpha(COLOR_GREEN, 220), acc, 0.85f);
        break;
    }

    case ATLAS_NODE_GATEWAY: {
        /* Yuksek metalik kaide */
        at_draw_part(&g_gpu.m_cyl, MatrixScale(2.15f, 0.16f, 2.15f),
                     (Vector3){p.x, p.y - 0.12f, p.z}, (Color){28, 30, 35, 255}, acc, 0.0f);
        /* Router ana govde + ust kapak */
        at_draw_part(&g_gpu.m_box, MatrixScale(1.52f, 0.28f, 0.94f),
                     (Vector3){p.x, p.y + 0.18f, p.z}, body_dark, acc, 0.0f);
        at_draw_part(&g_gpu.m_box, MatrixScale(1.34f, 0.05f, 0.78f),
                     (Vector3){p.x, p.y + 0.34f, p.z}, body_mid, acc, 0.0f);
        /* 4 yuksek kazancli egik anten */
        static const float ax[4] = { -0.58f, -0.22f, 0.22f, 0.58f };
        static const float atilt[4] = { 16.0f, 7.0f, -7.0f, -16.0f };
        for (int a = 0; a < 4; a++) {
            Matrix am = MatrixMultiply(
                MatrixScale(0.065f, 0.78f, 0.065f),
                MatrixRotateZ(atilt[a] * DEG2RAD));
            at_draw_part(&g_gpu.m_cyl, am,
                         (Vector3){p.x + ax[a], p.y + 0.28f, p.z - 0.38f},
                         body_steel, acc, 0.0f);
            /* Anten uc pariltisi */
            float tx = p.x + ax[a] - sinf(atilt[a] * DEG2RAD) * 0.76f;
            float ty = p.y + 0.28f + cosf(atilt[a] * DEG2RAD) * 0.76f;
            at_draw_part(&g_gpu.m_sphere_lo, MatrixScale(0.085f, 0.085f, 0.085f),
                         (Vector3){tx, ty, p.z - 0.38f}, COLOR_ACCENT2, COLOR_ACCENT2, 0.9f);
        }
        /* On LED seridi (5 durum LED'i) */
        for (int l = 0; l < 5; l++) {
            Color lc = (l == 0) ? COLOR_GREEN
                                : ((l % 2 == 0) ? COLOR_ACCENT2 : COLOR_SOFT_ORANGE);
            float blink = (l == 0) ? 0.95f : (0.55f + 0.45f * sinf(t * 6.0f + (float)l * 1.7f));
            at_draw_part(&g_gpu.m_box, MatrixScale(0.11f, 0.045f, 0.04f),
                         (Vector3){p.x - 0.44f + (float)l * 0.22f, p.y + 0.18f, p.z + 0.47f},
                         lc, lc, blink);
        }
        /* Donen dis telemetri halkasi */
        Matrix rh = MatrixMultiply(
            MatrixScale(1.28f, 1.28f, 0.55f),
            MatrixMultiply(MatrixRotateX(90.0f * DEG2RAD), MatrixRotateZ(t * 0.4f)));
        at_draw_part(&g_gpu.m_torus, rh, (Vector3){p.x, p.y + 0.04f, p.z},
                     acc, acc, 0.75f);
        break;
    }

    case ATLAS_NODE_LOCAL: {
        /* Sekizgen komuta kaidesi */
        at_draw_part(&g_gpu.m_cyl8, MatrixScale(1.65f, 0.10f, 1.65f),
                     (Vector3){p.x, p.y + 0.01f, p.z}, (Color){30, 28, 32, 255}, acc, 0.0f);
        /* Genis komuta monitoru + kirmizi Ashwire ekran vurgusu */
        Matrix mon_rot = MatrixRotateX(-10.0f * DEG2RAD);
        at_draw_part(&g_gpu.m_box, MatrixMultiply(MatrixScale(1.16f, 0.64f, 0.07f), mon_rot),
                     (Vector3){p.x - 0.08f, p.y + 0.62f, p.z - 0.10f}, body_dark, acc, 0.0f);
        at_draw_part(&g_gpu.m_box, MatrixMultiply(MatrixScale(1.04f, 0.52f, 0.02f), mon_rot),
                     (Vector3){p.x - 0.08f, p.y + 0.62f, p.z - 0.055f},
                     (Color){52, 22, 26, 255}, COLOR_ACCENT, 0.62f);
        /* Ust kirmizi HUD seridi */
        at_draw_part(&g_gpu.m_box, MatrixMultiply(MatrixScale(0.98f, 0.055f, 0.025f), mon_rot),
                     (Vector3){p.x - 0.08f, p.y + 0.84f, p.z - 0.02f},
                     COLOR_ACCENT, COLOR_ACCENT, 0.95f);
        /* Monitor ayagi */
        at_draw_part(&g_gpu.m_box, MatrixScale(0.14f, 0.34f, 0.12f),
                     (Vector3){p.x - 0.08f, p.y + 0.24f, p.z - 0.16f}, body_steel, acc, 0.0f);
        /* Klavye konsolu */
        at_draw_part(&g_gpu.m_box, MatrixMultiply(MatrixScale(0.92f, 0.05f, 0.34f), MatrixRotateX(8.0f * DEG2RAD)),
                     (Vector3){p.x - 0.08f, p.y + 0.14f, p.z + 0.26f}, body_mid, acc, 0.0f);
        /* Yan kule kasa + dikey ember LED */
        at_draw_part(&g_gpu.m_box, MatrixScale(0.28f, 0.66f, 0.54f),
                     (Vector3){p.x + 0.66f, p.y + 0.42f, p.z - 0.06f}, body_dark, acc, 0.0f);
        at_draw_part(&g_gpu.m_box, MatrixScale(0.04f, 0.48f, 0.03f),
                     (Vector3){p.x + 0.66f, p.y + 0.42f, p.z + 0.22f}, COLOR_ACCENT, COLOR_ACCENT, 0.95f);
        break;
    }

    case ATLAS_NODE_PC: {
        /* Kaide */
        at_draw_part(&g_gpu.m_cyl, MatrixScale(1.38f, 0.06f, 1.38f),
                     (Vector3){p.x, p.y + 0.01f, p.z}, (Color){26, 28, 32, 255}, acc, 0.0f);
        /* Monitor + ekran */
        Matrix mr = MatrixRotateX(-8.0f * DEG2RAD);
        at_draw_part(&g_gpu.m_box, MatrixMultiply(MatrixScale(0.96f, 0.56f, 0.06f), mr),
                     (Vector3){p.x - 0.10f, p.y + 0.54f, p.z - 0.04f}, body_dark, acc, 0.0f);
        Color scr = ui_mix((Color){22, 26, 32, 255}, acc, 0.34f);
        at_draw_part(&g_gpu.m_box, MatrixMultiply(MatrixScale(0.86f, 0.46f, 0.02f), mr),
                     (Vector3){p.x - 0.10f, p.y + 0.54f, p.z}, scr, acc, 0.55f);
        at_draw_part(&g_gpu.m_box, MatrixScale(0.11f, 0.28f, 0.10f),
                     (Vector3){p.x - 0.10f, p.y + 0.20f, p.z - 0.08f}, body_steel, acc, 0.0f);
        at_draw_part(&g_gpu.m_box, MatrixScale(0.42f, 0.04f, 0.28f),
                     (Vector3){p.x - 0.10f, p.y + 0.09f, p.z - 0.02f}, body_mid, acc, 0.0f);
        /* Mini kule */
        at_draw_part(&g_gpu.m_box, MatrixScale(0.24f, 0.58f, 0.46f),
                     (Vector3){p.x + 0.54f, p.y + 0.35f, p.z - 0.04f}, body_dark, acc, 0.0f);
        at_draw_part(&g_gpu.m_box, MatrixScale(0.035f, 0.32f, 0.025f),
                     (Vector3){p.x + 0.54f, p.y + 0.36f, p.z + 0.20f}, acc, acc, 0.85f);
        break;
    }

    case ATLAS_NODE_MOBILE: {
        float hover = 0.06f * sinf(t * 2.2f + nd->z);
        Matrix pr = MatrixRotateX(-14.0f * DEG2RAD);
        at_draw_part(&g_gpu.m_box, MatrixMultiply(MatrixScale(0.42f, 0.78f, 0.07f), pr),
                     (Vector3){p.x, p.y + 0.52f + hover, p.z}, body_dark, acc, 0.0f);
        Color scr = ui_mix((Color){24, 26, 32, 255}, acc, 0.38f);
        at_draw_part(&g_gpu.m_box, MatrixMultiply(MatrixScale(0.35f, 0.66f, 0.02f), pr),
                     (Vector3){p.x, p.y + 0.52f + hover, p.z + 0.035f}, scr, acc, 0.62f);
        /* Ust ekran cizgisi */
        at_draw_part(&g_gpu.m_box, MatrixMultiply(MatrixScale(0.14f, 0.03f, 0.025f), pr),
                     (Vector3){p.x, p.y + 0.84f + hover, p.z - 0.03f}, acc, acc, 0.9f);
        break;
    }

    case ATLAS_NODE_CAMERA: {
        /* Kamera diregi ve tabani */
        at_draw_part(&g_gpu.m_cyl, MatrixScale(0.86f, 0.07f, 0.86f),
                     (Vector3){p.x, p.y - 0.42f, p.z}, body_dark, acc, 0.0f);
        at_draw_part(&g_gpu.m_cyl, MatrixScale(0.11f, 0.55f, 0.11f),
                     (Vector3){p.x, p.y - 0.40f, p.z}, body_steel, acc, 0.0f);
        /* Yavasca etrafi tarayan bullet kamera kafasi */
        float yaw_scan = 0.35f * sinf(t * 0.9f + nd->x);
        Matrix cam_orient = MatrixMultiply(MatrixRotateX(96.0f * DEG2RAD), MatrixRotateY(yaw_scan));
        Vector3 head = {p.x, p.y + 0.24f, p.z};
        /* Kamera silindirik govdesi */
        at_draw_part(&g_gpu.m_cyl,
                     MatrixMultiply(MatrixScale(0.46f, 0.66f, 0.46f), cam_orient),
                     (Vector3){head.x - sinf(yaw_scan) * 0.28f, head.y, head.z - cosf(yaw_scan) * 0.28f},
                     body_mid, acc, 0.0f);
        /* On lens halkasi + IR pariltisi */
        Vector3 lens_p = {head.x + sinf(yaw_scan) * 0.38f, head.y - 0.04f, head.z + cosf(yaw_scan) * 0.38f};
        at_draw_part(&g_gpu.m_torus,
                     MatrixMultiply(MatrixScale(0.22f, 0.22f, 0.25f), MatrixRotateY(yaw_scan)),
                     lens_p, acc, acc, 0.92f);
        at_draw_part(&g_gpu.m_sphere_lo, MatrixScale(0.22f, 0.22f, 0.22f),
                     lens_p, (Color){18, 22, 28, 255}, acc, 0.2f);
        break;
    }

    case ATLAS_NODE_IOT: {
        /* Sekizgen akilli IoT hub */
        at_draw_part(&g_gpu.m_cyl8, MatrixScale(0.92f, 0.44f, 0.92f),
                     (Vector3){p.x, p.y + 0.05f, p.z}, body_dark, acc, 0.0f);
        at_draw_part(&g_gpu.m_cyl8, MatrixScale(0.68f, 0.08f, 0.68f),
                     (Vector3){p.x, p.y + 0.49f, p.z}, body_mid, acc, 0.0f);
        at_draw_flat_ring((Vector3){p.x, p.y + 0.28f, p.z}, 0.48f, 0.85f, acc, 0.88f);
        at_draw_part(&g_gpu.m_cyl, MatrixScale(0.055f, 0.34f, 0.055f),
                     (Vector3){p.x + 0.16f, p.y + 0.52f, p.z - 0.12f}, body_steel, acc, 0.0f);
        break;
    }

    case ATLAS_NODE_EXTERNAL: {
        /* WAN etrafinda donen kristal uydu */
        float spin = t * 0.9f + nd->x;
        float bob  = 0.09f * sinf(t * 2.0f + nd->z);
        Vector3 ep = {p.x, p.y + bob, p.z};
        Matrix top_m = MatrixMultiply(MatrixScale(0.56f, 0.48f, 0.56f), MatrixRotateY(spin));
        Matrix bot_m = MatrixMultiply(MatrixScale(0.56f, 0.48f, 0.56f),
                                      MatrixMultiply(MatrixRotateX(180.0f * DEG2RAD), MatrixRotateY(spin)));
        at_draw_part(&g_gpu.m_cone, top_m, ep, body_mid, acc, 0.35f);
        at_draw_part(&g_gpu.m_cone, bot_m, ep, body_dark, acc, 0.25f);
        at_draw_flat_ring(ep, 0.42f, 0.7f, acc, 0.95f);
        break;
    }
    }
}

/* ===== 3D Bezier Trafik Yaylari & Canli Paket Nabizlari ===== */
static Vector3 at_arc_point(Vector3 a, Vector3 b, float t, float lift) {
    Vector3 mid = {
        (a.x + b.x) * 0.5f,
        fmaxf(a.y, b.y) + lift,
        (a.z + b.z) * 0.5f
    };
    float u = 1.0f - t;
    Vector3 r;
    r.x = u * u * a.x + 2.0f * u * t * mid.x + t * t * b.x;
    r.y = u * u * a.y + 2.0f * u * t * mid.y + t * t * b.y;
    r.z = u * u * a.z + 2.0f * u * t * mid.z + t * t * b.z;
    return r;
}

static Vector3 at_node_anchor(const AtlasNode *nd) {
    float oy = 0.25f;
    if (nd->kind == ATLAS_NODE_WAN)      oy = 0.0f;
    else if (nd->kind == ATLAS_NODE_GATEWAY) oy = 0.26f;
    else if (nd->kind == ATLAS_NODE_CAMERA)  oy = 0.22f;
    else if (nd->kind == ATLAS_NODE_EXTERNAL) oy = 0.0f;
    return (Vector3){nd->x, nd->y + oy, nd->z};
}

static float at_edge_lift(const AtlasNode *na, const AtlasNode *nb, int is_attack) {
    if (na->kind == ATLAS_NODE_WAN || nb->kind == ATLAS_NODE_WAN) return 0.35f;
    float dx = nb->x - na->x, dz = nb->z - na->z;
    float dist = sqrtf(dx * dx + dz * dz);
    float lift = 0.35f + dist * 0.14f;
    if (is_attack) lift += 0.65f;
    if (lift > 3.2f) lift = 3.2f;
    return lift;
}

static void at_draw_edges_and_pulses(const AtlasGraph *g, int sel_idx, float t) {
    /* 1. 3D Bezier baglantilari */
    rlBegin(RL_LINES);
    for (int i = 0; i < g->edge_count; i++) {
        const AtlasEdge *e = &g->edges[i];
        if (e->src < 0 || e->dst < 0 || e->src >= g->node_count || e->dst >= g->node_count)
            continue;
        if (!g_at_show_flows && !e->is_structural && !e->is_attack && !e->is_mitm)
            continue;

        const AtlasNode *na = &g->nodes[e->src];
        const AtlasNode *nb = &g->nodes[e->dst];
        Vector3 pa = at_node_anchor(na);
        Vector3 pb = at_node_anchor(nb);
        float lift = at_edge_lift(na, nb, e->is_attack);

        int touch_sel = (sel_idx >= 0 && (e->src == sel_idx || e->dst == sel_idx));
        Color c;
        if (e->is_attack)      c = COLOR_RED;
        else if (e->is_blocked) c = ui_alpha(COLOR_RED, 130);
        else if (e->is_mitm)   c = COLOR_ACCENT2;
        else if (e->activity > 0.28f || !e->is_structural) c = proto_color(e->dominant_proto);
        else                   c = (Color){108, 104, 98, 255};

        float base_a = e->is_structural ? (72.0f + e->activity * 135.0f)
                                        : (110.0f + e->activity * 135.0f);
        if (e->is_attack) base_a = 185.0f + 65.0f * sinf(t * 7.0f);
        if (e->is_mitm)   base_a = 175.0f + 50.0f * sinf(t * 4.5f);
        if (touch_sel)    base_a = 245.0f;
        else if (sel_idx >= 0 && !e->is_attack) base_a *= 0.42f;
        if (base_a > 255.0f) base_a = 255.0f;
        if (base_a < 22.0f)  base_a = 22.0f;

        const int segs = 18;
        Vector3 prev = pa;
        for (int s = 1; s <= segs; s++) {
            float ft = (float)s / (float)segs;
            Vector3 cur = at_arc_point(pa, pb, ft, lift);
            /* Engelli hatta kesikli cizgi efekti */
            if (!e->is_blocked || (s % 2 == 1)) {
                rlColor4ub(c.r, c.g, c.b, (unsigned char)base_a);
                rlVertex3f(prev.x, prev.y, prev.z);
                rlVertex3f(cur.x, cur.y, cur.z);
            }
            prev = cur;
        }
    }
    rlEnd();

    /* 2. Canli paket nabizlari (parlayan 3D kure + kuyruk) */
    if (!g_at_show_flows) return;
    for (int i = 0; i < g->pulse_count; i++) {
        const AtlasPulse *pl = &g->pulses[i];
        if (!pl->active || pl->src < 0 || pl->dst < 0 ||
            pl->src >= g->node_count || pl->dst >= g->node_count)
            continue;
        const AtlasNode *na = &g->nodes[pl->src];
        const AtlasNode *nb = &g->nodes[pl->dst];
        Vector3 pa = at_node_anchor(na);
        Vector3 pb = at_node_anchor(nb);
        float lift = at_edge_lift(na, nb, pl->is_threat);

        Color pc = pl->is_threat ? COLOR_RED : proto_color(pl->proto);
        Vector3 pos = at_arc_point(pa, pb, pl->t, lift);
        float r = 0.11f + pl->size * 0.08f;
        at_draw_part(&g_gpu.m_sphere_lo, MatrixScale(r * 2.0f, r * 2.0f, r * 2.0f),
                     pos, pc, pc, 1.0f);

        /* Kisa kuyruk izi */
        rlBegin(RL_LINES);
        float t_back = pl->t - 0.08f;
        if (t_back < 0.0f) t_back = 0.0f;
        Vector3 p_back = at_arc_point(pa, pb, t_back, lift);
        rlColor4ub(pc.r, pc.g, pc.b, 235);
        rlVertex3f(pos.x, pos.y, pos.z);
        rlColor4ub(pc.r, pc.g, pc.b, 0);
        rlVertex3f(p_back.x, p_back.y, p_back.z);
        rlEnd();
    }
}

/* ===== Kamera yardimcilari ===== */
static Camera3D at_build_camera(void) {
    Camera3D cam = {0};
    float cp = cosf(g_cam_pitch);
    cam.position = (Vector3){
        g_cam_target.x + sinf(g_cam_yaw) * cp * g_cam_dist,
        g_cam_target.y + sinf(g_cam_pitch) * g_cam_dist,
        g_cam_target.z + cosf(g_cam_yaw) * cp * g_cam_dist
    };
    cam.target = g_cam_target;
    cam.up = (Vector3){0.0f, 1.0f, 0.0f};
    cam.fovy = g_at_top_down ? 34.0f : 42.0f;
    cam.projection = CAMERA_PERSPECTIVE;
    return cam;
}

static void at_reset_camera(void) {
    g_t_target = (Vector3){0.0f, 0.7f, 0.0f};
    if (g_at_top_down) {
        g_t_pitch = 1.50f;
        g_t_dist  = 23.5f;
        g_t_yaw   = 0.0f;
    } else {
        g_t_yaw   = 0.52f;
        g_t_pitch = 0.58f;
        g_t_dist  = 17.5f;
    }
}

static void at_focus_node(const AtlasNode *nd) {
    if (!nd) return;
    g_t_target = (Vector3){nd->x, nd->y + 0.45f, nd->z};
    if (!g_at_top_down && g_t_dist > 11.5f) g_t_dist = 11.5f;
}

static int at_pick_node(const AtlasGraph *g, Camera3D cam, Vector2 local_mp,
                        int vp_w, int vp_h) {
    Ray ray = GetScreenToWorldRayEx(local_mp, cam, vp_w, vp_h);
    int best = -1;
    float best_d = 1e30f;
    for (int i = 0; i < g->node_count; i++) {
        const AtlasNode *nd = &g->nodes[i];
        Vector3 c = {nd->x, nd->y + 0.35f, nd->z};
        if (nd->kind == ATLAS_NODE_WAN || nd->kind == ATLAS_NODE_EXTERNAL) c.y = nd->y;
        RayCollision hit = GetRayCollisionSphere(ray, c, nd->radius * 1.15f);
        if (hit.hit && hit.distance < best_d) {
            best_d = hit.distance;
            best = i;
        }
    }
    return best;
}

/* ===== 2D Projekte Dugum Etiketleri ===== */
typedef struct {
    int   idx;
    float dist2;
    float sx;
    float sy;
} AtLabelSort;

static int at_lbl_cmp_far_first(const void *a, const void *b) {
    float da = ((const AtLabelSort *)a)->dist2;
    float db = ((const AtLabelSort *)b)->dist2;
    if (db > da) return 1;
    if (db < da) return -1;
    return 0;
}

static void at_draw_projected_labels(const AtlasGraph *g, Camera3D cam,
                                     Rectangle vp, int sel_idx) {
    if (g_at_show_labels == 0) return;

    AtLabelSort list[ATLAS_MAX_NODES];
    int n = 0;
    Vector3 fwd = Vector3Normalize(Vector3Subtract(cam.target, cam.position));

    for (int i = 0; i < g->node_count; i++) {
        const AtlasNode *nd = &g->nodes[i];
        int is_imp = (i == sel_idx || i == g_hover_idx ||
                      nd->is_gateway || nd->is_local ||
                      nd->kind == ATLAS_NODE_WAN ||
                      nd->max_sev >= 3 || nd->is_blocked);
        if (g_at_show_labels == 2 && !is_imp) continue;

        float y_off = 1.05f;
        if (nd->kind == ATLAS_NODE_WAN)      y_off = 1.18f;
        else if (nd->kind == ATLAS_NODE_GATEWAY) y_off = 1.15f;
        else if (nd->kind == ATLAS_NODE_EXTERNAL) y_off = 0.62f;
        else if (nd->kind == ATLAS_NODE_IOT) y_off = 0.88f;

        Vector3 wp = {nd->x, nd->y + y_off, nd->z};
        Vector3 to_p = Vector3Subtract(wp, cam.position);
        if (Vector3DotProduct(to_p, fwd) <= 0.1f) continue;

        Vector2 sc = GetWorldToScreenEx(wp, cam, (int)vp.width, (int)vp.height);
        if (sc.x < 18.0f || sc.x > vp.width - 18.0f ||
            sc.y < 14.0f || sc.y > vp.height - 26.0f) continue;

        list[n].idx   = i;
        list[n].dist2 = Vector3LengthSqr(to_p);
        list[n].sx    = vp.x + sc.x;
        list[n].sy    = vp.y + sc.y;
        n++;
    }
    if (n > 1) qsort(list, (size_t)n, sizeof(AtLabelSort), at_lbl_cmp_far_first);

    BeginScissorModeScaled((int)vp.x + 2, (int)vp.y + 2,
                           (int)vp.width - 4, (int)vp.height - 4);
    for (int k = 0; k < n; k++) {
        int i = list[k].idx;
        const AtlasNode *nd = &g->nodes[i];
        Color acc = at_node_accent(nd);
        int is_sel = (i == sel_idx);
        int is_hov = (i == g_hover_idx);

        /* Kompakt rol eki + IP/etiket */
        char tag[80];
        if (nd->kind == ATLAS_NODE_WAN) {
            snprintf(tag, sizeof(tag), "İNTERNET / WAN");
        } else if (nd->kind == ATLAS_NODE_EXTERNAL) {
            snprintf(tag, sizeof(tag), "%.24s", nd->label);
        } else if (nd->is_gateway) {
            snprintf(tag, sizeof(tag), "GW · %s", nd->ip);
        } else if (nd->is_local) {
            snprintf(tag, sizeof(tag), "BU CİHAZ · %s", nd->ip);
        } else if (nd->is_camera) {
            snprintf(tag, sizeof(tag), "CAM · %s", nd->ip);
        } else {
            snprintf(tag, sizeof(tag), "%s", nd->ip);
        }

        int tw = ui_text_w(tag, 8);
        /* Ek durum ikonu/rozeti genisligi */
        char extra[24] = "";
        if (nd->is_blocked)          snprintf(extra, sizeof(extra), "KES");
        else if (nd->alert_count > 0) snprintf(extra, sizeof(extra), "!%d", nd->alert_count);
        else if (nd->is_mitm_target) snprintf(extra, sizeof(extra), "MITM");
        else if (nd->is_rate_limited) snprintf(extra, sizeof(extra), "RL");
        else if (nd->open_ports > 0) snprintf(extra, sizeof(extra), "P:%d", nd->open_ports);
        int ew = extra[0] ? (ui_text_w(extra, 7) + 8) : 0;

        int pw = tw + 18 + ew;
        int ph = 16;
        float bx = list[k].sx - (float)pw * 0.5f;
        float by = list[k].sy - (float)ph;

        Rectangle pill = {bx, by, (float)pw, (float)ph};
        Color bg = is_sel ? (Color){28, 24, 22, 238}
                          : (is_hov ? (Color){26, 26, 30, 232}
                                    : (Color){14, 15, 19, 205});
        Color bd = is_sel ? COLOR_ACCENT2
                          : (is_hov ? ui_alpha(acc, 220) : ui_alpha(acc, 115));

        DrawRectangleRounded(pill, 0.35f, 4, bg);
        DrawRectangleRoundedLinesEx(pill, 0.35f, 4, 1.0f, bd);
        DrawCircle((int)bx + 7, (int)by + ph / 2, 2.5f, acc);
        DrawTextC(tag, (int)bx + 13, (int)by + 4, 8,
                  (is_sel || is_hov) ? COLOR_TEXT : COLOR_TEXT_SEC);

        if (extra[0]) {
            Color ec = nd->is_blocked ? COLOR_RED
                       : (nd->alert_count > 0 ? COLOR_RED
                          : (nd->is_mitm_target ? COLOR_ACCENT2 : COLOR_SOFT_ORANGE));
            DrawTextC(extra, (int)bx + 13 + tw + 5, (int)by + 4, 7, ec);
        }
    }
    EndScissorMode();
}

/* ===== Sag Panel: 360 Derece Dugum Denetcisi ===== */
static void at_draw_inspector_overview(int rx, int ry, int rw, int rh,
                                       const AtlasGraph *g) {
    int cx = rx + 10, cy = ry + 10, cw = rw - 20;
    ui_section_header(cx, cy, cw, "ATLAS · AĞ ÖZETİ", COLOR_ACCENT,
                      g->mitm_active ? "MITM AKTİF" : "PASİF",
                      g->mitm_active ? COLOR_ACCENT2 : COLOR_TEXT_DIM);
    cy += 18;

    /* 2x2 kompakt metrik kartlari (draw_stat_card compact: min 52px yukseklik) */
    int kw = (cw - 8) / 2;
    const int kh = 52;
    char v1[24], v2[24], v3[24], v4[24];
    snprintf(v1, sizeof(v1), "%d", g->lan_count);
    snprintf(v2, sizeof(v2), "%d", g->threat_nodes);
    snprintf(v3, sizeof(v3), "%d", g->blocked_nodes);
    at_fmt_rate(g->total_bps, v4, sizeof(v4));

    draw_stat_card((Rectangle){(float)cx, (float)cy, (float)kw, (float)kh},
                   "LAN CİHAZ", v1, COLOR_TEXT, g_scan.network_range);
    draw_stat_card((Rectangle){(float)(cx + kw + 8), (float)cy, (float)kw, (float)kh},
                   "TEHDİT", v2, g->threat_nodes > 0 ? COLOR_RED : COLOR_GREEN,
                   g->threat_nodes > 0 ? "alarm / CVE" : "temiz");
    cy += kh + 8;
    draw_stat_card((Rectangle){(float)cx, (float)cy, (float)kw, (float)kh},
                   "ENGELLİ", v3, g->blocked_nodes > 0 ? COLOR_RED : COLOR_TEXT_SEC,
                   "ARP KES");
    draw_stat_card((Rectangle){(float)(cx + kw + 8), (float)cy, (float)kw, (float)kh},
                   "CANLI TRAFİK", v4, COLOR_ACCENT2,
                   g_capture_all ? "tüm kapsam" : (g_capture_active_ip[0] ? g_capture_active_ip : "bekliyor"));
    cy += kh + 14;

    /* Ag bilgileri */
    ui_section_header(cx, cy, cw, "OMURGA", COLOR_ACCENT2, g_scan.local_iface, COLOR_TEXT_DIM);
    cy += 16;
    DrawRectangleRounded((Rectangle){(float)cx, (float)cy, (float)cw, 54},
                         0.10f, 4, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)cy, (float)cw, 54},
                                0.10f, 4, 1.0f, ui_alpha(COLOR_BORDER, 130));
    DrawTextC("Ağ Geçidi:", cx + 8, cy + 8, 8, COLOR_TEXT_DIM);
    ui_clip_text(cx + 70, cy + 8, 8, COLOR_ACCENT2, cw - 78,
                 g_scan.gateway_ip[0] ? g_scan.gateway_ip : "-");
    DrawTextC("Bu Cihaz:", cx + 8, cy + 23, 8, COLOR_TEXT_DIM);
    ui_clip_text(cx + 70, cy + 23, 8, COLOR_GREEN, cw - 78,
                 g_scan.local_ip[0] ? g_scan.local_ip : "-");
    DrawTextC("İzleme:", cx + 8, cy + 38, 8, COLOR_TEXT_DIM);
    char mtxt[48];
    snprintf(mtxt, sizeof(mtxt), "%d cihaz · %d canlı akış", g_mon_count, g->active_flows);
    ui_clip_text(cx + 70, cy + 38, 8, COLOR_TEXT_SEC, cw - 78, mtxt);
    cy += 66;

    /* Cihaz listesi (tikla -> 3D odakla ve incele) */
    ui_section_header(cx, cy, cw, "DÜĞÜMLER", COLOR_SOFT_ORANGE, "tıkla -> odakla", COLOR_TEXT_DIM);
    cy += 16;

    int list_h = (ry + rh - 10) - cy;
    if (list_h < 40) return;
    Rectangle lr = {(float)cx, (float)cy, (float)cw, (float)list_h};
    DrawRectangleRounded(lr, 0.04f, 5, COLOR_TERMINAL_BG);
    DrawRectangleRoundedLinesEx(lr, 0.04f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));

    const int row_h = 24;
    float content_h = (float)(g->node_count * row_h + 6);
    float max_sc = content_h - (float)list_h;
    if (max_sc < 0.0f) max_sc = 0.0f;
    if (CheckCollisionPointRec(GetMousePosition(), lr)) {
        float w = GetMouseWheelMove();
        if (w != 0.0f) g_insp_scroll -= w * 28.0f;
    }
    if (g_insp_scroll < 0.0f) g_insp_scroll = 0.0f;
    if (g_insp_scroll > max_sc) g_insp_scroll = max_sc;

    int sc_w = max_sc > 0.0f ? (cw - 8) : (cw - 2);
    BeginScissorModeScaled(cx + 1, cy + 1, sc_w, list_h - 2);
    for (int i = 0; i < g->node_count; i++) {
        const AtlasNode *nd = &g->nodes[i];
        int y = cy + 3 + i * row_h - (int)g_insp_scroll;
        if (y + row_h < cy || y > cy + list_h) continue;
        Rectangle rr = {(float)(cx + 3), (float)y, (float)(sc_w - 4), (float)(row_h - 2)};
        int hov = CheckCollisionPointRec(GetMousePosition(), rr) &&
                  CheckCollisionPointRec(GetMousePosition(), lr);
        if (hov) DrawRectangleRounded(rr, 0.18f, 4, COLOR_PANEL_HOVER);

        Color acc = at_node_accent(nd);
        DrawCircle(cx + 11, y + row_h / 2 - 1, 3.0f, acc);

        char rinfo[24];
        if (nd->risk_score > 0) snprintf(rinfo, sizeof(rinfo), "R:%d", nd->risk_score);
        else if (nd->bps_in + nd->bps_out > 10.0f) at_fmt_rate(nd->bps_in + nd->bps_out, rinfo, sizeof(rinfo));
        else snprintf(rinfo, sizeof(rinfo), "%s", nd->is_gateway ? "GW" : (nd->is_local ? "YEREL" : ""));
        int rw_txt = rinfo[0] ? (ui_text_w(rinfo, 7) + 8) : 0;

        ui_clip_text(cx + 20, y + 6, 8, hov ? COLOR_TEXT : COLOR_TEXT_SEC,
                     sc_w - 28 - rw_txt,
                     nd->kind == ATLAS_NODE_WAN ? "İNTERNET / WAN"
                                                : (nd->kind == ATLAS_NODE_EXTERNAL ? nd->label : nd->ip));
        if (rinfo[0]) {
            Color rc = (nd->risk_score >= 60) ? COLOR_RED
                       : (nd->risk_score >= 30 ? COLOR_ORANGE : COLOR_TEXT_DIM);
            DrawTextC(rinfo, cx + sc_w - rw_txt + 2, y + 7, 7, rc);
        }

        if (hov && IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
            snprintf(g_sel_key, sizeof(g_sel_key), "%s", nd->key);
            g_insp_scroll = 0.0f;
            at_focus_node(nd);
        }
    }
    EndScissorMode();
    if (max_sc > 0.0f) {
        draw_custom_scrollbar((float)(cx + cw - 6), (float)(cy + 2), 5.0f,
                              (float)(list_h - 4), content_h, &g_insp_scroll);
    }
}

static int at_draw_inspector_node(int rx, int ry, int rw, int rh,
                                  const AtlasNode *nd) {
    int cx = rx + 10, cy = ry + 10, cw = rw - 20;
    Color acc = at_node_accent(nd);

    /* Ust baslik + kompakt kapatma butonu (×) */
    int close_w = 22;
    ui_section_header(cx, cy + 3, cw - close_w - 6, "DÜĞÜM İNCELEYİCİ", acc, "", COLOR_TEXT_DIM);
    if (ui_action_btn((Rectangle){(float)(cx + cw - close_w), (float)(cy - 2),
                                  (float)close_w, 20},
                      "×", COLOR_ACCENT, 1, 11)) {
        g_sel_key[0] = '\0';
        g_insp_scroll = 0.0f;
        return 1;
    }
    cy += 22;

    /* Kimlik karti */
    DrawRectangleRounded((Rectangle){(float)cx, (float)cy, (float)cw, 66},
                         0.08f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)cy, (float)cw, 66},
                                0.08f, 5, 1.0f, ui_alpha(acc, 150));
    DrawCircle(cx + 11, cy + 13, 3.5f, acc);
    ui_clip_text(cx + 20, cy + 8, 10, COLOR_TEXT, cw - 28,
                 nd->kind == ATLAS_NODE_WAN ? "İNTERNET / WAN"
                                            : (nd->kind == ATLAS_NODE_EXTERNAL ? nd->label : nd->ip));
    ui_clip_text(cx + 10, cy + 24, 8, COLOR_TEXT_SEC, cw - 20, nd->device_type);
    char sub[192];
    if (nd->mac[0]) {
        snprintf(sub, sizeof(sub), "%.24s%s%.120s", nd->mac,
                 nd->vendor[0] ? " · " : "", nd->vendor);
    } else if (nd->hostname[0]) {
        snprintf(sub, sizeof(sub), "%.160s", nd->hostname);
    } else {
        snprintf(sub, sizeof(sub), "%.64s", nd->ip);
    }
    ui_clip_text(cx + 10, cy + 37, 7, COLOR_TEXT_DIM, cw - 20, sub);

    /* Birlesik Risk Skoru cubugu */
    Color rc = nd->risk_score >= 70 ? COLOR_RED
               : (nd->risk_score >= 35 ? COLOR_ORANGE : COLOR_GREEN);
    char rlbl[32];
    snprintf(rlbl, sizeof(rlbl), "RİSK %d/100", nd->risk_score);
    DrawTextC(rlbl, cx + 10, cy + 51, 7, rc);
    float bar_x = (float)(cx + 68);
    float bar_w = (float)(cw - 78);
    DrawRectangleRounded((Rectangle){bar_x, (float)(cy + 53), bar_w, 5}, 0.5f, 4,
                         (Color){16, 16, 18, 220});
    if (nd->risk_score > 0) {
        float fw = bar_w * ((float)nd->risk_score / 100.0f);
        if (fw < 4.0f) fw = 4.0f;
        DrawRectangleRounded((Rectangle){bar_x, (float)(cy + 53), fw, 5}, 0.5f, 4, rc);
    }
    cy += 74;

    /* Canli trafik ozeti */
    ui_section_header(cx, cy, cw, "CANLI TRAFİK", COLOR_ACCENT2,
                      nd->dominant_proto[0] ? nd->dominant_proto : "-",
                      proto_color(nd->dominant_proto));
    cy += 15;
    DrawRectangleRounded((Rectangle){(float)cx, (float)cy, (float)cw, 44},
                         0.08f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)cy, (float)cw, 44},
                                0.08f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));
    char r_in[24], r_out[24], b_tot[24];
    at_fmt_rate(nd->bps_in, r_in, sizeof(r_in));
    at_fmt_rate(nd->bps_out, r_out, sizeof(r_out));
    at_fmt_bytes(nd->rx_bytes + nd->tx_bytes, b_tot, sizeof(b_tot));
    DrawTextC("RX:", cx + 8, cy + 7, 7, COLOR_TEXT_DIM);
    DrawTextC(r_in, cx + 26, cy + 7, 8, COLOR_GREEN);
    DrawTextC("TX:", cx + cw / 2, cy + 7, 7, COLOR_TEXT_DIM);
    DrawTextC(r_out, cx + cw / 2 + 18, cy + 7, 8, COLOR_SOFT_ORANGE);
    char pinfo[80];
    snprintf(pinfo, sizeof(pinfo), "Toplam: %s · %.1f pkt/s · %d bağ",
             b_tot, nd->pps, nd->peer_count);
    ui_clip_text(cx + 8, cy + 25, 7, COLOR_TEXT_SEC, cw - 16, pinfo);
    cy += 52;

    /* Motorlar arasi 360 telemetri */
    ui_section_header(cx, cy, cw, "360° MOTOR TELEMETRİSİ", COLOR_SOFT_ORANGE, "", COLOR_TEXT_DIM);
    cy += 15;
    int tel_h = 92;
    if (nd->top_domain_count > 0) tel_h += 14 + nd->top_domain_count * 12;
    if (cy + tel_h > ry + rh - 122) tel_h = (ry + rh - 122) - cy;
    if (tel_h < 68) tel_h = 68;

    DrawRectangleRounded((Rectangle){(float)cx, (float)cy, (float)cw, (float)tel_h},
                         0.08f, 5, COLOR_SURFACE);
    DrawRectangleRoundedLinesEx((Rectangle){(float)cx, (float)cy, (float)cw, (float)tel_h},
                                0.08f, 5, 1.0f, ui_alpha(COLOR_BORDER, 130));
    int ty = cy + 7;
    /* WARDEN */
    char wline[96];
    snprintf(wline, sizeof(wline), "Saldırı:%u · Kurban:%u · %d alarm",
             nd->attack_score, nd->victim_score, nd->alert_count);
    DrawTextC("WARDEN", cx + 8, ty, 7, nd->alert_count > 0 ? COLOR_RED : COLOR_TEXT_DIM);
    ui_clip_text(cx + 56, ty, 7, nd->alert_count > 0 ? COLOR_TEXT : COLOR_TEXT_SEC, cw - 64, wline);
    ty += 15;
    /* SONAR */
    char sline[96];
    if (nd->sonar_scanning)
        snprintf(sline, sizeof(sline), "Taranıyor... (%d açık port)", nd->open_ports);
    else if (nd->open_ports > 0 || nd->vuln_count > 0)
        snprintf(sline, sizeof(sline), "%d açık port · %d CVE (CVSS %.1f)",
                 nd->open_ports, nd->vuln_count, nd->max_cvss);
    else
        snprintf(sline, sizeof(sline), "Henüz taranmadı");
    DrawTextC("SONAR", cx + 8, ty, 7, nd->vuln_count > 0 ? COLOR_ORANGE : COLOR_TEXT_DIM);
    ui_clip_text(cx + 56, ty, 7, COLOR_TEXT_SEC, cw - 64, sline);
    ty += 15;
    /* ARBITER */
    char aline[96];
    if (nd->is_rate_limited)
        snprintf(aline, sizeof(aline), "%d kural · Hız: %d/%d kbps",
                 nd->arb_rule_count, nd->rl_down_kbps, nd->rl_up_kbps);
    else
        snprintf(aline, sizeof(aline), "%d kural · %lu engelleme",
                 nd->arb_rule_count, nd->arb_hits);
    DrawTextC("ARBITER", cx + 8, ty, 7, nd->arb_rule_count > 0 || nd->is_rate_limited ? COLOR_ACCENT2 : COLOR_TEXT_DIM);
    ui_clip_text(cx + 56, ty, 7, COLOR_TEXT_SEC, cw - 64, aline);
    ty += 15;
    /* SENTINEL */
    char cline[96];
    if (nd->is_camera)
        snprintf(cline, sizeof(cline), "IP Kamera (güven %%%d%s)",
                 nd->cam_confidence, nd->cam_has_onvif ? ", ONVIF" : "");
    else
        snprintf(cline, sizeof(cline), "Kamera imzası yok");
    DrawTextC("SENTINEL", cx + 8, ty, 7, nd->is_camera ? COLOR_SOFT_ORANGE : COLOR_TEXT_DIM);
    ui_clip_text(cx + 56, ty, 7, COLOR_TEXT_SEC, cw - 64, cline);
    ty += 15;
    /* DURUM */
    char dline[96];
    snprintf(dline, sizeof(dline), "%s%s%s",
             nd->is_blocked ? "ARP KESİLİ" : (nd->is_mitm_target ? "MITM İZLENİYOR" : (nd->is_monitored ? "İZLEME LİSTESİNDE" : "NORMAL")),
             nd->is_gateway ? " · AĞ GEÇİDİ" : "",
             nd->is_local ? " · BU CİHAZ" : "");
    DrawTextC("DURUM", cx + 8, ty, 7, acc);
    ui_clip_text(cx + 56, ty, 7, acc, cw - 64, dline);
    ty += 16;

    /* Son gorulen domainler */
    if (nd->top_domain_count > 0 && ty + 14 < cy + tel_h) {
        DrawTextC("SON DOMAİNLER:", cx + 8, ty, 7, COLOR_TEXT_DIM);
        ty += 12;
        for (int d = 0; d < nd->top_domain_count && ty + 10 < cy + tel_h; d++) {
            ui_clip_text(cx + 12, ty, 7, COLOR_GREEN, cw - 20, nd->top_domains[d]);
            ty += 12;
        }
    }
    cy += tel_h + 10;

    /* Tek Tik Operasyonel Aksiyonlar (sadece LAN IP dugumleri icin tam set) */
    ui_section_header(cx, cy, cw, "HIZLI AKSİYONLAR", COLOR_ACCENT, "", COLOR_TEXT_DIM);
    cy += 16;

    int can_lan = (nd->kind != ATLAS_NODE_WAN && nd->kind != ATLAS_NODE_EXTERNAL && nd->ip[0]);
    int bw = (cw - 6) / 2;
    const int bh = 22;

    if (can_lan) {
        /* Satir 1: Kapsam (Izleme Listesi) & Agdan Kesme (ARP KES) */
        if (ui_action_btn((Rectangle){(float)cx, (float)cy, (float)bw, (float)bh},
                          nd->is_monitored ? "LİSTEDEN ÇIKAR" : "+ İZLEME LİSTESİ",
                          COLOR_ACCENT2, !nd->is_local, 7)) {
            mon_list_toggle(nd->ip);
        }
        if (ui_action_btn((Rectangle){(float)(cx + bw + 6), (float)cy, (float)bw, (float)bh},
                          nd->is_blocked ? "ENGELİ AÇ" : "ARP KES",
                          nd->is_blocked ? COLOR_GREEN : COLOR_RED,
                          !nd->is_gateway && !nd->is_local, 8)) {
            arp_block_set(nd->ip, nd->mac, nd->is_blocked ? 0 : 1);
            blocklist_refresh();
        }
        cy += bh + 5;

        /* Satir 2: Derin Analiz (SIPHON & SONAR) */
        if (ui_action_btn((Rectangle){(float)cx, (float)cy, (float)bw, (float)bh},
                          "SIPHON FİLTRE", COLOR_SOFT_ORANGE, 1, 7)) {
            gui_siphon_filter_ip(nd->ip);
        }
        if (ui_action_btn((Rectangle){(float)(cx + bw + 6), (float)cy, (float)bw, (float)bh},
                          "SONAR TARA", COLOR_ACCENT2, 1, 7)) {
            gui_sonar_focus_ip(nd->ip);
        }
        cy += bh + 5;

        /* Satir 3: Politika (ARBITER) & Kamera/Odak */
        if (ui_action_btn((Rectangle){(float)cx, (float)cy, (float)bw, (float)bh},
                          "ARBITER YÖNET", COLOR_ACCENT, !nd->is_gateway, 7)) {
            gui_arbiter_focus_ip(nd->ip);
        }
        if (nd->is_camera) {
            if (ui_action_btn((Rectangle){(float)(cx + bw + 6), (float)cy, (float)bw, (float)bh},
                              "SENTINEL'DE AÇ", COLOR_SOFT_ORANGE, 1, 7)) {
                g_active_tab = TAB_SENTINEL;
            }
            cy += bh + 5;
            if (ui_action_btn((Rectangle){(float)cx, (float)cy, (float)cw, (float)bh},
                              "3D DÜĞÜME ODAKLA", COLOR_TEXT_SEC, 1, 7)) {
                at_focus_node(nd);
            }
        } else {
            if (ui_action_btn((Rectangle){(float)(cx + bw + 6), (float)cy, (float)bw, (float)bh},
                              "DÜĞÜME ODAKLA", COLOR_TEXT_SEC, 1, 7)) {
                at_focus_node(nd);
            }
        }
    } else {
        /* WAN / Dis Hedef icin sadece kamera odaklama */
        if (ui_action_btn((Rectangle){(float)cx, (float)cy, (float)cw, (float)bh},
                          "3D DÜĞÜME ODAKLA", COLOR_TEXT_SEC, 1, 7)) {
            at_focus_node(nd);
        }
    }
    return 0;
}

/* ===== Ana ATLAS sekme cizimi ===== */
void draw_panel_atlas(int W, int H) {
    at_gpu_init();

    double now = GetTime();
    float dt = (g_last_frame_ts > 0.0) ? (float)(now - g_last_frame_ts) : 0.016f;
    g_last_frame_ts = now;
    if (dt < 0.001f) dt = 0.016f;
    if (dt > 0.1f)   dt = 0.1f;

    /* 1. Topoloji grafini tum motorlardan guncelle */
    atlas_update(&g_scan, g_mon_ips, g_mon_count,
                 g_capture_all, g_capture_active_ip,
                 g_at_show_ext, g_at_layout, dt, &g_at_graph);

    int sel_idx = -1;
    if (g_sel_key[0]) {
        for (int i = 0; i < g_at_graph.node_count; i++) {
            if (strcmp(g_at_graph.nodes[i].key, g_sel_key) == 0) {
                sel_idx = i;
                break;
            }
        }
    }

    const int pad = 10;
    const int bar_h = 32;
    int py = GUI_CONTENT_Y;

    /* 2. Ust kompakt kontrol cubugu (Sonar/Audit uyumlu) */
    Rectangle tbar = {(float)pad, (float)py, (float)(W - pad * 2), (float)bar_h};
    DrawRoundedPanel(tbar, COLOR_PANEL, COLOR_BORDER);

    int bx = pad + 8;
    int by = py + 6;
    const int ch = 20;

    /* 3D / 2D Ustten gecisi */
    if (ui_toggle_chip((Rectangle){(float)bx, (float)by, 68, (float)ch},
                       "3D SERBEST", !g_at_top_down, COLOR_ACCENT, 1, 7)) {
        if (g_at_top_down) {
            g_at_top_down = 0;
            g_t_pitch = g_saved_3d_pitch;
            g_t_dist  = g_saved_3d_dist;
        }
    }
    bx += 72;
    if (ui_toggle_chip((Rectangle){(float)bx, (float)by, 66, (float)ch},
                       "2D ÜSTTEN", g_at_top_down, COLOR_ACCENT, 1, 7)) {
        if (!g_at_top_down) {
            g_saved_3d_pitch = g_t_pitch;
            g_saved_3d_dist  = g_t_dist;
            g_at_top_down = 1;
            g_t_pitch = 1.50f;
            g_t_dist  = 23.5f;
        }
    }
    bx += 74;

    /* Ayirici */
    DrawRectangle(bx, by + 2, 1, ch - 4, ui_alpha(COLOR_BORDER, 150));
    bx += 8;

    /* Yerlesim modlari */
    if (ui_toggle_chip((Rectangle){(float)bx, (float)by, 58, (float)ch},
                       "YÖRÜNGE", g_at_layout == ATLAS_LAYOUT_ORBIT, COLOR_ACCENT2, 1, 7))
        g_at_layout = ATLAS_LAYOUT_ORBIT;
    bx += 62;
    if (ui_toggle_chip((Rectangle){(float)bx, (float)by, 54, (float)ch},
                       "KATMAN", g_at_layout == ATLAS_LAYOUT_TIERS, COLOR_ACCENT2, 1, 7))
        g_at_layout = ATLAS_LAYOUT_TIERS;
    bx += 58;
    if (ui_toggle_chip((Rectangle){(float)bx, (float)by, 54, (float)ch},
                       "KUVVET", g_at_layout == ATLAS_LAYOUT_FORCE, COLOR_ACCENT2, 1, 7))
        g_at_layout = ATLAS_LAYOUT_FORCE;
    bx += 62;

    DrawRectangle(bx, by + 2, 1, ch - 4, ui_alpha(COLOR_BORDER, 150));
    bx += 8;

    /* Gorunum secenekleri */
    if (ui_toggle_chip((Rectangle){(float)bx, (float)by, 78, (float)ch},
                       "DIŞ HEDEFLER", g_at_show_ext, COLOR_SOFT_ORANGE, 1, 7))
        g_at_show_ext = !g_at_show_ext;
    bx += 82;

    const char *lbl_txt = (g_at_show_labels == 1) ? "ETİKET: TÜMÜ"
                          : (g_at_show_labels == 2 ? "ETİKET: ÖNEMLİ" : "ETİKET: YOK");
    if (ui_toggle_chip((Rectangle){(float)bx, (float)by, 84, (float)ch},
                       lbl_txt, g_at_show_labels > 0, COLOR_GREEN, 1, 7))
        g_at_show_labels = (g_at_show_labels + 1) % 3;
    bx += 88;

    if (ui_toggle_chip((Rectangle){(float)bx, (float)by, 52, (float)ch},
                       "AKIŞ", g_at_show_flows, COLOR_GREEN, 1, 7))
        g_at_show_flows = !g_at_show_flows;
    bx += 56;

    if (ui_toggle_chip((Rectangle){(float)bx, (float)by, 58, (float)ch},
                       "OTO-DÖN", g_at_auto_orbit, COLOR_ACCENT2, !g_at_top_down, 7))
        g_at_auto_orbit = !g_at_auto_orbit;
    bx += 62;

    if (ui_action_btn((Rectangle){(float)bx, (float)by, 62, (float)ch},
                      "MERKEZLE", COLOR_TEXT_SEC, 1, 7)) {
        at_reset_camera();
    }

    /* Sagda canli ozet rozetleri (genislik yetiyorsa) */
    {
        char rsum[96];
        char rbps[24];
        at_fmt_rate(g_at_graph.total_bps, rbps, sizeof(rbps));
        snprintf(rsum, sizeof(rsum), "%d cihaz · %d bağ · %s",
                 g_at_graph.lan_count, g_at_graph.edge_count, rbps);
        int sw = ui_text_w(rsum, 8);
        int sx = W - pad - sw - 10;
        if (sx > bx + 74) {
            DrawTextC(rsum, sx, py + 12, 8, COLOR_TEXT_SEC);
        }
    }

    /* 3. Ana bolunmus alan: Sol/Orta 3D Viewport + Sag 360 Denetci */
    int body_y = py + bar_h + 8;
    int body_h = H - body_y - pad;
    if (body_h < 120) body_h = 120;

    int insp_w = (W < 980) ? 236 : 272;
    int vp_w = W - pad * 2 - insp_w - 8;
    if (vp_w < 320) vp_w = 320;

    Rectangle vp = {(float)pad, (float)body_y, (float)vp_w, (float)body_h};
    Rectangle insp = {(float)(pad + vp_w + 8), (float)body_y, (float)insp_w, (float)body_h};

    /* 4. 3D Kamera & Fare etkilesimi */
    Vector2 mp = GetMousePosition();
    int in_vp = CheckCollisionPointRec(mp, vp);

    /* Klavye kisayollari (R = merkezle, 2 = 2D/3D gecis, WASD pan) */
    if (in_vp) {
        if (IsKeyPressed(KEY_R)) at_reset_camera();
        float pan_spd = g_t_dist * 0.55f * dt;
        float sy = sinf(g_cam_yaw), cy = cosf(g_cam_yaw);
        if (IsKeyDown(KEY_W) || IsKeyDown(KEY_UP)) {
            g_t_target.x -= sy * pan_spd;
            g_t_target.z -= cy * pan_spd;
        }
        if (IsKeyDown(KEY_S) || IsKeyDown(KEY_DOWN)) {
            g_t_target.x += sy * pan_spd;
            g_t_target.z += cy * pan_spd;
        }
        if (IsKeyDown(KEY_A) || IsKeyDown(KEY_LEFT)) {
            g_t_target.x -= cy * pan_spd;
            g_t_target.z += sy * pan_spd;
        }
        if (IsKeyDown(KEY_D) || IsKeyDown(KEY_RIGHT)) {
            g_t_target.x += cy * pan_spd;
            g_t_target.z -= sy * pan_spd;
        }

        /* Tekerlek zoom */
        float wheel = GetMouseWheelMove();
        if (wheel != 0.0f) {
            g_t_dist *= (wheel > 0.0f) ? 0.88f : 1.13f;
            if (g_t_dist < 5.5f)  g_t_dist = 5.5f;
            if (g_t_dist > 38.0f) g_t_dist = 38.0f;
        }

        /* Surukleme baslangici */
        if (IsMouseButtonPressed(MOUSE_BUTTON_LEFT)) {
            g_vp_drag_mode = g_at_top_down ? 2 : 1;
            g_vp_down_pos = mp;
            g_vp_dragged = 0;
            ui_textsel_cancel_drag();
        } else if (IsMouseButtonPressed(MOUSE_BUTTON_RIGHT) ||
                   IsMouseButtonPressed(MOUSE_BUTTON_MIDDLE)) {
            g_vp_drag_mode = 2;
            g_vp_down_pos = mp;
            g_vp_dragged = 0;
        }
    }

    if (g_vp_drag_mode == 1) {
        if (IsMouseButtonDown(MOUSE_BUTTON_LEFT)) {
            ui_textsel_cancel_drag();
            Vector2 delta = GetMouseDelta();
            if (hypotf(mp.x - g_vp_down_pos.x, mp.y - g_vp_down_pos.y) >= 4.0f) {
                g_vp_dragged = 1;
                g_at_auto_orbit = 0;
            }
            if (g_vp_dragged) {
                g_t_yaw   -= delta.x * 0.0085f;
                g_t_pitch += delta.y * 0.0068f;
                if (g_t_pitch < 0.14f) g_t_pitch = 0.14f;
                if (g_t_pitch > 1.48f) g_t_pitch = 1.48f;
            }
        } else {
            g_vp_drag_mode = 0;
        }
    } else if (g_vp_drag_mode == 2) {
        int down = IsMouseButtonDown(MOUSE_BUTTON_RIGHT) ||
                   IsMouseButtonDown(MOUSE_BUTTON_MIDDLE) ||
                   (g_at_top_down && IsMouseButtonDown(MOUSE_BUTTON_LEFT));
        if (down) {
            ui_textsel_cancel_drag();
            Vector2 delta = GetMouseDelta();
            if (hypotf(mp.x - g_vp_down_pos.x, mp.y - g_vp_down_pos.y) >= 4.0f) {
                g_vp_dragged = 1;
            }
            if (g_vp_dragged) {
                float k = g_cam_dist * 0.0018f;
                float sy = sinf(g_cam_yaw), cy = cosf(g_cam_yaw);
                g_t_target.x -= (cy * delta.x + sy * delta.y) * k;
                g_t_target.z += (sy * delta.x - cy * delta.y) * k;
                if (g_t_target.x < -16.0f) g_t_target.x = -16.0f;
                if (g_t_target.x >  16.0f) g_t_target.x =  16.0f;
                if (g_t_target.z < -16.0f) g_t_target.z = -16.0f;
                if (g_t_target.z >  16.0f) g_t_target.z =  16.0f;
            }
        } else {
            g_vp_drag_mode = 0;
        }
    }

    if (g_at_auto_orbit && !g_at_top_down) {
        g_t_yaw += dt * 0.22f;
    }

    /* Yumusak kamera interpolasyonu */
    float damp = fminf(1.0f, dt * 10.0f);
    g_cam_yaw      += (g_t_yaw   - g_cam_yaw)   * damp;
    g_cam_pitch    += (g_t_pitch - g_cam_pitch) * damp;
    g_cam_dist     += (g_t_dist  - g_cam_dist)  * damp;
    g_cam_target.x += (g_t_target.x - g_cam_target.x) * damp;
    g_cam_target.y += (g_t_target.y - g_cam_target.y) * damp;
    g_cam_target.z += (g_t_target.z - g_cam_target.z) * damp;

    Camera3D cam = at_build_camera();

    /* 3D Ray Picking (hover + tikla sec + bos alana tikla kapat + cift tik odakla) */
    g_hover_idx = -1;
    if (in_vp && g_vp_drag_mode == 0) {
        Vector2 local_mp = {mp.x - vp.x, mp.y - vp.y};
        g_hover_idx = at_pick_node(&g_at_graph, cam, local_mp, (int)vp.width, (int)vp.height);
    }
    if (in_vp && IsMouseButtonReleased(MOUSE_BUTTON_LEFT) && !g_vp_dragged) {
        Vector2 local_mp = {mp.x - vp.x, mp.y - vp.y};
        int hit = at_pick_node(&g_at_graph, cam, local_mp, (int)vp.width, (int)vp.height);
        if (hit >= 0) {
            snprintf(g_sel_key, sizeof(g_sel_key), "%s", g_at_graph.nodes[hit].key);
            sel_idx = hit;
            g_insp_scroll = 0.0f;
            if (hit == g_vp_last_idx && (now - g_vp_last_click) < 0.36) {
                at_focus_node(&g_at_graph.nodes[hit]);
            }
            g_vp_last_idx = hit;
            g_vp_last_click = now;
        } else if (sel_idx >= 0) {
            /* Bos 3D alana tiklandi -> dugum panelini kapat, ozete don */
            g_sel_key[0] = '\0';
            sel_idx = -1;
            g_insp_scroll = 0.0f;
        }
    }

    /* 5. 3D Sahneyi tam fiziksel DPI cozunurlugunde RenderTexture'a ciz */
    int rt_pw = (int)(vp.width * g_ui_scale);
    int rt_ph = (int)(vp.height * g_ui_scale);
    at_ensure_rt(rt_pw, rt_ph);

    if (g_gpu.rt.id > 0) {
        if (g_gpu.sh_ok) {
            float vpos[3] = { cam.position.x, cam.position.y, cam.position.z };
            SetShaderValue(g_gpu.sh, g_gpu.loc_view, vpos, SHADER_UNIFORM_VEC3);
        }

        /* gui_app.c'nin 2D zoom kamerasindan gecici olarak cik */
        EndMode2D();
        BeginTextureMode(g_gpu.rt);
        ClearBackground((Color){10, 11, 14, 255});
        BeginMode3D(cam);

        int live_active = (g_capture_all || g_capture_active_ip[0] || g_scan.is_scanning);
        at_draw_floor((float)now, live_active);
        at_draw_edges_and_pulses(&g_at_graph, sel_idx, (float)now);
        for (int i = 0; i < g_at_graph.node_count; i++) {
            at_draw_node_3d(&g_at_graph.nodes[i], i == sel_idx, i == g_hover_idx, (float)now);
        }

        EndMode3D();
        EndTextureMode();

        /* Logical 2D kamerayi birebir geri yukle */
        Camera2D restore_cam = {0};
        restore_cam.zoom = g_ui_scale;
        BeginMode2D(restore_cam);

        /* RenderTexture (OpenGL Y-ters) goruntusunu viewport'a bas */
        Rectangle src_r = {0.0f, 0.0f, (float)g_gpu.rt.texture.width,
                           -(float)g_gpu.rt.texture.height};
        DrawTexturePro(g_gpu.rt.texture, src_r, vp, (Vector2){0, 0}, 0.0f, WHITE);
    } else {
        DrawRectangleRec(vp, (Color){10, 11, 14, 255});
    }
    DrawRectangleRoundedLinesEx(vp, 0.015f, 6, 1.0f, COLOR_BORDER);

    /* 6. 2D Projekte dugum etiketleri (net TTF) */
    at_draw_projected_labels(&g_at_graph, cam, vp, sel_idx);

    /* 7. Viewport ici sol-alt protokol lejantı + kullanim ipucu */
    {
        int lx = (int)vp.x + 10;
        int ly = (int)(vp.y + vp.height) - 24;
        DrawRectangleRounded((Rectangle){(float)lx - 4, (float)ly - 3, 300, 19},
                             0.3f, 4, (Color){12, 13, 17, 195});
        DrawRectangleRoundedLinesEx((Rectangle){(float)lx - 4, (float)ly - 3, 300, 19},
                                    0.3f, 4, 1.0f, ui_alpha(COLOR_BORDER, 110));
        draw_dot_label(lx + 2,   ly + 2, COLOR_SOFT_ORANGE, "TCP", 7, COLOR_TEXT_SEC);
        draw_dot_label(lx + 44,  ly + 2, COLOR_ACCENT2,     "UDP/MITM", 7, COLOR_TEXT_SEC);
        draw_dot_label(lx + 110, ly + 2, COLOR_GREEN,       "DNS/TLS/HTTP", 7, COLOR_TEXT_SEC);
        draw_dot_label(lx + 194, ly + 2, COLOR_YELLOW,      "ARP", 7, COLOR_TEXT_SEC);
        draw_dot_label(lx + 236, ly + 2, COLOR_RED,         "TEHDİT", 7, COLOR_TEXT_SEC);

        const char *hint = g_at_top_down
            ? "Sol: Kaydır · Tekerlek: Yakınlaş · Tıkla: İncele · R: Merkezle"
            : "Sol: Döndür · Sağ: Kaydır · Tekerlek: Yakınlaş · Tıkla: İncele · Çift Tık: Odakla";
        int hw = ui_text_w(hint, 7);
        if (vp.width > 330 + hw) {
            DrawTextC(hint, (int)(vp.x + vp.width) - hw - 10, ly + 2, 7,
                      ui_alpha(COLOR_TEXT_DIM, 180));
        }
    }

    /* 8. Sag 360 Derece Dugum Denetcisi Paneli */
    DrawRoundedPanel(insp, COLOR_PANEL, COLOR_BORDER);
    if (sel_idx >= 0) {
        if (at_draw_inspector_node((int)insp.x, (int)insp.y, (int)insp.width,
                                   (int)insp.height, &g_at_graph.nodes[sel_idx])) {
            /* Ayni karede ozet panelini ciz (tek karelik bosluk olmasin) */
            DrawRoundedPanel(insp, COLOR_PANEL, COLOR_BORDER);
            at_draw_inspector_overview((int)insp.x, (int)insp.y, (int)insp.width,
                                       (int)insp.height, &g_at_graph);
        }
    } else {
        at_draw_inspector_overview((int)insp.x, (int)insp.y, (int)insp.width,
                                   (int)insp.height, &g_at_graph);
    }
}
