cmake_minimum_required(VERSION 3.16)
project(Ashwire C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Build tipi belirtilmediyse Release kullan
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

# Kaynak dosyalar
set(SOURCES
    # kok
    src/main.c

    # gui (Ashwire arayuz modulleri; sira bagimsizdir)
    src/gui/gui_app.c
    src/gui/gui_atlas.c
    src/gui/gui_warden.c
    src/gui/gui_dashboard.c
    src/gui/gui_siphon.c
    src/gui/gui_sonar.c
    src/gui/gui_scope.c
    src/gui/gui_arbiter.c
    src/gui/gui_aegis.c
    src/gui/gui_dossier.c
    src/gui/gui_widgets.c

    # core
    src/core/platform.c
    src/core/utils.c

    # network
    src/network/arp_scanner.c
    src/network/arp_block.c
    src/network/siphon.c
    src/network/filter_engine.c
    src/network/quic_sni.c
    src/network/warden.c
    src/network/raw_inject.c
    src/network/arbiter.c
    src/network/arbiter_ratelimit.c
    src/network/atlas.c
    src/network/aegis.c
    src/network/dossier.c

    # sonar
    src/sonar/sonar.c
    src/sonar/service_probe.c
    src/sonar/cve_db.c
)

# Hedef
add_executable(ashwire ${SOURCES})

# Header dizinleri (yalnizca bu hedef icin)
# Not: #include "x.h" satirlari degismeden derlensin diye her alt klasor
# ayri ayri aranir; header adlari tum agacta benzersizdir.
target_include_directories(ashwire PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/include/core
    ${CMAKE_CURRENT_SOURCE_DIR}/include/network
    ${CMAKE_CURRENT_SOURCE_DIR}/include/sonar
    ${CMAKE_CURRENT_SOURCE_DIR}/lib
    ${CMAKE_CURRENT_SOURCE_DIR}/src/gui
)

# GNU uzantilari (raw soket, getifaddrs vb.)
target_compile_definitions(ashwire PRIVATE _GNU_SOURCE)

# Derleme bayraklari
target_compile_options(ashwire PRIVATE
    -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers
)

# --- Derleme bagimliliklari ---
find_package(PkgConfig REQUIRED)

# raylib (pkg-config). Paylasilan kutuphane libglfw3'e NEEDED ile baglidir;
# statik raylib ise glfw3'u dogrudan bu hedefe ister (raylib.pc Requires.private).
pkg_check_modules(RAYLIB REQUIRED IMPORTED_TARGET raylib)
target_link_libraries(ashwire PRIVATE PkgConfig::RAYLIB)

pkg_check_modules(GLFW3 REQUIRED IMPORTED_TARGET glfw3)
target_link_libraries(ashwire PRIVATE PkgConfig::GLFW3)
message(STATUS "GLFW bulundu: ${GLFW3_VERSION} (raylib pencere arka ucu)")

# libpcap
pkg_check_modules(PCAP REQUIRED IMPORTED_TARGET libpcap)
target_link_libraries(ashwire PRIVATE PkgConfig::PCAP)

# OpenSSL (QUIC Initial SNI cikarimi — opsiyonel; libcrypto varsa aktif)
find_package(OpenSSL)
if(OpenSSL_FOUND)
    target_compile_definitions(ashwire PRIVATE HAVE_OPENSSL)
    target_link_libraries(ashwire PRIVATE OpenSSL::Crypto)
    message(STATUS "OpenSSL bulundu: QUIC SNI cikarimi aktif")
else()
    message(STATUS "OpenSSL yok: derleme surer; QUIC SNI cikarimi devre disi")
endif()

# Threads (pthread) — build-essential icindeki libc ile gelir
find_package(Threads REQUIRED)
target_link_libraries(ashwire PRIVATE Threads::Threads)

# OpenGL (raylib icin zorunlu; libgl1-mesa-dev / libgl-dev)
find_package(OpenGL REQUIRED)
target_link_libraries(ashwire PRIVATE OpenGL::GL)

# X11 (raylib veya glfw statik derlendiyse semboller burada cozulur)
find_package(X11)
if(X11_FOUND)
    target_link_libraries(ashwire PRIVATE ${X11_LIBRARIES})
    message(STATUS "X11 bulundu: statik raylib/glfw baglantisi icin eklendi")
else()
    message(STATUS "X11 basliklari yok: paylasilan raylib/glfw ile derleme surer")
endif()

# m (math) ve dl (dynamic loading)
target_link_libraries(ashwire PRIVATE m dl)

# --- Calisma zamani araclari (derlemeyi durdurmaz) ---
find_program(IPTABLES_BIN iptables)
if(IPTABLES_BIN)
    message(STATUS "iptables bulundu: ${IPTABLES_BIN} (Arbiter ASHWIRE_SB zinciri)")
else()
    message(STATUS "iptables yok: DNS/RST bloklama calisir; cekirdek DROP katmani devre disi")
endif()

find_program(IP_BIN ip)
if(IP_BIN)
    message(STATUS "ip bulundu: ${IP_BIN} (ip route / ip neigh)")
else()
    message(STATUS "ip yok: varsayilan rota ve komsu tablosu cozumlenemeyebilir (iproute2)")
endif()

message(STATUS "Platform: ${CMAKE_SYSTEM_NAME}")
message(STATUS "Derleyici: ${CMAKE_C_COMPILER}")

