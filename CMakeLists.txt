cmake_minimum_required(VERSION 3.16)
project(Ashwire C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Build tipi belirtilmediyse Release kullan
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

# Kaynak dosyalar
set(SENTINEL_SOURCES
    src/sentinel/sentinel_net.c
    src/sentinel/sentinel_discovery.c
    src/sentinel/sentinel_vuln.c
    src/sentinel/sentinel_access.c
    src/sentinel/sentinel_video.c
    src/sentinel/sentinel_core.c
    src/sentinel/sentinel_proto.c
    src/sentinel/sentinel_exploit.c
    src/sentinel/sentinel_fuzz.c
    src/sentinel/sentinel_fw.c
)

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
    src/gui/gui_sentinel.c
    src/gui/gui_arbiter.c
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

    # sonar
    src/sonar/sonar.c
    src/sonar/service_probe.c
    src/sonar/cve_db.c

    # sentinel
    ${SENTINEL_SOURCES}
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
    ${CMAKE_CURRENT_SOURCE_DIR}/include/sentinel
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

# OpenSSL (QUIC Initial SNI + kamera TLS + sentinel_net MD5/SHA1). Zorunlu:
# sentinel_net.c kriptografisi artik OpenSSL EVP kullanir.
find_package(OpenSSL)
if(NOT OpenSSL_FOUND)
    message(FATAL_ERROR
        "OpenSSL bulunamadi (libssl-dev).\n"
        "  sentinel_net.c artik MD5/SHA1 icin OpenSSL EVP kullaniyor,\n"
        "  bu yuzden opsiyonel degil, zorunlu bagimlilik.\n"
        "  Debian/Kali: sudo apt install libssl-dev")
endif()
target_compile_definitions(ashwire PRIVATE HAVE_OPENSSL)
target_link_libraries(ashwire PRIVATE OpenSSL::SSL OpenSSL::Crypto)
message(STATUS "OpenSSL bulundu: QUIC SNI + kamera TLS sondasi + sentinel_net kriptografisi aktif")

# libcrypt / libxcrypt. sentinel_fw.c crypt(3) ve crypt.h kullanir;
# modern glibc crypt() saglamaz, bu yuzden eksikse link kirilir.
find_path(CRYPT_INCLUDE_DIR crypt.h)
find_library(CRYPT_LIB crypt)
if(NOT CRYPT_INCLUDE_DIR OR NOT CRYPT_LIB)
    message(FATAL_ERROR
        "libcrypt bulunamadi (crypt.h + liblibcrypt).\n"
        "  Debian/Kali: sudo apt install libcrypt-dev")
endif()
target_include_directories(ashwire PRIVATE ${CRYPT_INCLUDE_DIR})
target_link_libraries(ashwire PRIVATE ${CRYPT_LIB})
message(STATUS "libcrypt bulundu: ${CRYPT_LIB}")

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
find_program(FFMPEG_BIN ffmpeg)
if(FFMPEG_BIN)
    message(STATUS "ffmpeg bulundu: ${FFMPEG_BIN} (canli izleme / kayit / snapshot)")
else()
    message(STATUS "ffmpeg yok: derleme surer; canli kamera goruntusu acilamaz")
endif()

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

# --- Opsiyonel: SENTINEL birim testleri ---
# Varsayilan KAPALI; -DASHWIRE_BUILD_SENTINEL_TESTS=ON ile derlenir.
option(ASHWIRE_BUILD_SENTINEL_TESTS "SENTINEL birim test hedefini derle" OFF)
if(ASHWIRE_BUILD_SENTINEL_TESTS)
    add_executable(sentinel_tests
        src/sentinel/sentinel_test.c
        ${SENTINEL_SOURCES}
        src/core/platform.c
        src/core/utils.c)
    target_include_directories(sentinel_tests PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/include/core
        ${CMAKE_CURRENT_SOURCE_DIR}/include/network
        ${CMAKE_CURRENT_SOURCE_DIR}/include/sonar
        ${CMAKE_CURRENT_SOURCE_DIR}/include/sentinel
        ${CMAKE_CURRENT_SOURCE_DIR}/lib
    )
    target_compile_definitions(sentinel_tests PRIVATE _GNU_SOURCE HAVE_OPENSSL)
    target_compile_options(sentinel_tests PRIVATE
        -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers)
    target_link_libraries(sentinel_tests PRIVATE
        PkgConfig::RAYLIB PkgConfig::GLFW3 PkgConfig::PCAP
        OpenSSL::SSL OpenSSL::Crypto ${CRYPT_LIB} Threads::Threads OpenGL::GL m dl)
    if(X11_FOUND)
        target_link_libraries(sentinel_tests PRIVATE ${X11_LIBRARIES})
    endif()
    message(STATUS "SENTINEL birim test hedefi acik: sentinel_tests")
endif()

message(STATUS "Platform: ${CMAKE_SYSTEM_NAME}")
message(STATUS "Derleyici: ${CMAKE_C_COMPILER}")

