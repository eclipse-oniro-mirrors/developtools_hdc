# daemon_lite standalone build (development / syntax verification on Linux).
# Product builds use BUILD.gn; this file mirrors src/daemon/CMakeLists.txt.
#
# Usage:
#   cmake -B build -DHDC_LITE_LIBSEC=/path/to/libsec_static.a ..
#   Options: HDC_LITE_OS=small (default small, selects adapter sources;
#            the mini (LiteOS) adapter was removed)
#            HDC_LITE_TCP=OFF (default), HDC_LITE_UART=OFF (default),
#            HDC_LITE_ENCRYPT_TCP=ON (effective only when TCP on)
cmake_minimum_required(VERSION 3.4)
project(hdcd_lite)

# gnu17: utils_lite/log.h relies on the __FILE_NAME__ builtin, which the
# strict c++17 mode of the host gcc does not expose
set(CMAKE_CXX_STANDARD gnu17)
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -ggdb -Wall -Wno-c++11-narrowing")

set(HDC_LITE_OS "small" CACHE STRING "OS adapter selection: small (Linux) only")
option(HDC_LITE_TCP "Enable TCP transport channel" OFF)
option(HDC_LITE_UART "Enable UART transport channel" OFF)
set(HDC_LITE_UART_NODE "/dev/ttyAMA1" CACHE STRING "UART device node (hispark_taurus: ttyAMA1)")
set(HDC_LITE_UART_BAUDRATE "115200" CACHE STRING "UART baud rate (host side must match; aligned with hdc_lite.gni product default)")
option(HDC_LITE_ENCRYPT_TCP "Enable TLS over TCP" ON)
# Crypto/TLS backend (mirror hdc_lite.gni hdc_lite_crypto_backend). "mbedtls"
# builds fully standalone (third_party/mbedtls sources compiled below);
# "openhitls" needs the GN product build (the small noasm static set lives in
# third_party/openhitls/BUILD.gn and has no standalone CMake equivalent).
set(HDC_LITE_CRYPTO_BACKEND "mbedtls" CACHE STRING "Crypto backend: mbedtls | openhitls")

if(NOT HDC_LITE_OS STREQUAL "small")
    message(FATAL_ERROR "HDC_LITE_OS must be small (the mini (LiteOS) adapter was removed)")
endif()
if(NOT HDC_LITE_CRYPTO_BACKEND STREQUAL "mbedtls" AND NOT HDC_LITE_CRYPTO_BACKEND STREQUAL "openhitls")
    message(FATAL_ERROR "HDC_LITE_CRYPTO_BACKEND must be mbedtls or openhitls")
endif()
if(HDC_LITE_CRYPTO_BACKEND STREQUAL "openhitls")
    message(FATAL_ERROR
        "openhitls backend has no standalone CMake wiring; build via the GN product graph "
        "(gn arg hdc_lite_crypto_backend=\"openhitls\")")
endif()
add_definitions(-DHDC_SUPPORT_MBEDTLS)
string(TOUPPER ${HDC_LITE_OS} HDC_LITE_OS_UPPER)
add_definitions(-DUSE_CONFIG_UV_THREADS -DSIZE_THREAD_POOL=2 -DHARMONY_PROJECT -DHDC_NO_ACCOUNT
                -DMEMORY_POOL_ENABLE -DTEST_HASH -DHDC_MSG_HASH="TEST"
                -DHDC_LITE_OS_${HDC_LITE_OS_UPPER})

if(HDC_LITE_TCP)
    add_definitions(-DHDC_SUPPORT_TCP)
    if(HDC_LITE_ENCRYPT_TCP)
        add_definitions(-DHDC_SUPPORT_ENCRYPT_TCP)
        # marker the mbedtls component exports in its public_configs when
        # mbedtls_enable_ssl_srv=true; utils_lite/hdc_ssl.h checks it to keep
        # the product switch visible outside the component build
        add_definitions(-DMBEDTLS_SSL_SRV_BUILT)
        # layout-critical: the component also exports these via public_configs.
        # MBEDTLS_SSL_SRV_C/CLI_C gate struct fields (ssl_config psk slots);
        # if the business code compiles without them its mbedtls_ssl_config
        # layout differs from the library's and conf_psk writes out of bounds
        # (observed as ssl.state corruption). Keep in sync with the mbedtls
        # component build flags.
        add_definitions(-DMBEDTLS_SSL_SRV_C -DMBEDTLS_SSL_CLI_C
            -DMBEDTLS_KEY_EXCHANGE_PSK_ENABLED)
    endif()
endif()
if(HDC_LITE_UART)
    add_definitions(-DHDC_SUPPORT_UART
        -DHDC_LITE_UART_NODE="${HDC_LITE_UART_NODE}"
        -DHDC_LITE_UART_BAUDRATE=${HDC_LITE_UART_BAUDRATE})
endif()

include_directories(. utils_lite adapter/include adapter/${HDC_LITE_OS})
# libsec headers (GN gets them from bounds_checking_function:libsec_shared external_deps)
set(HDC_LITE_SEC_INCLUDE "${CMAKE_CURRENT_SOURCE_DIR}/../../../../third_party/bounds_checking_function/include"
    CACHE PATH "bounds_checking_function include (securec.h)")
if(EXISTS "${HDC_LITE_SEC_INCLUDE}/securec.h")
    include_directories("${HDC_LITE_SEC_INCLUDE}")
endif()

file(GLOB DAEMON_LITE_SRCS *.cpp)
file(GLOB UTILS_LITE_SRCS utils_lite/*.cpp)
file(GLOB ADAPTER_SRCS adapter/${HDC_LITE_OS}/*.cpp)
set(ALL_SRCS ${DAEMON_LITE_SRCS} ${UTILS_LITE_SRCS} ${ADAPTER_SRCS})

# feature-off modules are excluded from the build (per-backend impl pairs are
# NOT globbed — utils_lite/*.cpp would pick up both auth/hdc_ssl backends and
# collide on duplicate symbols)
list(REMOVE_ITEM ALL_SRCS
    ${CMAKE_CURRENT_SOURCE_DIR}/utils_lite/auth_openhitls.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/utils_lite/auth_mbedtls.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/utils_lite/hdc_ssl_openhitls.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/utils_lite/hdc_ssl_mbedtls.cpp)
list(APPEND ALL_SRCS
    ${CMAKE_CURRENT_SOURCE_DIR}/utils_lite/auth_${HDC_LITE_CRYPTO_BACKEND}.cpp)
if(HDC_LITE_TCP AND HDC_LITE_ENCRYPT_TCP)
    list(APPEND ALL_SRCS
        ${CMAKE_CURRENT_SOURCE_DIR}/utils_lite/hdc_ssl_${HDC_LITE_CRYPTO_BACKEND}.cpp)
else()
    list(REMOVE_ITEM ALL_SRCS
        ${CMAKE_CURRENT_SOURCE_DIR}/daemon_ssl.cpp)
endif()
if(NOT HDC_LITE_TCP)
    list(REMOVE_ITEM ALL_SRCS
        ${CMAKE_CURRENT_SOURCE_DIR}/daemon_tcp.cpp
        ${CMAKE_CURRENT_SOURCE_DIR}/utils_lite/tcp.cpp)
endif()
if(NOT HDC_LITE_UART)
    list(REMOVE_ITEM ALL_SRCS
        ${CMAKE_CURRENT_SOURCE_DIR}/adapter/${HDC_LITE_OS}/hdc_uart_${HDC_LITE_OS}.cpp)
endif()
# c_utils removed (round 8): the Linux uart adapter reads the console node with
# std::ifstream + Base::Trim, no third-party base library on any build path.

# libuv fully removed: event/io via utils_lite/posix_io (LIBUV_POSIX_REPLACEMENT.md)
# OpenSSL fully removed: crypto/TLS on third_party/mbedtls (MBEDTLS_MIGRATION.md)
set(MBEDTLS_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../../../third_party/mbedtls" CACHE PATH "third_party/mbedtls source tree")
if(EXISTS "${MBEDTLS_ROOT}/include/mbedtls/ssl.h")
    # Build mbedtls from source with the same source set and feature defines the
    # product component uses (mbedtls.gni LIBRARYFILES + mbedtls_enable_ssl_srv
    # defines). The OHOS tree has no standalone-usable CMake (framework submodule
    # absent), so the sources are compiled here.
    file(GLOB MBEDTLS_SRCS "${MBEDTLS_ROOT}/library/*.c")
    # files the product library (mbedtls.gni LIBRARYFILES) does not build;
    # debug.c + ssl_debug_helpers_generated.c stay in the host build
    # (MBEDTLS_DEBUG_C below) for diagnostics
    list(REMOVE_ITEM MBEDTLS_SRCS
        "${MBEDTLS_ROOT}/library/bignum_mod.c"
        "${MBEDTLS_ROOT}/library/bignum_mod_raw.c"
        "${MBEDTLS_ROOT}/library/block_cipher.c"
        "${MBEDTLS_ROOT}/library/ecp_curves_new.c"
        "${MBEDTLS_ROOT}/library/lmots.c"
        "${MBEDTLS_ROOT}/library/lms.c"
        "${MBEDTLS_ROOT}/library/pkcs7.c"
        "${MBEDTLS_ROOT}/library/psa_crypto_ffdh.c"
        "${MBEDTLS_ROOT}/library/ssl_cache.c"
        "${MBEDTLS_ROOT}/library/ssl_cookie.c"
        "${MBEDTLS_ROOT}/library/ssl_ticket.c"
        "${MBEDTLS_ROOT}/library/x509_create.c"
        "${MBEDTLS_ROOT}/library/x509_csr.c"
        "${MBEDTLS_ROOT}/library/x509write.c"
        "${MBEDTLS_ROOT}/library/x509write_crt.c"
        "${MBEDTLS_ROOT}/library/x509write_csr.c")
    add_library(hdcd_lite_mbedtls STATIC ${MBEDTLS_SRCS})
    target_include_directories(hdcd_lite_mbedtls PUBLIC
        "${MBEDTLS_ROOT}/include" "${MBEDTLS_ROOT}/library")
    # business sources and tests must compile against THESE headers, not a
    # system mbedtls: ssl_context layout differs between majors and the link
    # below is directory-scoped, so propagate the include path explicitly
    include_directories("${MBEDTLS_ROOT}/include")
    # SRV_C/CLI_C/PSK defines live at directory level (layout-critical, see the
    # ENCRYPT_TCP block); DEBUG_C is library-internal + mirrored on the test target
    target_compile_definitions(hdcd_lite_mbedtls PRIVATE MBEDTLS_DEBUG_C)
    list(APPEND LITE_LIBS hdcd_lite_mbedtls)
else()
    # prebuilt fallback: mbedtls on the linker path
    list(APPEND LITE_LIBS mbedtls mbedx509 mbedcrypto)
endif()
list(APPEND LITE_LIBS lz4 pthread)
if(HDC_LITE_LIBSEC)
    list(APPEND LITE_LIBS ${HDC_LITE_LIBSEC})
endif()

link_libraries(${LITE_LIBS})
add_executable(hdcd_lite ${ALL_SRCS})

# ---- host-side unit tests (dev verification only) -------------------------------
# Product UT is test/unittest/daemon_lite/BUILD.gn (GN, os_level small); this target runs
# the same case files on a Linux host. HWTEST_F / testing::ext come from the OH
# googletest fork (gtest/hwext headers pulled in by gtest.h), so the fork is
# required — stock googletest will not compile these cases:
#   cmake -B build -DHDC_LITE_BUILD_TESTS=ON \
#     -DHDC_LITE_GOOGLETEST_ROOT=/path/to/third_party/googletest ..
option(HDC_LITE_BUILD_TESTS "Build host-side unit test target hdcd_lite_ut" OFF)
set(HDC_LITE_GOOGLETEST_ROOT "" CACHE PATH "googletest source tree (OH fork, holds googletest/ and googlemock/)")
if(HDC_LITE_BUILD_TESTS)
    if(NOT EXISTS "${HDC_LITE_GOOGLETEST_ROOT}/googletest/include/gtest/gtest.h")
        message(FATAL_ERROR
            "HDC_LITE_BUILD_TESTS=ON requires HDC_LITE_GOOGLETEST_ROOT pointing at the OH googletest fork")
    endif()
    set(GTEST_ROOT "${HDC_LITE_GOOGLETEST_ROOT}/googletest")
    set(GMOCK_ROOT "${HDC_LITE_GOOGLETEST_ROOT}/googlemock")

    # business sources under test: the full daemon link set including main.cpp —
    # UNIT_TEST (below) strips its int main() and exposes the startup helpers
    # (same pattern as the L2 hdc_daemon_unittest, test/BUILD.gn)
    set(UT_SRCS ${ALL_SRCS})
    # case list mirrors the GN target test/unittest/daemon_lite/BUILD.gn (source of truth):
    # reused L2 case files (zero-modify, Tier 2) + adapted copies under lite/
    set(LITE_UT_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../test/unittest")
    file(GLOB LITE_UT_ADAPTED CONFIGURE_DEPENDS "${LITE_UT_DIR}/lite/*.cpp")
    # task_ut.cpp excluded: its fixture calls uv_loop_init directly and needs an
    # adapted copy (test/unittest/daemon_lite/task_test.cpp, Tier 1)
    set(LITE_UT_REUSED
        "${LITE_UT_DIR}/common/circle_buffer_ut.cpp"
        "${LITE_UT_DIR}/common/tlv_ut.cpp"
        "${LITE_UT_DIR}/common/compress_ut.cpp"
        "${LITE_UT_DIR}/common/decompress_ut.cpp"
        "${LITE_UT_DIR}/common/entry_ut.cpp"
        "${LITE_UT_DIR}/common/header_test.cpp"
        "${LITE_UT_DIR}/common/heartbeat_ut.cpp"
        "${LITE_UT_DIR}/common/memory_pool_ut.cpp"
        "${LITE_UT_DIR}/common/usb_ut.cpp")

    add_executable(hdcd_lite_ut
        ${UT_SRCS} ${LITE_UT_REUSED} ${LITE_UT_ADAPTED}
        "${GTEST_ROOT}/src/gtest-all.cc"
        "${GTEST_ROOT}/src/gtest_main.cc"
        "${GMOCK_ROOT}/src/gmock-all.cc")
    target_include_directories(hdcd_lite_ut PRIVATE
        "${GTEST_ROOT}/include" "${GTEST_ROOT}"
        "${GMOCK_ROOT}/include" "${GMOCK_ROOT}"
        "${LITE_UT_DIR}/common/include" "${LITE_UT_DIR}/lite/include")
    # cases reach into private members, same as the L2 UT config (test/BUILD.gn);
    # UNIT_TEST: strip main.cpp's int main() + enable its test hooks (L2 parity)
    target_compile_options(hdcd_lite_ut PRIVATE -fno-access-control)
    target_compile_definitions(hdcd_lite_ut PRIVATE MBEDTLS_DEBUG_C HDC_UNIT_TEST UNIT_TEST)
endif()
