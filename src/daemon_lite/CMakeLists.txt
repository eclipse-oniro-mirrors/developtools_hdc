# daemon_lite standalone build (development / syntax verification on Linux).
# Product builds use BUILD.gn; this file mirrors src/daemon/CMakeLists.txt.
#
# Usage:
#   cmake -B build -DHDC_LITE_LIBSEC=/path/to/libsec_static.a ..
#   Options: HDC_LITE_OS=small|mini (default small, selects adapter sources)
#            HDC_LITE_TCP=OFF (default), HDC_LITE_UART=OFF (default),
#            HDC_LITE_ENCRYPT_TCP=ON (effective only when TCP on)
cmake_minimum_required(VERSION 3.4)
project(hdcd_lite)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -ggdb -Wall -Wno-c++11-narrowing")

set(HDC_LITE_OS "small" CACHE STRING "OS adapter selection: small (Linux) | mini (LiteOS)")
option(HDC_LITE_TCP "Enable TCP transport channel" OFF)
option(HDC_LITE_UART "Enable UART transport channel" OFF)
set(HDC_LITE_UART_NODE "/dev/ttyAMA1" CACHE STRING "UART device node (hispark_taurus: ttyAMA1)")
set(HDC_LITE_UART_BAUDRATE "1500000" CACHE STRING "UART baud rate (host side must match)")
option(HDC_LITE_ENCRYPT_TCP "Enable TLS over TCP" ON)

if(NOT HDC_LITE_OS STREQUAL "small" AND NOT HDC_LITE_OS STREQUAL "mini")
    message(FATAL_ERROR "HDC_LITE_OS must be small or mini")
endif()
string(TOUPPER ${HDC_LITE_OS} HDC_LITE_OS_UPPER)
add_definitions(-DUSE_CONFIG_UV_THREADS -DSIZE_THREAD_POOL=2 -DHARMONY_PROJECT -DHDC_NO_ACCOUNT
                -DMEMORY_POOL_ENABLE -DTEST_HASH -DHDC_MSG_HASH="TEST"
                -DHDC_LITE_OS_${HDC_LITE_OS_UPPER})

if(HDC_LITE_TCP)
    add_definitions(-DHDC_SUPPORT_TCP)
    if(HDC_LITE_ENCRYPT_TCP)
        add_definitions(-DHDC_SUPPORT_ENCRYPT_TCP)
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

# feature-off modules are excluded from the build
if(NOT HDC_LITE_TCP)
    list(REMOVE_ITEM ALL_SRCS
        ${CMAKE_CURRENT_SOURCE_DIR}/daemon_tcp.cpp
        ${CMAKE_CURRENT_SOURCE_DIR}/daemon_ssl.cpp
        ${CMAKE_CURRENT_SOURCE_DIR}/utils_lite/tcp.cpp
        ${CMAKE_CURRENT_SOURCE_DIR}/utils_lite/hdc_ssl.cpp)
endif()
if(NOT HDC_LITE_TCP OR NOT HDC_LITE_ENCRYPT_TCP)
    list(REMOVE_ITEM ALL_SRCS
        ${CMAKE_CURRENT_SOURCE_DIR}/daemon_ssl.cpp
        ${CMAKE_CURRENT_SOURCE_DIR}/utils_lite/hdc_ssl.cpp)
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
    # files the product library (mbedtls.gni LIBRARYFILES) does not build
    list(REMOVE_ITEM MBEDTLS_SRCS
        "${MBEDTLS_ROOT}/library/bignum_mod.c"
        "${MBEDTLS_ROOT}/library/bignum_mod_raw.c"
        "${MBEDTLS_ROOT}/library/block_cipher.c"
        "${MBEDTLS_ROOT}/library/debug.c"
        "${MBEDTLS_ROOT}/library/ecp_curves_new.c"
        "${MBEDTLS_ROOT}/library/lmots.c"
        "${MBEDTLS_ROOT}/library/lms.c"
        "${MBEDTLS_ROOT}/library/pkcs7.c"
        "${MBEDTLS_ROOT}/library/psa_crypto_ffdh.c"
        "${MBEDTLS_ROOT}/library/ssl_cache.c"
        "${MBEDTLS_ROOT}/library/ssl_cookie.c"
        "${MBEDTLS_ROOT}/library/ssl_debug_helpers_generated.c"
        "${MBEDTLS_ROOT}/library/ssl_ticket.c"
        "${MBEDTLS_ROOT}/library/x509_create.c"
        "${MBEDTLS_ROOT}/library/x509_csr.c"
        "${MBEDTLS_ROOT}/library/x509write.c"
        "${MBEDTLS_ROOT}/library/x509write_crt.c"
        "${MBEDTLS_ROOT}/library/x509write_csr.c")
    add_library(hdcd_lite_mbedtls STATIC ${MBEDTLS_SRCS})
    target_include_directories(hdcd_lite_mbedtls PUBLIC
        "${MBEDTLS_ROOT}/include" "${MBEDTLS_ROOT}/library")
    # mirror the product switch mbedtls_enable_ssl_srv=true: the mbedtls component
    # only builds MBEDTLS_SSL_SRV_C (+ TLS PSK) when that switch is on
    target_compile_definitions(hdcd_lite_mbedtls PRIVATE
        MBEDTLS_SSL_SRV_C MBEDTLS_KEY_EXCHANGE_PSK_ENABLED)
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
