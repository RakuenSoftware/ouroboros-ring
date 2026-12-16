cmake_minimum_required(VERSION 3.16)
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/../VERSION" OUROBOROS_RING_VERSION LIMIT_COUNT 1)
project(ouroboros_ring VERSION ${OUROBOROS_RING_VERSION} LANGUAGES C)

# The C reference implementation of ouroboros:
#
#   ouroboros-ring         Linux shared-memory ring host + client + module runtime
#   ouroboros-ring-client  What an external module process links: attach, wire,
#                          region, ring and the module protocol.
#   ouroboros-codec        Portable strict/compat Base64 codec (Linux, macOS, Windows)
#   ouroboros-connection   Portable TCP/DNS, deadlines/cancel, HTTP/1, Bearer auth
#                          and native TLS/mTLS (OpenSSL, Secure Transport, Schannel)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
include(CTest)

if(UNIX AND NOT APPLE)
    set(OURO_DEFAULT_BUILD_RING ON)
    set(OURO_DEFAULT_BUILD_AUDIT ON)
else()
    set(OURO_DEFAULT_BUILD_RING OFF)
    set(OURO_DEFAULT_BUILD_AUDIT OFF)
endif()
set(OURO_DEFAULT_BUILD_PLATFORM ON)

option(OURO_BUILD_RING "Build the Linux shared-memory ring host and client" ${OURO_DEFAULT_BUILD_RING})
option(OURO_BUILD_CODEC "Build the portable codec library" ON)
option(OURO_BUILD_CONNECTION "Build the portable connection and native TLS library" ON)
option(OURO_BUILD_PLATFORM "Build the portable OS/platform library" ${OURO_DEFAULT_BUILD_PLATFORM})
option(OURO_BUILD_AUDIT "Build the Linux SQLite WORM audit store and hash-chain library" ${OURO_DEFAULT_BUILD_AUDIT})
option(OURO_WITH_OPENSSL "Build the OpenSSL connection backend on Linux/POSIX" ON)
option(OURO_WITH_NATIVE_TLS "Build the platform native TLS client API" ON)
option(OURO_WITH_ZLIB "Enable zlib-backed gzip helpers in ouroboros-codec when zlib is available" ON)
option(OURO_WITH_PAM "Enable Linux PAM credential verification in ouroboros-platform" OFF)
option(OURO_WITH_LIBSECRET "Enable Linux libsecret keyring backend in ouroboros-platform" OFF)
option(OURO_WITH_PKCS11 "Enable PKCS#11 HSM key-custody backend in ouroboros-platform" OFF)
option(OURO_WITH_TPM2 "Enable Linux TPM 2.0 ESAPI key-custody backend in ouroboros-platform" OFF)

if(OURO_BUILD_RING AND (NOT UNIX OR APPLE))
    message(FATAL_ERROR "The ouroboros ring C implementation is POSIX shared memory with Linux "
                        "memfd/SCM_RIGHTS admission; this platform is not supported")
endif()

if(MSVC)
    set(OURO_WARNINGS /W3)
    set(OURO_TEST_FLAGS /UNDEBUG)
else()
    set(OURO_WARNINGS -Wall -Wextra -Werror -Wformat=2 -Wno-unused-parameter)
    # Tests and conformance harnesses check with assert(), so they keep it in every
    # build type. A Release configuration defines NDEBUG, which would compile every
    # check out: the suite would still build, run and pass while testing nothing.
    set(OURO_TEST_FLAGS -UNDEBUG)
endif()

# GCC 15.2's IPA bit-CP pass can prove a live int parameter constant zero
# (observed in a consumer built -Os -flto: a count > 0 arrived as 0). The ring's
# own build turns the pass off for GCC so no consumer has to know to; clang has
# no such pass.
if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
    add_compile_options(-fno-ipa-bit-cp)
endif()

option(BUILD_SHARED_LIBS "Build shared libraries instead of static archives" OFF)
if(BUILD_SHARED_LIBS)
    set(CMAKE_WINDOWS_EXPORT_ALL_SYMBOLS ON)
endif()

configure_file(cmake/version.h.in
    ${CMAKE_CURRENT_BINARY_DIR}/generated/include/ouroboros/version.h @ONLY)

set(OURO_EXPORT_TARGETS "")
set(OURO_PC_FILES "")
set(OURO_CONFIG_NEEDS_THREADS OFF)
set(OURO_CONFIG_NEEDS_ZLIB OFF)
set(OURO_CONFIG_NEEDS_OPENSSL OFF)
set(OURO_CONFIG_NEEDS_SQLITE3 OFF)
set(OURO_CONFIG_NEEDS_LIBSECRET OFF)
set(OURO_CONFIG_NEEDS_TPM2 OFF)
set(OURO_CONNECTION_PC_LIBS "")
set(OURO_CODEC_PC_LIBS "")
set(OURO_PLATFORM_PC_LIBS "")
set(OURO_AUDIT_PC_LIBS "")

# --- Ring (Linux) -------------------------------------------------------------
if(OURO_BUILD_RING)
    find_package(Threads REQUIRED)
    set(OURO_CONFIG_NEEDS_THREADS ON)

    set(OURO_CLIENT_SOURCES
        src/attach.c
        src/client.c
        src/endpoint.c
        src/module_client.c
        src/module_protocol.c
        src/module_runtime.c
        src/region.c
        src/ring.c
        src/telemetry.c
        src/telemetry_otlp.c
        src/wire.c)
    set(OURO_HOST_SOURCES
        src/arena.c
        src/capture.c
        src/host.c
        src/local_attach.c
        src/region_host.c
        src/route.c
        src/runtime.c
        src/telemetry_host.c)

    foreach(lib ouroboros-ring-client ouroboros-ring)
        if(lib STREQUAL "ouroboros-ring")
            add_library(${lib} ${OURO_CLIENT_SOURCES} ${OURO_HOST_SOURCES})
        else()
            add_library(${lib} ${OURO_CLIENT_SOURCES})
        endif()
        target_compile_features(${lib} PUBLIC c_std_11)
        set_target_properties(${lib} PROPERTIES
            POSITION_INDEPENDENT_CODE ON
            VERSION ${PROJECT_VERSION}
            SOVERSION ${PROJECT_VERSION_MAJOR})
        target_compile_options(${lib} PRIVATE ${OURO_WARNINGS})
        target_include_directories(${lib}
            PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
                   $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/generated/include>
                   $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
            PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
        target_link_libraries(${lib} PUBLIC Threads::Threads)
    endforeach()

    list(APPEND OURO_EXPORT_TARGETS ouroboros-ring ouroboros-ring-client)
    list(APPEND OURO_PC_FILES ouroboros-ring ouroboros-ring-client)
endif()

# --- Codec (portable) ---------------------------------------------------------
if(OURO_BUILD_CODEC)
    add_library(ouroboros-codec
        src/codec/base64.c
        src/codec/diff.c
        src/codec/dstr.c
        src/codec/fnv.c
        src/codec/gzip.c
        src/codec/merkle.c
        src/codec/opt.c
        src/codec/pkce.c
        src/codec/schedule.c
        src/codec/semver.c
        src/codec/sha256.c
        src/codec/shlex.c
        src/codec/sse.c
        src/codec/text.c
        src/codec/time.c
        src/codec/url.c)
    set_target_properties(ouroboros-codec PROPERTIES POSITION_INDEPENDENT_CODE ON)
    target_compile_features(ouroboros-codec PUBLIC c_std_11)
    target_compile_options(ouroboros-codec PRIVATE ${OURO_WARNINGS})
    target_include_directories(ouroboros-codec
        PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
               $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
    if(OURO_WITH_ZLIB)
        find_package(ZLIB QUIET)
        if(ZLIB_FOUND)
            set(OURO_CONFIG_NEEDS_ZLIB ON)
            target_compile_definitions(ouroboros-codec PRIVATE OURO_WITH_ZLIB=1)
            target_link_libraries(ouroboros-codec PUBLIC ZLIB::ZLIB)
            set(OURO_CODEC_PC_LIBS "-lz")
        endif()
    endif()
    list(APPEND OURO_EXPORT_TARGETS ouroboros-codec)
    list(APPEND OURO_PC_FILES ouroboros-codec)
endif()

# --- Connection (portable) ----------------------------------------------------
if(OURO_BUILD_CONNECTION)
    if(UNIX AND NOT APPLE AND OURO_WITH_NATIVE_TLS AND NOT OURO_WITH_OPENSSL)
        message(FATAL_ERROR "Native TLS on this platform requires OURO_WITH_OPENSSL")
    endif()

    add_library(ouroboros-connection
        src/connection/auth.c
        src/connection/control.c
        src/connection/endpoint.c
        src/connection/http1.c
        src/connection/http1_server.c
        src/connection/proxy.c
        src/connection/retry.c
        src/connection/socket.c)
    set_target_properties(ouroboros-connection PROPERTIES POSITION_INDEPENDENT_CODE ON)
    target_compile_features(ouroboros-connection PUBLIC c_std_11)
    target_compile_options(ouroboros-connection PRIVATE ${OURO_WARNINGS})
    target_include_directories(ouroboros-connection
        PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
               $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
        PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/connection)

    if(OURO_WITH_NATIVE_TLS)
        target_sources(ouroboros-connection PRIVATE
            src/connection/native_tls_identity.c
            src/connection/native_tls_path.c)
    endif()

    if(WIN32)
        target_compile_definitions(ouroboros-connection PRIVATE _WIN32_WINNT=0x0A00)
        target_link_libraries(ouroboros-connection PUBLIC ws2_32)
        set(OURO_CONNECTION_PC_LIBS "-lws2_32")
        if(OURO_WITH_NATIVE_TLS)
            target_sources(ouroboros-connection PRIVATE src/connection/native_tls_schannel.c)
            target_link_libraries(ouroboros-connection PUBLIC secur32 crypt32 ncrypt)
            set(OURO_CONNECTION_PC_LIBS "-lws2_32 -lsecur32 -lcrypt32 -lncrypt")
        endif()
    elseif(APPLE)
        find_package(Threads REQUIRED)
        set(OURO_CONFIG_NEEDS_THREADS ON)
        target_sources(ouroboros-connection PRIVATE
            src/connection/breaker.c
            src/connection/egress_guard.c
            src/connection/http_resolver.c
            src/connection/login_throttle.c
            src/connection/otel.c
            src/connection/tcp_listener.c)
        target_link_libraries(ouroboros-connection PUBLIC Threads::Threads)
        if(OURO_WITH_NATIVE_TLS)
            target_sources(ouroboros-connection PRIVATE src/connection/native_tls_securetransport.c)
            set_source_files_properties(src/connection/native_tls_securetransport.c
                PROPERTIES COMPILE_OPTIONS "-Wno-deprecated-declarations")
            find_library(SECURITY_FRAMEWORK Security REQUIRED)
            find_library(COREFOUNDATION_FRAMEWORK CoreFoundation REQUIRED)
            target_link_libraries(ouroboros-connection PUBLIC
                ${SECURITY_FRAMEWORK} ${COREFOUNDATION_FRAMEWORK})
            set(OURO_CONNECTION_PC_LIBS "-lpthread -framework Security -framework CoreFoundation")
        else()
            set(OURO_CONNECTION_PC_LIBS "-lpthread")
        endif()
    else()
        find_package(Threads REQUIRED)
        set(OURO_CONFIG_NEEDS_THREADS ON)
        target_compile_definitions(ouroboros-connection PRIVATE _GNU_SOURCE)
        target_sources(ouroboros-connection PRIVATE
            src/connection/breaker.c
            src/connection/egress_guard.c
            src/connection/http_resolver.c
            src/connection/login_throttle.c
            src/connection/otel.c
            src/connection/tcp_listener.c)
        target_link_libraries(ouroboros-connection PUBLIC Threads::Threads)
        if(OURO_WITH_OPENSSL)
            find_package(OpenSSL REQUIRED)
            set(OURO_CONFIG_NEEDS_OPENSSL ON)
            target_sources(ouroboros-connection PRIVATE src/connection/tls_openssl.c
                                                       src/connection/conn_io.c
                                                       src/connection/envelope.c
                                                       src/connection/http_client.c
                                                       src/connection/http_client_parser.c
                                                       src/connection/jwt_rsa.c
                                                       src/connection/kek_cache.c
                                                       src/connection/mtls_client.c
                                                       src/connection/oidc_login.c
                                                       src/connection/pki.c
                                                       src/connection/pki_rsa.c
                                                       src/connection/server_tls.c
                                                       src/connection/witness_signer.c
                                                       src/connection/ws.c)
            set(OURO_HAVE_CONN_IO ON)
            set(OURO_HAVE_ENVELOPE ON)
            set(OURO_HAVE_SERVER_TLS ON)
            if(OURO_WITH_NATIVE_TLS)
                target_sources(ouroboros-connection PRIVATE src/connection/native_tls_openssl.c)
            endif()
            target_link_libraries(ouroboros-connection PUBLIC OpenSSL::SSL OpenSSL::Crypto)
            set(OURO_CONNECTION_PC_LIBS "-lssl -lcrypto -lpthread")
        else()
            set(OURO_CONNECTION_PC_LIBS "-lpthread")
        endif()
    endif()

    list(APPEND OURO_EXPORT_TARGETS ouroboros-connection)
    list(APPEND OURO_PC_FILES ouroboros-connection)
endif()

# --- Platform (portable + POSIX/Linux extensions) -----------------------------
if(OURO_BUILD_PLATFORM)
    set(OURO_PLATFORM_SOURCES
        src/platform/hook_token.c
        src/platform/path.c
        src/platform/random.c)
    if(WIN32)
        list(APPEND OURO_PLATFORM_SOURCES
            src/platform/ipc_win.c
            src/platform/process_win.c)
    elseif(UNIX)
        find_package(Threads REQUIRED)
        set(OURO_CONFIG_NEEDS_THREADS ON)
        list(APPEND OURO_PLATFORM_SOURCES
            src/platform/blob_store.c
            src/platform/forensics.c
            src/platform/ipc.c
            src/platform/log.c
            src/platform/pam.c
            src/platform/pkcs11.c
            src/platform/proc_mgr.c
            src/platform/process.c
            src/platform/pty.c
            src/platform/runtime_secret.c
            src/platform/secret_store.c
            src/platform/tcp_forwarder.c
            src/platform/thread_pool.c)
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            list(APPEND OURO_PLATFORM_SOURCES
                src/platform/event.c
                src/platform/sandbox.c)
            if(OURO_WITH_TPM2)
                list(APPEND OURO_PLATFORM_SOURCES src/platform/tpm2.c)
            else()
                list(APPEND OURO_PLATFORM_SOURCES src/platform/tpm2_stub.c)
            endif()
        endif()
    endif()
    add_library(ouroboros-platform ${OURO_PLATFORM_SOURCES})
    set_target_properties(ouroboros-platform PROPERTIES
        POSITION_INDEPENDENT_CODE ON
        VERSION ${PROJECT_VERSION}
        SOVERSION ${PROJECT_VERSION_MAJOR})
    target_compile_features(ouroboros-platform PUBLIC c_std_11)
    target_compile_options(ouroboros-platform PRIVATE ${OURO_WARNINGS})
    target_include_directories(ouroboros-platform
        PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
               $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/generated/include>
               $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
    if(WIN32)
        target_link_libraries(ouroboros-platform PUBLIC bcrypt advapi32)
        set(OURO_PLATFORM_PC_LIBS "-lbcrypt -ladvapi32")
    elseif(UNIX)
        target_link_libraries(ouroboros-platform PUBLIC Threads::Threads)
        set(OURO_PLATFORM_PC_LIBS "-lpthread")
        find_library(OURO_UTIL_LIB util)
        if(OURO_UTIL_LIB)
            target_link_libraries(ouroboros-platform PUBLIC ${OURO_UTIL_LIB})
            set(OURO_PLATFORM_PC_LIBS "${OURO_PLATFORM_PC_LIBS} -lutil")
        endif()
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND OURO_WITH_PAM)
            find_library(OURO_PAM_LIB pam REQUIRED)
            target_compile_definitions(ouroboros-platform PRIVATE OURO_WITH_PAM=1)
            target_link_libraries(ouroboros-platform PUBLIC ${OURO_PAM_LIB})
            set(OURO_PLATFORM_PC_LIBS "${OURO_PLATFORM_PC_LIBS} -lpam")
        endif()
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND OURO_WITH_LIBSECRET)
            find_package(PkgConfig REQUIRED)
            pkg_check_modules(OURO_LIBSECRET REQUIRED IMPORTED_TARGET libsecret-1)
            set(OURO_CONFIG_NEEDS_LIBSECRET ON)
            target_compile_definitions(ouroboros-platform PRIVATE OURO_WITH_LIBSECRET=1)
            target_link_libraries(ouroboros-platform PUBLIC PkgConfig::OURO_LIBSECRET)
            set(OURO_PLATFORM_PC_LIBS "${OURO_PLATFORM_PC_LIBS} -lsecret-1 -lgio-2.0 -lgobject-2.0 -lglib-2.0")
        endif()
        if(OURO_WITH_PKCS11)
            find_package(PkgConfig REQUIRED)
            pkg_check_modules(OURO_P11KIT REQUIRED IMPORTED_TARGET p11-kit-1)
            target_compile_definitions(ouroboros-platform PRIVATE OURO_WITH_PKCS11=1)
            target_include_directories(ouroboros-platform PRIVATE ${OURO_P11KIT_INCLUDE_DIRS})
            target_link_libraries(ouroboros-platform PUBLIC ${CMAKE_DL_LIBS})
            if(CMAKE_DL_LIBS)
                set(OURO_PLATFORM_PC_LIBS "${OURO_PLATFORM_PC_LIBS} -l${CMAKE_DL_LIBS}")
            endif()
        endif()
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND OURO_WITH_TPM2)
            find_package(PkgConfig REQUIRED)
            pkg_check_modules(OURO_TPM2 REQUIRED IMPORTED_TARGET tss2-esys tss2-mu tss2-tctildr)
            find_package(OpenSSL REQUIRED)
            set(OURO_CONFIG_NEEDS_OPENSSL ON)
            set(OURO_CONFIG_NEEDS_TPM2 ON)
            target_compile_definitions(ouroboros-platform PRIVATE OURO_WITH_TPM2=1)
            target_link_libraries(ouroboros-platform PUBLIC PkgConfig::OURO_TPM2 OpenSSL::Crypto)
            set(OURO_PLATFORM_PC_LIBS "${OURO_PLATFORM_PC_LIBS} -ltss2-esys -ltss2-mu -ltss2-tctildr -lcrypto")
        endif()
    endif()
    list(APPEND OURO_EXPORT_TARGETS ouroboros-platform)
    list(APPEND OURO_PC_FILES ouroboros-platform)
endif()

# --- Audit WORM store (Linux) -------------------------------------------------
if(OURO_BUILD_AUDIT)
    if(NOT UNIX OR APPLE)
        message(FATAL_ERROR "ouroboros-audit uses Linux FS_IMMUTABLE_FL and getrandom; this platform is not supported")
    endif()
    find_package(Threads REQUIRED)
    set(OURO_CONFIG_NEEDS_THREADS ON)
    find_package(SQLite3 REQUIRED)
    set(OURO_CONFIG_NEEDS_SQLITE3 ON)

    set(OURO_AUDIT_SOURCES
        src/audit/worm_chain.c
        src/audit/worm.c)
    set(OURO_AUDIT_HAVE_WITNESS OFF)
    if(OURO_WITH_OPENSSL AND OURO_BUILD_CODEC)
        find_package(OpenSSL REQUIRED)
        set(OURO_CONFIG_NEEDS_OPENSSL ON)
        list(APPEND OURO_AUDIT_SOURCES
            src/audit/witness_checkpoint.c
            src/audit/witness_export.c
            src/audit/witness_offline.c
            src/audit/witness_proof.c
            src/audit/witness_record.c
            src/audit/witness_verify.c)
        set(OURO_AUDIT_HAVE_WITNESS ON)
    endif()

    add_library(ouroboros-audit ${OURO_AUDIT_SOURCES})
    set_target_properties(ouroboros-audit PROPERTIES
        POSITION_INDEPENDENT_CODE ON
        VERSION ${PROJECT_VERSION}
        SOVERSION ${PROJECT_VERSION_MAJOR})
    target_compile_features(ouroboros-audit PUBLIC c_std_11)
    target_compile_options(ouroboros-audit PRIVATE ${OURO_WARNINGS})
    target_include_directories(ouroboros-audit
        PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
               $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/generated/include>
               $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
    target_link_libraries(ouroboros-audit PUBLIC ouroboros-codec SQLite::SQLite3 Threads::Threads)
    set(OURO_AUDIT_PC_LIBS "-lsqlite3 -lpthread")
    if(OURO_AUDIT_HAVE_WITNESS)
        target_link_libraries(ouroboros-audit PUBLIC OpenSSL::Crypto)
        set(OURO_AUDIT_PC_LIBS "-lsqlite3 -lcrypto -lpthread")
    endif()

    list(APPEND OURO_EXPORT_TARGETS ouroboros-audit)
    list(APPEND OURO_PC_FILES ouroboros-audit)
endif()

# --- Native C D16 OTLP telemetry exporter CLI ---------------------------------
if(OURO_BUILD_RING AND OURO_BUILD_CONNECTION)
    add_executable(ouroboros-ring-otlp tools/ouroboros_ring_otlp.c)
    target_compile_features(ouroboros-ring-otlp PRIVATE c_std_11)
    target_compile_options(ouroboros-ring-otlp PRIVATE ${OURO_WARNINGS})
    if(OURO_WITH_NATIVE_TLS)
        target_compile_definitions(ouroboros-ring-otlp PRIVATE OURO_WITH_NATIVE_TLS=1)
    endif()
    target_link_libraries(ouroboros-ring-otlp PRIVATE ouroboros-ring-client ouroboros-connection)
    install(TARGETS ouroboros-ring-otlp RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

# --- Install & package metadata -----------------------------------------------
foreach(tgt ${OURO_EXPORT_TARGETS})
    set_target_properties(${tgt} PROPERTIES
        VERSION ${PROJECT_VERSION}
        SOVERSION ${PROJECT_VERSION_MAJOR})
    target_include_directories(${tgt}
        PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/generated/include>)
    if(BUILD_SHARED_LIBS)
        target_compile_definitions(${tgt}
            PRIVATE OURO_BUILDING_LIB=1
            PUBLIC OURO_SHARED_LIB=1)
    endif()
endforeach()
install(TARGETS ${OURO_EXPORT_TARGETS} EXPORT ouroboros-ring-targets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/generated/include/ouroboros/version.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/ouroboros)
install(EXPORT ouroboros-ring-targets NAMESPACE ouroboros::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/ouroboros-ring)
configure_package_config_file(cmake/ouroboros-ring-config.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/ouroboros-ring-config.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/ouroboros-ring)
write_basic_package_version_file(${CMAKE_CURRENT_BINARY_DIR}/ouroboros-ring-config-version.cmake
    VERSION ${PROJECT_VERSION} COMPATIBILITY SameMajorVersion)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/ouroboros-ring-config.cmake
              ${CMAKE_CURRENT_BINARY_DIR}/ouroboros-ring-config-version.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/ouroboros-ring)
foreach(pc ${OURO_PC_FILES})
    configure_file(${pc}.pc.in ${CMAKE_CURRENT_BINARY_DIR}/${pc}.pc @ONLY)
    install(FILES ${CMAKE_CURRENT_BINARY_DIR}/${pc}.pc
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)
endforeach()

# --- Tests & harnesses --------------------------------------------------------
if(BUILD_TESTING)
    if(OURO_BUILD_CODEC)
        add_executable(test_codec_base64 tests/test_codec_base64.c)
        target_compile_features(test_codec_base64 PRIVATE c_std_11)
        target_compile_options(test_codec_base64 PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
        target_link_libraries(test_codec_base64 PRIVATE ouroboros-codec)
        add_test(NAME codec_base64 COMMAND test_codec_base64)

        add_executable(test_codec_utils tests/test_codec_utils.c)
        target_compile_features(test_codec_utils PRIVATE c_std_11)
        target_compile_options(test_codec_utils PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
        target_link_libraries(test_codec_utils PRIVATE ouroboros-codec)
        add_test(NAME codec_utils COMMAND test_codec_utils)

        add_executable(test_codec_v09 tests/test_codec_v09.c)
        target_compile_features(test_codec_v09 PRIVATE c_std_11)
        target_compile_options(test_codec_v09 PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
        target_link_libraries(test_codec_v09 PRIVATE ouroboros-codec)
        add_test(NAME codec_v09 COMMAND test_codec_v09)

        add_executable(test_codec_v010 tests/test_codec_v010.c)
        target_compile_features(test_codec_v010 PRIVATE c_std_11)
        target_compile_options(test_codec_v010 PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
        target_link_libraries(test_codec_v010 PRIVATE ouroboros-codec)
        add_test(NAME codec_v010 COMMAND test_codec_v010)

        add_executable(test_codec_v011 tests/test_codec_v011.c)
        target_compile_features(test_codec_v011 PRIVATE c_std_11)
        target_compile_options(test_codec_v011 PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
        target_link_libraries(test_codec_v011 PRIVATE ouroboros-codec)
        add_test(NAME codec_v011 COMMAND test_codec_v011)

        add_executable(test_codec_v012 tests/test_codec_v012.c)
        target_compile_features(test_codec_v012 PRIVATE c_std_11)
        target_compile_options(test_codec_v012 PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
        target_link_libraries(test_codec_v012 PRIVATE ouroboros-codec)
        add_test(NAME codec_v012 COMMAND test_codec_v012)

        add_executable(test_codec_v013 tests/test_codec_v013.c)
        target_compile_features(test_codec_v013 PRIVATE c_std_11)
        target_compile_options(test_codec_v013 PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
        target_link_libraries(test_codec_v013 PRIVATE ouroboros-codec)
        add_test(NAME codec_v013 COMMAND test_codec_v013)
    endif()

    if(OURO_BUILD_CONNECTION)
        add_executable(test_connection_units tests/test_connection_units.c)
        target_compile_features(test_connection_units PRIVATE c_std_11)
        target_compile_options(test_connection_units PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
        if(OURO_WITH_NATIVE_TLS)
            target_compile_definitions(test_connection_units PRIVATE OURO_TEST_NATIVE_TLS=1)
        endif()
        target_link_libraries(test_connection_units PRIVATE ouroboros-connection)
        add_test(NAME connection_units COMMAND test_connection_units)

        if(UNIX)
            add_executable(test_connection_budget tests/test_connection_budget.c)
            target_compile_features(test_connection_budget PRIVATE c_std_11)
            target_compile_options(test_connection_budget PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
            target_compile_definitions(test_connection_budget PRIVATE _GNU_SOURCE)
            target_link_libraries(test_connection_budget PRIVATE ouroboros-connection)
            add_test(NAME connection_budget COMMAND test_connection_budget)
        endif()
        add_executable(test_connection_v010 tests/test_connection_v010.c)
        target_compile_features(test_connection_v010 PRIVATE c_std_11)
        target_compile_options(test_connection_v010 PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
        if(UNIX)
            target_compile_definitions(test_connection_v010 PRIVATE _GNU_SOURCE OURO_TEST_UNIX=1)
        endif()
        if(OURO_HAVE_SERVER_TLS)
            target_compile_definitions(test_connection_v010 PRIVATE OURO_TEST_SERVER_TLS=1)
        endif()
        target_link_libraries(test_connection_v010 PRIVATE ouroboros-connection)
        add_test(NAME connection_v010 COMMAND test_connection_v010)

        add_executable(test_connection_v011 tests/test_connection_v011.c)
        target_compile_features(test_connection_v011 PRIVATE c_std_11)
        target_compile_options(test_connection_v011 PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
        if(UNIX)
            target_compile_definitions(test_connection_v011 PRIVATE _GNU_SOURCE OURO_TEST_UNIX=1)
        endif()
        if(OURO_HAVE_SERVER_TLS)
            target_compile_definitions(test_connection_v011 PRIVATE OURO_TEST_OPENSSL=1)
        endif()
        target_link_libraries(test_connection_v011 PRIVATE ouroboros-connection)
        add_test(NAME connection_v011 COMMAND test_connection_v011)

        add_executable(test_connection_v012 tests/test_connection_v012.c)
        target_compile_features(test_connection_v012 PRIVATE c_std_11)
        target_compile_options(test_connection_v012 PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
        if(UNIX)
            target_compile_definitions(test_connection_v012 PRIVATE _GNU_SOURCE OURO_TEST_UNIX=1)
        endif()
        if(OURO_HAVE_SERVER_TLS)
            target_compile_definitions(test_connection_v012 PRIVATE OURO_TEST_OPENSSL=1)
        endif()
        target_link_libraries(test_connection_v012 PRIVATE ouroboros-connection)
        add_test(NAME connection_v012 COMMAND test_connection_v012)

        add_executable(test_connection_v013 tests/test_connection_v013.c)
        target_compile_features(test_connection_v013 PRIVATE c_std_11)
        target_compile_options(test_connection_v013 PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
        if(UNIX)
            target_compile_definitions(test_connection_v013 PRIVATE _GNU_SOURCE OURO_TEST_UNIX=1)
        endif()
        if(OURO_HAVE_SERVER_TLS)
            target_compile_definitions(test_connection_v013 PRIVATE OURO_TEST_OPENSSL=1)
        endif()
        target_link_libraries(test_connection_v013 PRIVATE ouroboros-connection)
        add_test(NAME connection_v013 COMMAND test_connection_v013)

        add_executable(test_connection_v014 tests/test_connection_v014.c)
        target_compile_features(test_connection_v014 PRIVATE c_std_11)
        target_compile_options(test_connection_v014 PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
        if(UNIX)
            target_compile_definitions(test_connection_v014 PRIVATE _GNU_SOURCE OURO_TEST_UNIX=1)
        endif()
        if(OURO_HAVE_SERVER_TLS)
            target_compile_definitions(test_connection_v014 PRIVATE OURO_TEST_OPENSSL=1)
        endif()
        target_link_libraries(test_connection_v014 PRIVATE ouroboros-connection)
        add_test(NAME connection_v014 COMMAND test_connection_v014)

        add_executable(test_connection_v015 tests/test_connection_v015.c)
        target_compile_features(test_connection_v015 PRIVATE c_std_11)
        target_compile_options(test_connection_v015 PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
        if(UNIX)
            target_compile_definitions(test_connection_v015 PRIVATE _GNU_SOURCE OURO_TEST_UNIX=1)
        endif()
        if(OURO_HAVE_SERVER_TLS)
            target_compile_definitions(test_connection_v015 PRIVATE OURO_TEST_OPENSSL=1)
        endif()
        target_link_libraries(test_connection_v015 PRIVATE ouroboros-connection)
        add_test(NAME connection_v015 COMMAND test_connection_v015)
    endif()

    if(OURO_BUILD_CONNECTION AND OURO_HAVE_CONN_IO)
        add_executable(test_conn_io tests/test_conn_io.c)
        target_compile_features(test_conn_io PRIVATE c_std_11)
        target_compile_options(test_conn_io PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
        target_compile_definitions(test_conn_io PRIVATE _GNU_SOURCE)
        target_link_libraries(test_conn_io PRIVATE ouroboros-connection)
        add_test(NAME conn_io COMMAND test_conn_io)
    endif()

    if(OURO_BUILD_CONNECTION AND OURO_HAVE_ENVELOPE)
        add_executable(test_connection_envelope tests/test_connection_envelope.c)
        target_compile_features(test_connection_envelope PRIVATE c_std_11)
        target_compile_options(test_connection_envelope PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
        target_link_libraries(test_connection_envelope PRIVATE ouroboros-connection)
        add_test(NAME connection_envelope COMMAND test_connection_envelope)
    endif()

    if(OURO_BUILD_PLATFORM)
        if(UNIX)
            add_executable(test_platform_ipc tests/test_platform_ipc.c)
            target_compile_features(test_platform_ipc PRIVATE c_std_11)
            target_compile_options(test_platform_ipc PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
            target_compile_definitions(test_platform_ipc PRIVATE _GNU_SOURCE)
            target_link_libraries(test_platform_ipc PRIVATE ouroboros-platform)
            add_test(NAME platform_ipc COMMAND test_platform_ipc)
        endif()

        add_executable(test_platform_v09 tests/test_platform_v09.c)
        target_compile_features(test_platform_v09 PRIVATE c_std_11)
        target_compile_options(test_platform_v09 PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
        if(UNIX)
            target_compile_definitions(test_platform_v09 PRIVATE _GNU_SOURCE)
        endif()
        target_link_libraries(test_platform_v09 PRIVATE ouroboros-platform)
        add_test(NAME platform_v09 COMMAND test_platform_v09)

        add_executable(test_platform_v010 tests/test_platform_v010.c)
        target_compile_features(test_platform_v010 PRIVATE c_std_11)
        target_compile_options(test_platform_v010 PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
        if(UNIX)
            target_compile_definitions(test_platform_v010 PRIVATE _GNU_SOURCE OURO_TEST_UNIX=1)
            if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
                target_compile_definitions(test_platform_v010 PRIVATE OURO_TEST_LINUX=1)
            endif()
        endif()
        target_link_libraries(test_platform_v010 PRIVATE ouroboros-platform)
        add_test(NAME platform_v010 COMMAND test_platform_v010)

        add_executable(test_platform_v011 tests/test_platform_v011.c)
        target_compile_features(test_platform_v011 PRIVATE c_std_11)
        target_compile_options(test_platform_v011 PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
        if(UNIX)
            target_compile_definitions(test_platform_v011 PRIVATE _GNU_SOURCE OURO_TEST_UNIX=1)
        endif()
        target_link_libraries(test_platform_v011 PRIVATE ouroboros-platform)
        add_test(NAME platform_v011 COMMAND test_platform_v011)

        add_executable(test_platform_v012 tests/test_platform_v012.c)
        target_compile_features(test_platform_v012 PRIVATE c_std_11)
        target_compile_options(test_platform_v012 PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
        if(UNIX)
            target_compile_definitions(test_platform_v012 PRIVATE _GNU_SOURCE OURO_TEST_UNIX=1)
        endif()
        target_link_libraries(test_platform_v012 PRIVATE ouroboros-platform)
        add_test(NAME platform_v012 COMMAND test_platform_v012)

        add_executable(test_platform_v013 tests/test_platform_v013.c)
        target_compile_features(test_platform_v013 PRIVATE c_std_11)
        target_compile_options(test_platform_v013 PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
        if(UNIX)
            target_compile_definitions(test_platform_v013 PRIVATE _GNU_SOURCE OURO_TEST_UNIX=1)
            if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
                target_compile_definitions(test_platform_v013 PRIVATE OURO_TEST_LINUX=1)
            endif()
        endif()
        target_link_libraries(test_platform_v013 PRIVATE ouroboros-platform)
        add_test(NAME platform_v013 COMMAND test_platform_v013)

        if(UNIX)
            add_executable(test_platform_v014 tests/test_platform_v014.c)
            target_compile_features(test_platform_v014 PRIVATE c_std_11)
            target_compile_options(test_platform_v014 PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
            target_compile_definitions(test_platform_v014 PRIVATE _GNU_SOURCE OURO_TEST_UNIX=1)
            target_link_libraries(test_platform_v014 PRIVATE ouroboros-platform)
            add_test(NAME platform_v014 COMMAND test_platform_v014)

            add_executable(test_platform_v015 tests/test_platform_v015.c)
            target_compile_features(test_platform_v015 PRIVATE c_std_11)
            target_compile_options(test_platform_v015 PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
            target_compile_definitions(test_platform_v015 PRIVATE _GNU_SOURCE OURO_TEST_UNIX=1)
            target_link_libraries(test_platform_v015 PRIVATE ouroboros-platform)
            add_test(NAME platform_v015 COMMAND test_platform_v015)
        endif()
    endif()

    if(OURO_BUILD_AUDIT)
        add_executable(test_audit_worm tests/test_audit_worm.c)
        target_compile_features(test_audit_worm PRIVATE c_std_11)
        target_compile_options(test_audit_worm PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
        target_link_libraries(test_audit_worm PRIVATE ouroboros-audit)
        add_test(NAME audit_worm COMMAND test_audit_worm)

        if(OURO_AUDIT_HAVE_WITNESS)
            add_executable(test_audit_v013 tests/test_audit_v013.c)
            target_compile_features(test_audit_v013 PRIVATE c_std_11)
            target_compile_options(test_audit_v013 PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
            target_link_libraries(test_audit_v013 PRIVATE ouroboros-audit)
            add_test(NAME audit_v013 COMMAND test_audit_v013)
        endif()
    endif()

    if(OURO_BUILD_RING AND OURO_BUILD_CODEC AND OURO_BUILD_CONNECTION)
        add_executable(test_link_all tests/test_link_all.c)
        target_compile_features(test_link_all PRIVATE c_std_11)
        target_compile_options(test_link_all PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
        target_link_libraries(test_link_all PRIVATE ouroboros-ring ouroboros-codec ouroboros-connection)
        if(OURO_HAVE_SERVER_TLS)
            target_compile_definitions(test_link_all PRIVATE OURO_TEST_WITH_OPENSSL=1)
        endif()
        if(OURO_BUILD_PLATFORM)
            target_compile_definitions(test_link_all PRIVATE OURO_TEST_WITH_PLATFORM=1)
            target_link_libraries(test_link_all PRIVATE ouroboros-platform)
            if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
                target_compile_definitions(test_link_all PRIVATE OURO_TEST_WITH_LINUX_PLATFORM=1)
            endif()
        endif()
        if(OURO_BUILD_AUDIT)
            target_compile_definitions(test_link_all PRIVATE OURO_TEST_WITH_AUDIT=1)
            target_link_libraries(test_link_all PRIVATE ouroboros-audit)
        endif()
        add_test(NAME link_all COMMAND test_link_all)
    endif()

    if(OURO_BUILD_RING)
        # Each test links only what it exercises, so a test cannot pass on code it
        # did not mean to depend on.
        set(OURO_ALL_SOURCES ${OURO_HOST_SOURCES} ${OURO_CLIENT_SOURCES})
        set(OURO_TEST_ring src/ring.c)
        set(OURO_TEST_wire src/wire.c)
        set(OURO_TEST_endpoint src/endpoint.c)
        set(OURO_TEST_module_protocol src/module_protocol.c)
        set(OURO_TEST_layout src/region.c src/ring.c src/module_protocol.c)
        set(OURO_TEST_region src/region.c src/region_host.c src/ring.c)
        set(OURO_TEST_arena src/arena.c src/region.c src/ring.c)
        foreach(name host route flow client capture local_attach doorbell runtime
                     module_embedded_runtime module_client_pool telemetry telemetry_otlp)
            set(OURO_TEST_${name} ${OURO_ALL_SOURCES})
        endforeach()
        foreach(name ring wire endpoint module_protocol layout region arena host route flow client
                     capture local_attach doorbell runtime module_embedded_runtime module_client_pool
                     telemetry telemetry_otlp)
            add_executable(test_${name} tests/test_${name}.c ${OURO_TEST_${name}})
            target_compile_features(test_${name} PRIVATE c_std_11)
            target_compile_options(test_${name} PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
            target_include_directories(test_${name} PRIVATE include ${CMAKE_CURRENT_BINARY_DIR}/generated/include src tests)
            target_compile_definitions(test_${name} PRIVATE
                OURO_VECTOR_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../vectors")
            target_link_libraries(test_${name} PRIVATE Threads::Threads)
            add_test(NAME ${name} COMMAND test_${name})
        endforeach()

        # The C host other implementations are proven against: it serves the
        # conformance scenarios over a real socket and real shared memory, and the
        # Go and Rust suites drive it (OURO_CONFORMANCE_HOST).
        add_executable(ouroboros-ring-conformance-host conformance/host.c ${OURO_ALL_SOURCES})
        target_compile_features(ouroboros-ring-conformance-host PRIVATE c_std_11)
        target_compile_options(ouroboros-ring-conformance-host PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS})
        target_include_directories(ouroboros-ring-conformance-host PRIVATE include src)
        target_link_libraries(ouroboros-ring-conformance-host PRIVATE Threads::Threads)

        # The module process runtime end to end. With no argument it is a C caller
        # against an in-process C module (a test); given a module binary, or an
        # external caller in OURO_TEST_MODULE_CALLER, it drives another
        # implementation's module helper or caller to the same outcomes.
        add_executable(ouroboros-ring-module-runtime-harness conformance/module_runtime.c
                       ${OURO_ALL_SOURCES})
        target_compile_features(ouroboros-ring-module-runtime-harness PRIVATE c_std_11)
        target_compile_options(ouroboros-ring-module-runtime-harness PRIVATE ${OURO_WARNINGS}
                               ${OURO_TEST_FLAGS})
        target_include_directories(ouroboros-ring-module-runtime-harness PRIVATE include src tests)
        target_link_libraries(ouroboros-ring-module-runtime-harness PRIVATE Threads::Threads)
        add_test(NAME module_runtime COMMAND ouroboros-ring-module-runtime-harness)

        # The dispatch-overhead benchmark scripts/check_perf_budget.sh holds to the
        # ceiling in bench/baseline.json. Always optimized, whatever the build type,
        # so the number means the same thing in every build that produces it.
        add_executable(ouroboros-ring-dispatch-bench bench/dispatch.c ${OURO_ALL_SOURCES})
        target_compile_features(ouroboros-ring-dispatch-bench PRIVATE c_std_11)
        target_compile_options(ouroboros-ring-dispatch-bench PRIVATE ${OURO_WARNINGS} -O2)
        target_include_directories(ouroboros-ring-dispatch-bench PRIVATE include src)
        target_link_libraries(ouroboros-ring-dispatch-bench PRIVATE Threads::Threads)

        # The arena's lock discipline under ThreadSanitizer: its own build, because
        # TSan cannot share objects with the address/undefined sanitizer builds.
        option(OURO_TSAN "Build and run the arena ThreadSanitizer test" OFF)
        if(OURO_TSAN)
            add_executable(test_arena_tsan tests/test_arena_tsan.c ${OURO_ALL_SOURCES})
            target_compile_options(test_arena_tsan PRIVATE ${OURO_WARNINGS} ${OURO_TEST_FLAGS}
                                   -fsanitize=thread -O1 -g)
            target_link_options(test_arena_tsan PRIVATE -fsanitize=thread)
            target_include_directories(test_arena_tsan PRIVATE include src tests)
            target_link_libraries(test_arena_tsan PRIVATE Threads::Threads)
            # TSan's shadow layout collides with high-entropy ASLR on some kernels
            # ("unexpected memory mapping"); setarch -R turns ASLR off for the run and
            # changes nothing the detector checks.
            find_program(OURO_SETARCH setarch)
            if(OURO_SETARCH)
                add_test(NAME arena_tsan
                    COMMAND ${OURO_SETARCH} ${CMAKE_SYSTEM_PROCESSOR} -R $<TARGET_FILE:test_arena_tsan>)
            else()
                add_test(NAME arena_tsan COMMAND test_arena_tsan)
            endif()
        endif()
    endif()
endif()
