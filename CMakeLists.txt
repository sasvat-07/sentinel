cmake_minimum_required(VERSION 3.25)

project(
    sentinel
    VERSION 1.0.0
    DESCRIPTION "Finds hardcoded secrets in files and Git commits"
    LANGUAGES C CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(SENTINEL_OPENMP "Enable OpenMP parallel execution support" ON)
option(SENTINEL_BUILD_TESTS "Build Sentinel unit and integration tests" ON)
option(SENTINEL_WERROR "Treat compiler warnings as errors" OFF)
option(SENTINEL_BUILD_FUZZERS "Build libFuzzer targets (requires Clang)" OFF)
option(SENTINEL_BUILD_BENCHMARKS "Build benchmark programs" OFF)
option(SENTINEL_ENABLE_PCRE2_JIT "Enable PCRE2 JIT compilation" ON)

# --- Dependencies (FetchContent, pinned) ---
include(FetchContent)

# CLI11
FetchContent_Declare(
    CLI11
    GIT_REPOSITORY https://github.com/CLIUtils/CLI11.git
    GIT_TAG v2.4.2
    GIT_SHALLOW TRUE
    SYSTEM
)

# toml++
FetchContent_Declare(
    tomlplusplus
    GIT_REPOSITORY https://github.com/marzer/tomlplusplus.git
    GIT_TAG v3.5.2
    GIT_SHALLOW TRUE
    SYSTEM
)

# nlohmann/json
set(JSON_BuildTests OFF CACHE BOOL "" FORCE)
set(JSON_Install OFF CACHE BOOL "" FORCE)
FetchContent_Declare(
    nlohmann_json
    GIT_REPOSITORY https://github.com/nlohmann/json.git
    GIT_TAG v3.11.3
    GIT_SHALLOW TRUE
    SYSTEM
)

# PCRE2 (chosen in ADR-001; pure C, zero transitive deps)
set(PCRE2_BUILD_PCRE2_8 ON CACHE BOOL "" FORCE)
set(PCRE2_BUILD_PCRE2_16 OFF CACHE BOOL "" FORCE)
set(PCRE2_BUILD_PCRE2_32 OFF CACHE BOOL "" FORCE)
set(PCRE2_BUILD_PCRE2GREP OFF CACHE BOOL "" FORCE)
set(PCRE2_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(PCRE2_SUPPORT_UNICODE ON CACHE BOOL "" FORCE)
set(PCRE2_SUPPORT_JIT ${SENTINEL_ENABLE_PCRE2_JIT} CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
FetchContent_Declare(
    pcre2
    GIT_REPOSITORY https://github.com/PCRE2Project/pcre2.git
    GIT_TAG pcre2-10.44
    GIT_SHALLOW TRUE
    SYSTEM
)

FetchContent_MakeAvailable(CLI11 tomlplusplus nlohmann_json pcre2)

# --- Warning interface target (applied only to Sentinel's own code) ---
add_library(sentinel_warnings INTERFACE)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(sentinel_warnings INTERFACE -Wall -Wextra -Wpedantic)
    if(SENTINEL_WERROR)
        target_compile_options(sentinel_warnings INTERFACE -Werror -Werror=unknown-pragmas)
    endif()
endif()

# --- OpenMP ---
if(SENTINEL_OPENMP)
    find_package(OpenMP REQUIRED COMPONENTS CXX)
endif()

# --- Embedded default rules ---
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS rules/default.toml)
file(READ rules/default.toml SENTINEL_DEFAULT_TOML)
configure_file(cmake/embedded_rules.cpp.in ${PROJECT_BINARY_DIR}/embedded_rules.cpp @ONLY)

# --- Core library ---
add_library(
    sentinel_core STATIC
    src/core/sha256.cpp
    src/core/io.cpp
    src/core/ruleset.cpp
    src/core/config.cpp
    src/core/baseline.cpp
    ${PROJECT_BINARY_DIR}/embedded_rules.cpp
    src/core/rules_lint.cpp
    src/detector/entropy.cpp
    src/detector/keyword_matcher.cpp
    src/detector/context.cpp
    src/detector/line_splitter.cpp
    src/detector/starter_rules.cpp
    src/detector/scanner.cpp
    src/git/subprocess.cpp
    src/git/git_utils.cpp
    src/git/hook_install.cpp
    src/scanner/file_discovery.cpp
    src/scanner/file_scanner.cpp
    src/scanner/parallel_scan.cpp
    src/report/text_reporter.cpp
    src/report/json_reporter.cpp
    src/report/sarif_reporter.cpp
)

target_include_directories(
    sentinel_core
    PUBLIC ${PROJECT_SOURCE_DIR}/include
)

target_compile_definitions(
    sentinel_core
    PUBLIC
        PCRE2_CODE_UNIT_WIDTH=8
        PCRE2_STATIC
        SENTINEL_VERSION="${PROJECT_VERSION}"
)

target_link_libraries(
    sentinel_core
    PUBLIC
        pcre2-8-static
        nlohmann_json::nlohmann_json
        tomlplusplus::tomlplusplus
    PRIVATE
        sentinel_warnings
)

if(SENTINEL_OPENMP)
    target_link_libraries(sentinel_core PUBLIC OpenMP::OpenMP_CXX)
endif()

# --- CLI executable ---
add_executable(sentinel src/main.cpp)
target_link_libraries(
    sentinel
    PRIVATE
        sentinel_core
        CLI11::CLI11
        sentinel_warnings
)

# --- Install and package ---
# The dependencies have install rules of their own, so install only our component:
#   cmake --install build/release --component sentinel
include(GNUInstallDirs)
install(TARGETS sentinel RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR} COMPONENT sentinel)
install(FILES man/sentinel.1 DESTINATION ${CMAKE_INSTALL_MANDIR}/man1 COMPONENT sentinel)
install(
    FILES LICENSE THIRD_PARTY_NOTICES.md CHANGELOG.md docs/user-guide.md docs/configuration.md
    DESTINATION ${CMAKE_INSTALL_DOCDIR}
    COMPONENT sentinel
)
install(
    FILES completions/sentinel.bash
    DESTINATION ${CMAKE_INSTALL_DATADIR}/bash-completion/completions
    RENAME sentinel
    COMPONENT sentinel
)
install(
    FILES completions/_sentinel
    DESTINATION ${CMAKE_INSTALL_DATADIR}/zsh/site-functions
    COMPONENT sentinel
)
install(
    FILES completions/sentinel.fish
    DESTINATION ${CMAKE_INSTALL_DATADIR}/fish/vendor_completions.d
    COMPONENT sentinel
)

string(TOLOWER ${CMAKE_SYSTEM_NAME} SENTINEL_OS)
set(CPACK_GENERATOR TGZ)
set(CPACK_PACKAGE_FILE_NAME sentinel-${PROJECT_VERSION}-${SENTINEL_OS}-${CMAKE_SYSTEM_PROCESSOR})
set(CPACK_PACKAGE_CHECKSUM SHA256)
set(CPACK_STRIP_FILES ON)
set(CPACK_INSTALL_CMAKE_PROJECTS "${PROJECT_BINARY_DIR};sentinel;sentinel;/")
include(CPack)

# --- Fuzzing ---
if(SENTINEL_BUILD_FUZZERS)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "SENTINEL_BUILD_FUZZERS needs Clang (libFuzzer)")
    endif()
    foreach(target IN ITEMS scan config diff lines)
        add_executable(fuzz_${target} fuzz/fuzz_${target}.cpp)
        target_link_libraries(fuzz_${target} PRIVATE sentinel_core sentinel_warnings)
        target_link_options(fuzz_${target} PRIVATE -fsanitize=fuzzer)
    endforeach()
endif()

# --- Benchmark programs ---
if(SENTINEL_BUILD_BENCHMARKS)
    add_executable(loop_study benchmarks/loop_study.cpp)
    target_link_libraries(loop_study PRIVATE sentinel_core sentinel_warnings)
endif()

# --- Tests ---
if(SENTINEL_BUILD_TESTS)
    enable_testing()
    FetchContent_Declare(
        Catch2
        GIT_REPOSITORY https://github.com/catchorg/Catch2.git
        GIT_TAG v3.7.1
        GIT_SHALLOW TRUE
        SYSTEM
    )
    FetchContent_MakeAvailable(Catch2)
    list(APPEND CMAKE_MODULE_PATH "${catch2_SOURCE_DIR}/extras")
    include(Catch)

    add_executable(
        sentinel_tests
        tests/test_openmp_smoke.cpp
        tests/test_entropy.cpp
        tests/test_line_splitter.cpp
        tests/test_sha256_redact.cpp
        tests/test_detection.cpp
        tests/test_discovery.cpp
        tests/test_edge_cases.cpp
        tests/test_thread_safety.cpp
        tests/test_parallel_scan.cpp
        tests/test_config.cpp
        tests/test_baseline.cpp
        tests/test_staged.cpp
        tests/test_hook.cpp
        tests/test_rules.cpp
        tests/test_context.cpp
        tests/test_policy.cpp
        tests/test_hostile.cpp
        tests/test_docs.cpp
        tests/test_cli.cpp
    )

    target_compile_definitions(
        sentinel_tests
        PRIVATE
            SENTINEL_BINARY_PATH="$<TARGET_FILE:sentinel>"
            SENTINEL_SOURCE_DIR="${PROJECT_SOURCE_DIR}"
            SENTINEL_RULE_TESTS="${PROJECT_SOURCE_DIR}/rules/tests"
    )

    target_link_libraries(
        sentinel_tests
        PRIVATE
            sentinel_core
            Catch2::Catch2WithMain
            sentinel_warnings
    )

    # Ensure sentinel binary is built before running CLI tests
    add_dependencies(sentinel_tests sentinel)

    catch_discover_tests(sentinel_tests)
endif()
