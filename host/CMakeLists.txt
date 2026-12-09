cmake_minimum_required(VERSION 3.20)
project(bdsx_v8core_host LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

option(BDSX_RELEASE_BUILD "Build release bdsx_core.dll without test helpers or host diagnostics" OFF)

set(ROOT_DIR "${CMAKE_CURRENT_SOURCE_DIR}/..")
set(NODE_DIR "${ROOT_DIR}/third_party/node-v26.15.0")
set(NODE_INCLUDE_DIR "${NODE_DIR}/include/node")
set(NODE_LIB "${NODE_DIR}/lib/libnode.lib")

if(NOT EXISTS "${NODE_LIB}")
    message(FATAL_ERROR "libnode.lib not found at ${NODE_LIB}: run npm run build:node")
endif()

# Generate import library for VCRUNTIME140_1_.dll so link.exe creates PE export forwarders.
set(FORWARD_DEF "${CMAKE_CURRENT_SOURCE_DIR}/VCRUNTIME140_1_.def")
set(FORWARD_LIB "${CMAKE_CURRENT_BINARY_DIR}/VCRUNTIME140_1_.lib")
add_custom_command(
    OUTPUT "${FORWARD_LIB}"
    COMMAND "${CMAKE_AR}" /NOLOGO /DEF:${FORWARD_DEF} /MACHINE:X64 /OUT:${FORWARD_LIB}
    DEPENDS "${FORWARD_DEF}"
    COMMENT "Generating VCRUNTIME140_1_.lib for PE export forwarding"
)
add_custom_target(vcruntime_forward_lib DEPENDS "${FORWARD_LIB}")

# ---------------------------------------------------------------------------
# 1. Proxy DLL: VCRUNTIME140_1.dll
# Pure Win32 (zero CRT, zero C++ exceptions, zero libnode imports).
# Forwards __CxxFrameHandler4 / __NLG_Dispatch2 / __NLG_Return2 to VCRUNTIME140_1_.dll.
# ---------------------------------------------------------------------------
add_library(VCRUNTIME140_1 SHARED
    "${CMAKE_CURRENT_SOURCE_DIR}/proxy_main.cpp"
)
add_dependencies(VCRUNTIME140_1 vcruntime_forward_lib)
target_compile_options(VCRUNTIME140_1 PRIVATE
    /O2 /W3 /utf-8 /GS- /d2FH4- /Zl
)
target_link_options(VCRUNTIME140_1 PRIVATE
    /NODEFAULTLIB
    /ENTRY:DllMain
    /OPT:REF /OPT:ICF
    /EXPORT:__CxxFrameHandler4=VCRUNTIME140_1_.__CxxFrameHandler4
    /EXPORT:__NLG_Dispatch2=VCRUNTIME140_1_.__NLG_Dispatch2
    /EXPORT:__NLG_Return2=VCRUNTIME140_1_.__NLG_Return2
)
target_link_libraries(VCRUNTIME140_1 PRIVATE kernel32.lib "${FORWARD_LIB}")
set_target_properties(VCRUNTIME140_1 PROPERTIES
    OUTPUT_NAME "VCRUNTIME140_1"
    PREFIX ""
    SUFFIX ".dll"
)

# ---------------------------------------------------------------------------
# 2. Core + Embedder DLL: bdsx_core.dll
# Reuses all Phase 1 Node-API core sources verbatim + host/embedder.cpp (ONLY file
# using node.h/v8.h) + host/host_subsystems.cpp (pure Node-API + Win32).
# ---------------------------------------------------------------------------
set(BDSX_CORE_SOURCES
    "${ROOT_DIR}/src/addon.cpp"
    "${ROOT_DIR}/src/handle_table.cpp"
    "${ROOT_DIR}/src/pointers.cpp"
    "${ROOT_DIR}/src/chakra_bridge.cpp"
    "${ROOT_DIR}/src/cgate.cpp"
    "${ROOT_DIR}/src/sehandler.cpp"
    "${ROOT_DIR}/src/jshook.cpp"
    "${ROOT_DIR}/src/uvasync.cpp"
    "${ROOT_DIR}/src/mtqueue.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/embedder.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/host_subsystems.cpp"
)
if(NOT BDSX_RELEASE_BUILD)
    list(APPEND BDSX_CORE_SOURCES "${ROOT_DIR}/src/test_helpers.cpp")
endif()

add_library(bdsx_core SHARED ${BDSX_CORE_SOURCES})
target_compile_definitions(bdsx_core PRIVATE
    BDSX_HOST_BUILD=1
    $<$<BOOL:${BDSX_RELEASE_BUILD}>:BDSX_RELEASE_BUILD=1>
    NAPI_VERSION=8
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    _CRT_SECURE_NO_WARNINGS
    USING_V8_SHARED=1
    BUILDING_NODE_EXTENSION=1
)
target_include_directories(bdsx_core PRIVATE
    "${ROOT_DIR}/src"
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${NODE_INCLUDE_DIR}"
)
# /Zc:__cplusplus: MSVC reports 199711L otherwise, and the V8 headers of node.js 26 stop at
# "C++20 or later required".
target_compile_options(bdsx_core PRIVATE
    /MD /O2 /W3 /utf-8 /EHsc /Zi /Zc:__cplusplus
)
target_link_options(bdsx_core PRIVATE
    /DEBUG
    /OPT:REF /OPT:ICF
)
target_link_libraries(bdsx_core PRIVATE
    "${NODE_LIB}"
    dbghelp.lib
    ws2_32.lib
    winmm.lib
    shell32.lib
)
set_target_properties(bdsx_core PROPERTIES
    OUTPUT_NAME "bdsx_core"
    PREFIX ""
    SUFFIX ".dll"
)

# ---------------------------------------------------------------------------
# 3. Stand-in server executable: standin_server.exe
# Built with dynamic CRT (/MD /EHsc with FH4) so it imports VCRUNTIME140_1.dll
# and WS2_32.dll just like bedrock_server.exe. Emits .map for packsymbols.js.
# ---------------------------------------------------------------------------
add_executable(standin_server
    "${ROOT_DIR}/standin/standin_server.cpp"
)
target_compile_definitions(standin_server PRIVATE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    _CRT_SECURE_NO_WARNINGS
)
target_compile_options(standin_server PRIVATE
    /MD /O2 /W3 /utf-8 /EHsc /Zi
)
target_link_options(standin_server PRIVATE
    /DEBUG
    /OPT:REF
    /OPT:NOICF
    /MAP:$<TARGET_FILE_DIR:standin_server>/standin_server.map
)
target_link_libraries(standin_server PRIVATE
    ws2_32.lib
)
set_target_properties(standin_server PROPERTIES
    OUTPUT_NAME "standin_server"
)
