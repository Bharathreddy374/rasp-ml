cmake_minimum_required(VERSION 3.22.1)
project(core CXX)

# One library: the catalogue probes (trustprobe.cpp) and the shield (shield.cpp).
add_library(core SHARED trustprobe.cpp shield.cpp sha256.cpp)

# Layer 1: a new seed for every Gradle build (-DSHIELD_SEED) re-keys every encrypted string.
if(NOT DEFINED SHIELD_SEED)
    string(RANDOM LENGTH 8 ALPHABET 0123456789 SHIELD_SEED)
endif()
target_compile_definitions(core PRIVATE SHIELD_SEED=${SHIELD_SEED}u)

# No FORTIFY wrappers: taking &open must give the GOT entry, not an inline fortify shim.
# Hidden symbols, no RTTI or exceptions, dead code removed: nothing readable is exported
# except JNI_OnLoad; the Java methods are bound at load time with RegisterNatives.
target_compile_options(core PRIVATE -O2 -fvisibility=hidden -fvisibility-inlines-hidden
        -ffunction-sections -fdata-sections -fno-unwind-tables -fno-asynchronous-unwind-tables
        -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -Wall)
target_compile_options(core PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-std=c++17 -fno-rtti -fno-exceptions>)
target_link_options(core PRIVATE -Wl,--gc-sections -Wl,--build-id=sha1 -Wl,--exclude-libs,ALL
        -Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/exports.map)
target_link_libraries(core dl log)
