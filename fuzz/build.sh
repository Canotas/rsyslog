#!/bin/bash
# build.sh - Build rsyslog fuzzing infrastructure with AFL++
#
# Modes:
#   ./build.sh              # Build all harnesses with afl-clang-fast + ASan
#   ./build.sh standalone   # Same as above
#   ./build.sh check        # Compile-check with gcc + ASan (no AFL needed)
#   ./build.sh full         # Build instrumented rsyslog + harnesses
#   ./build.sh libfuzzer    # Build with libFuzzer (clang)
#   ./build.sh cmplog       # Build with CmpLog companion binaries
#   ./build.sh lto          # Build with afl-clang-lto (best instrumentation)
#
# Prerequisites:
#   - AFL++ installed: apt install afl++
#   - For 'full' mode: apt install libestr-dev libfastjson-dev autoconf automake libtool

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
MODE="${1:-standalone}"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

info()  { echo -e "${GREEN}[+]${NC} $1"; }
warn()  { echo -e "${YELLOW}[!]${NC} $1"; }
error() { echo -e "${RED}[-]${NC} $1"; exit 1; }

check_afl() {
    if ! command -v afl-clang-fast &>/dev/null; then
        error "afl-clang-fast not found. Install AFL++:
  apt install afl++
  OR
  git clone https://github.com/AFLplusplus/AFLplusplus && cd AFLplusplus && make && sudo make install"
    fi
    info "AFL++ found: $(afl-clang-fast --version 2>&1 | head -1)"
}

build_standalone() {
    info "Building standalone fuzz harnesses..."
    cd "$SCRIPT_DIR"

    if [ "$MODE" = "libfuzzer" ]; then
        info "Using libFuzzer mode"
        make FUZZER=libfuzzer SANITIZERS=1
    elif [ "$MODE" = "lto" ]; then
        info "Using LTO mode (best instrumentation)"
        make CC=afl-clang-lto SANITIZERS=1
        make cmplog CC=afl-clang-lto SANITIZERS=1
    else
        check_afl
        make CC=afl-clang-fast SANITIZERS=1
    fi

    info "Build complete. Harnesses:"
    ls -1 fuzz_* 2>/dev/null | grep -v '\.c$' | grep -v '\.cmplog$' || true
}

build_cmplog() {
    info "Building CmpLog companion binaries..."
    cd "$SCRIPT_DIR"
    check_afl
    make CC=afl-clang-fast SANITIZERS=1
    make cmplog CC=afl-clang-fast SANITIZERS=1
    info "CmpLog build complete. Use with: afl-fuzz -c ./target.cmplog ..."
}

build_check() {
    info "Compile-checking harnesses with gcc + ASan..."
    cd "$SCRIPT_DIR"
    make check
    info "All harnesses compile and pass smoke tests."
}

build_full() {
    info "Building rsyslog with AFL++ instrumentation..."
    check_afl

    cd "$PROJECT_ROOT"

    # Generate configure if needed
    if [ ! -f configure ]; then
        info "Running autogen.sh..."
        ./autogen.sh
    fi

    # Create instrumented build directory
    BUILD_DIR="$PROJECT_ROOT/build-afl"
    mkdir -p "$BUILD_DIR"
    cd "$BUILD_DIR"

    # Configure with AFL++ compiler
    info "Configuring rsyslog with AFL++ instrumentation..."
    CC=afl-clang-fast \
    CXX=afl-clang-fast++ \
    CFLAGS="-O2 -g -fsanitize=address,undefined -fno-omit-frame-pointer" \
    LDFLAGS="-fsanitize=address,undefined" \
    "$PROJECT_ROOT/configure" \
        --enable-imtcp \
        --enable-imptcp \
        --enable-imudp \
        --disable-generate-man-pages \
        --prefix="$BUILD_DIR/install" \
        2>&1 | tail -20

    # Build
    info "Compiling rsyslog..."
    make -j"$(nproc)" 2>&1 | tail -10

    info "Full instrumented build complete at: $BUILD_DIR"

    # Also build standalone harnesses + CmpLog
    cd "$SCRIPT_DIR"
    make CC=afl-clang-fast SANITIZERS=1
    make cmplog CC=afl-clang-fast SANITIZERS=1

    info "Full build complete."
}

print_usage() {
    cat <<'EOF'

=== rsyslog AFL++ Fuzzing Infrastructure ===

9 fuzz targets covering all major parsing surfaces:

  CORE PARSERS:
    fuzz_pri        PRI field (<PRIORITY>)
    fuzz_rfc3164    RFC 3164 BSD syslog (full message)
    fuzz_rfc5424    RFC 5424 syslog-protocol (full message)
    fuzz_sd         RFC 5424 STRUCTURED-DATA
    fuzz_timestamp  Timestamp parsing (RFC 3164 + RFC 3339)
    fuzz_sanitize   Message sanitization (NUL/ctrl/8-bit escaping)

  NETWORK / PROTOCOL:
    fuzz_tcpframe   TCP framing state machine (RFC 6587)

  FORMAT-SPECIFIC:
    fuzz_ciscoios   Cisco IOS syslog format
    fuzz_base64     Base64 decoder

Quick start:
  ./build.sh check              # 1. Verify compilation
  ./build.sh                    # 2. Build with AFL++
  cd fuzz && make run-rfc3164   # 3. Start fuzzing!

With CmpLog (recommended for parsers):
  ./build.sh cmplog             # Build + CmpLog companions
  AFL_SKIP_CPUFREQ=1 afl-fuzz -i corpus/rfc3164 -o findings/rfc3164 \
    -x dict/syslog.dict -c ./fuzz_rfc3164.cmplog -- ./fuzz_rfc3164

Parallel fuzzing (use your 16 cores!):
  make run-all                  # All 9 targets in parallel
  afl-whatsup findings/*        # Monitor all instances

Single target, multi-core:
  # Terminal 1 (master):
  AFL_SKIP_CPUFREQ=1 afl-fuzz -M main -i corpus/rfc3164 -o findings/rfc3164 \
    -x dict/syslog.dict -- ./fuzz_rfc3164
  # Terminal 2+ (secondary):
  AFL_SKIP_CPUFREQ=1 afl-fuzz -S worker01 -i corpus/rfc3164 -o findings/rfc3164 \
    -x dict/syslog.dict -- ./fuzz_rfc3164

Corpus management:
  make minimize-rfc3164         # Minimize corpus with afl-cmin

Crash triage:
  ./fuzz_rfc3164 < findings/rfc3164/default/crashes/id:000000*
  ASAN_OPTIONS=symbolize=1 ./fuzz_rfc3164 < findings/rfc3164/default/crashes/*

EOF
}

case "$MODE" in
    standalone)
        build_standalone
        print_usage
        ;;
    check)
        build_check
        ;;
    full)
        build_full
        print_usage
        ;;
    libfuzzer)
        build_standalone
        print_usage
        ;;
    cmplog)
        build_cmplog
        print_usage
        ;;
    lto)
        build_standalone
        print_usage
        ;;
    -h|--help|help)
        print_usage
        ;;
    *)
        error "Unknown mode: $MODE. Use: standalone, check, full, libfuzzer, cmplog, lto, or help"
        ;;
esac
