#!/bin/bash
# build.sh - Build rsyslog fuzzing infrastructure
#
# This script supports two modes:
#
# 1. STANDALONE (default): Build lightweight fuzz harnesses that extract
#    core parsing algorithms from rsyslog. Fast to build, no dependencies.
#
# 2. FULL: Build rsyslog itself with AFL++ instrumentation, then create
#    harnesses that link against the instrumented librsyslog.
#    (Requires rsyslog build dependencies: libestr, libfastjson, zlib, etc.)
#
# Usage:
#   ./build.sh              # Build standalone harnesses with afl-clang-fast
#   ./build.sh standalone   # Same as above
#   ./build.sh check        # Compile-check with gcc + ASan (no AFL needed)
#   ./build.sh full         # Build instrumented rsyslog + harnesses
#   ./build.sh libfuzzer    # Build with libFuzzer instead of AFL++
#
# Prerequisites:
#   - AFL++ installed (afl-clang-fast in PATH)
#     Install: apt install afl++ OR git clone https://github.com/AFLplusplus/AFLplusplus && make
#   - For 'full' mode: rsyslog build dependencies
#   - For 'libfuzzer' mode: clang with libFuzzer support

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
    else
        check_afl
        make CC=afl-clang-fast SANITIZERS=1
    fi

    info "Build complete. Harnesses:"
    ls -la fuzz_pri fuzz_rfc3164 fuzz_rfc5424 fuzz_sd fuzz_sanitize 2>/dev/null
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
    info "Now build standalone harnesses..."

    # Also build standalone harnesses
    cd "$SCRIPT_DIR"
    make CC=afl-clang-fast SANITIZERS=1

    info "Full build complete."
}

print_usage() {
    cat <<'EOF'

=== rsyslog AFL++ Fuzzing ===

Quick start:
  1. ./build.sh check           # Verify harnesses compile
  2. ./build.sh                  # Build with AFL++
  3. cd fuzz && make run-rfc3164  # Start fuzzing!

Parallel fuzzing (multi-core):
  # Terminal 1 (master):
  afl-fuzz -i corpus/rfc3164 -o findings/rfc3164 -M main -- ./fuzz_rfc3164
  # Terminal 2+ (secondary):
  afl-fuzz -i corpus/rfc3164 -o findings/rfc3164 -S worker01 -- ./fuzz_rfc3164

Targets:
  fuzz_pri       - PRI field parser (<PRIORITY>)
  fuzz_rfc3164   - Full RFC 3164 BSD syslog parser
  fuzz_rfc5424   - Full RFC 5424 syslog-protocol parser
  fuzz_sd        - RFC 5424 STRUCTURED-DATA parser
  fuzz_sanitize  - Message sanitization (NUL/ctrl/8-bit escaping)

Crash triage:
  # Replay a crash:
  ./fuzz_rfc3164 < findings/rfc3164/default/crashes/id:000000*
  # With ASan details:
  ASAN_OPTIONS=symbolize=1 ./fuzz_rfc3164 < findings/rfc3164/default/crashes/id:000000*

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
    -h|--help|help)
        print_usage
        ;;
    *)
        error "Unknown mode: $MODE. Use: standalone, check, full, libfuzzer, or help"
        ;;
esac
