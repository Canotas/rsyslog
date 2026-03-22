# Makefile for rsyslog AFL++/libFuzzer harnesses
#
# Usage:
#   make                        # Build all harnesses with afl-clang-fast
#   make CC=afl-clang-lto       # Build with LTO (best instrumentation)
#   make FUZZER=libfuzzer       # Build with libFuzzer (clang -fsanitize=fuzzer)
#   make SANITIZERS=1           # Enable ASan + UBSan
#   make CMPLOG=1               # Build CmpLog companion binary (for -c flag)
#   make check                  # Compile + smoke test with gcc (no AFL needed)
#   make clean                  # Remove build artifacts
#
# Running:
#   make run-<target>           # Fuzz a specific target (see list below)
#   make run-all                # Fuzz all targets in parallel (background)
#
# Corpus management:
#   make minimize-<target>      # Minimize corpus with afl-cmin
#   make coverage-<target>      # Show edge coverage map
#
# Targets:
#   fuzz_pri        - PRI field parser (<PRIORITY>)
#   fuzz_rfc3164    - RFC 3164 BSD syslog parser
#   fuzz_rfc5424    - RFC 5424 syslog-protocol parser
#   fuzz_sd         - RFC 5424 STRUCTURED-DATA parser
#   fuzz_sanitize   - Message sanitization (NUL/ctrl/8-bit escaping)
#   fuzz_timestamp  - Timestamp parsing (RFC 3164 + RFC 3339)
#   fuzz_tcpframe   - TCP octet-counting/stuffing framing (RFC 6587)
#   fuzz_base64     - Base64 decoder
#   fuzz_ciscoios   - Cisco IOS syslog format parser

# Compiler selection
FUZZER ?= afl
ifeq ($(FUZZER),libfuzzer)
  CC ?= clang
  FUZZ_CFLAGS = -fsanitize=fuzzer -DFUZZ_LIBFUZZER
  FUZZ_LDFLAGS = -fsanitize=fuzzer
else
  CC ?= afl-clang-fast
  FUZZ_CFLAGS =
  FUZZ_LDFLAGS =
endif

# Base flags
CFLAGS ?= -O2 -g
CFLAGS += -Wall -Wextra -Wno-unused-parameter
CFLAGS += $(FUZZ_CFLAGS)
LDFLAGS += $(FUZZ_LDFLAGS)

# Optional sanitizers (recommended)
ifdef SANITIZERS
  CFLAGS += -fsanitize=address,undefined -fno-omit-frame-pointer
  LDFLAGS += -fsanitize=address,undefined
endif

# AFL++ environment
AFL_ENV = AFL_SKIP_CPUFREQ=1

# Targets
TARGETS = fuzz_pri fuzz_rfc3164 fuzz_rfc5424 fuzz_sd fuzz_sanitize \
          fuzz_timestamp fuzz_tcpframe fuzz_base64 fuzz_ciscoios

# CmpLog companion targets (for comparison-logging mode)
CMPLOG_TARGETS = $(addsuffix .cmplog, $(TARGETS))

FINDINGS_DIR = findings

.PHONY: all clean check run-all \
        run-pri run-rfc3164 run-rfc5424 run-sd run-sanitize \
        run-timestamp run-tcpframe run-base64 run-ciscoios \
        cmplog

all: $(TARGETS)

# CmpLog companion binaries (used with afl-fuzz -c ./target.cmplog)
ifdef CMPLOG
all: $(CMPLOG_TARGETS)
endif

cmplog: $(CMPLOG_TARGETS)

# Build rules
$(TARGETS): %: %.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

# CmpLog builds use AFL_LLVM_CMPLOG=1 for comparison logging
$(CMPLOG_TARGETS): %.cmplog: %.c
	AFL_LLVM_CMPLOG=1 $(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

# Quick compile check with standard gcc + ASan (no AFL++ needed)
GCC_CHECK = gcc -Wall -Wextra -Wno-unused-parameter -O2 -g -fsanitize=address,undefined

check:
	@echo "=== Compiling all harnesses ==="
	@for f in $(addsuffix .c, $(TARGETS)); do \
		echo "  $$f ..."; \
		$(GCC_CHECK) -o /tmp/$${f%.c}_check $$f || exit 1; \
	done
	@echo "All harnesses compile successfully."
	@echo ""
	@echo "=== Running smoke tests ==="
	echo '<34>Oct 11 22:14:15 host app: msg' | /tmp/fuzz_rfc3164_check
	echo '<165>1 2003-10-11T22:14:15.003Z host app - ID47 - msg' | /tmp/fuzz_rfc5424_check
	echo '<34>' | /tmp/fuzz_pri_check
	echo '[id1 a="b"] msg' | /tmp/fuzz_sd_check
	printf 'hello\x00world\x01test' | /tmp/fuzz_sanitize_check
	echo 'Oct 11 22:14:15' | /tmp/fuzz_timestamp_check
	printf '14 <34>test msg\n' | /tmp/fuzz_tcpframe_check
	echo 'SGVsbG8gV29ybGQ=' | /tmp/fuzz_base64_check
	echo '<189>123: Oct 11 22:14:15: %SYS-5-CONFIG: test' | /tmp/fuzz_ciscoios_check
	@echo "All smoke tests passed."

# AFL++ run targets (with dictionary and CmpLog when available)
define run_target
run-$(1): fuzz_$(1) | $(FINDINGS_DIR)/$(1)
	$(AFL_ENV) afl-fuzz -i corpus/$(2) -o $(FINDINGS_DIR)/$(1) \
		-x dict/syslog.dict \
		$$(if $$(wildcard fuzz_$(1).cmplog),-c ./fuzz_$(1).cmplog) \
		-- ./fuzz_$(1)
endef

$(eval $(call run_target,pri,pri))
$(eval $(call run_target,rfc3164,rfc3164))
$(eval $(call run_target,rfc5424,rfc5424))
$(eval $(call run_target,sd,sd))
$(eval $(call run_target,sanitize,sanitize))
$(eval $(call run_target,timestamp,timestamp))
$(eval $(call run_target,tcpframe,tcpframe))
$(eval $(call run_target,base64,base64))
$(eval $(call run_target,ciscoios,ciscoios))

# Run all targets in parallel (each in background)
run-all: $(TARGETS) | $(addprefix $(FINDINGS_DIR)/,pri rfc3164 rfc5424 sd sanitize timestamp tcpframe base64 ciscoios)
	@echo "Starting all fuzzers in parallel..."
	@for t in pri rfc3164 rfc5424 sd sanitize timestamp tcpframe base64 ciscoios; do \
		corpus=$$t; \
		$(AFL_ENV) afl-fuzz -i corpus/$$corpus -o $(FINDINGS_DIR)/$$t \
			-x dict/syslog.dict -S $$t \
			-- ./fuzz_$$t & \
		echo "  Started fuzz_$$t (PID $$!)"; \
	done
	@echo ""
	@echo "All fuzzers running. Monitor with: afl-whatsup $(FINDINGS_DIR)/*"
	@echo "Stop all with: pkill -f afl-fuzz"
	@wait

# Corpus minimization
define minimize_target
minimize-$(1): fuzz_$(1)
	afl-cmin -i corpus/$(1) -o corpus/$(1)-min -- ./fuzz_$(1)
	@echo "Minimized corpus: corpus/$(1)-min/"
endef

$(eval $(call minimize_target,pri))
$(eval $(call minimize_target,rfc3164))
$(eval $(call minimize_target,rfc5424))
$(eval $(call minimize_target,sd))
$(eval $(call minimize_target,sanitize))
$(eval $(call minimize_target,timestamp))
$(eval $(call minimize_target,tcpframe))
$(eval $(call minimize_target,base64))
$(eval $(call minimize_target,ciscoios))

# Coverage map
define coverage_target
coverage-$(1): fuzz_$(1)
	@echo "Edge coverage for fuzz_$(1):"
	@for f in corpus/$(1)/*; do \
		afl-showmap -o /dev/null -- ./fuzz_$(1) < "$$f" 2>&1 | grep "Captured"; \
	done
endef

$(eval $(call coverage_target,rfc3164))
$(eval $(call coverage_target,rfc5424))
$(eval $(call coverage_target,timestamp))

# Directory creation
$(FINDINGS_DIR)/%:
	mkdir -p $@

clean:
	rm -f $(TARGETS) $(CMPLOG_TARGETS)
	rm -f /tmp/fuzz_*_check
