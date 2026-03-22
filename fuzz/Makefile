# Makefile for rsyslog AFL++/libFuzzer harnesses
#
# Usage:
#   make                    # Build all harnesses with afl-clang-fast
#   make CC=afl-clang-lto   # Build with afl-clang-lto (better instrumentation)
#   make FUZZER=libfuzzer   # Build with libFuzzer (clang -fsanitize=fuzzer)
#   make SANITIZERS=1       # Enable ASan + UBSan
#   make clean              # Remove build artifacts
#
# Running:
#   make run-pri            # Fuzz PRI parser
#   make run-rfc3164        # Fuzz RFC3164 parser
#   make run-rfc5424        # Fuzz RFC5424 parser
#   make run-sd             # Fuzz structured data parser
#   make run-sanitize       # Fuzz message sanitizer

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

# Optional sanitizers
ifdef SANITIZERS
  CFLAGS += -fsanitize=address,undefined -fno-omit-frame-pointer
  LDFLAGS += -fsanitize=address,undefined
endif

# Targets
TARGETS = fuzz_pri fuzz_rfc3164 fuzz_rfc5424 fuzz_sd fuzz_sanitize

# Output directories for AFL++
FINDINGS_DIR = findings

.PHONY: all clean run-pri run-rfc3164 run-rfc5424 run-sd run-sanitize check

all: $(TARGETS)

fuzz_pri: fuzz_pri.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

fuzz_rfc3164: fuzz_rfc3164.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

fuzz_rfc5424: fuzz_rfc5424.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

fuzz_sd: fuzz_sd.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

fuzz_sanitize: fuzz_sanitize.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

# Quick compile check with standard gcc (no AFL needed)
check:
	gcc -Wall -Wextra -Wno-unused-parameter -O2 -g -fsanitize=address,undefined -o /tmp/fuzz_pri_check fuzz_pri.c
	gcc -Wall -Wextra -Wno-unused-parameter -O2 -g -fsanitize=address,undefined -o /tmp/fuzz_rfc3164_check fuzz_rfc3164.c
	gcc -Wall -Wextra -Wno-unused-parameter -O2 -g -fsanitize=address,undefined -o /tmp/fuzz_rfc5424_check fuzz_rfc5424.c
	gcc -Wall -Wextra -Wno-unused-parameter -O2 -g -fsanitize=address,undefined -o /tmp/fuzz_sd_check fuzz_sd.c
	gcc -Wall -Wextra -Wno-unused-parameter -O2 -g -fsanitize=address,undefined -o /tmp/fuzz_sanitize_check fuzz_sanitize.c
	@echo "All harnesses compile successfully."
	@echo "Running quick smoke tests..."
	echo '<34>Oct 11 22:14:15 host app: msg' | /tmp/fuzz_rfc3164_check
	echo '<165>1 2003-10-11T22:14:15.003Z host app - ID47 - msg' | /tmp/fuzz_rfc5424_check
	echo '<34>' | /tmp/fuzz_pri_check
	echo '[id1 a="b"] msg' | /tmp/fuzz_sd_check
	printf 'hello\x00world\x01test' | /tmp/fuzz_sanitize_check
	@echo "All smoke tests passed."

# AFL++ run targets
run-pri: fuzz_pri | $(FINDINGS_DIR)/pri
	afl-fuzz -i corpus/pri -o $(FINDINGS_DIR)/pri -x dict/syslog.dict -- ./fuzz_pri

run-rfc3164: fuzz_rfc3164 | $(FINDINGS_DIR)/rfc3164
	afl-fuzz -i corpus/rfc3164 -o $(FINDINGS_DIR)/rfc3164 -x dict/syslog.dict -- ./fuzz_rfc3164

run-rfc5424: fuzz_rfc5424 | $(FINDINGS_DIR)/rfc5424
	afl-fuzz -i corpus/rfc5424 -o $(FINDINGS_DIR)/rfc5424 -x dict/syslog.dict -- ./fuzz_rfc5424

run-sd: fuzz_sd | $(FINDINGS_DIR)/sd
	afl-fuzz -i corpus/sd -o $(FINDINGS_DIR)/sd -x dict/syslog.dict -- ./fuzz_sd

run-sanitize: fuzz_sanitize | $(FINDINGS_DIR)/sanitize
	afl-fuzz -i corpus/rfc3164 -o $(FINDINGS_DIR)/sanitize -x dict/syslog.dict -- ./fuzz_sanitize

$(FINDINGS_DIR)/%:
	mkdir -p $@

clean:
	rm -f $(TARGETS)
	rm -f /tmp/fuzz_*_check
