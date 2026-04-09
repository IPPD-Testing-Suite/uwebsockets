# uWebSockets Seeded Vulnerability Report

**Library:** uWebSockets (header-only C++ WebSocket/HTTP library)
**Branch:** main
**Purpose:** Fuzzer evaluation — intentionally introduced vulnerabilities for sanitizer-guided fuzzing research.
**Date:** 2026-04-08

> **Note:** These bugs are NOT present in the upstream uWebSockets codebase.
> They were introduced deliberately to evaluate custom fuzzer effectiveness.

---

## Summary Table

| # | CWE | Type | File (modified line) | Sanitizer | Trigger Input |
|---|-----|------|----------------------|-----------|---------------|
| 1 | CWE-193 | Off-by-one / heap-buffer-overflow | `src/QueryParser.h:66` | ASan heap-buffer-overflow | `?hello=%A` |
| 2 | CWE-125 | Stack-buffer-overflow (OOB read + write) | `src/WebSocketHandshake.h:103` | ASan stack-buffer-overflow | Any 24-byte input |
| 3 | CWE-125 | Heap-buffer-overflow (OOB read) | `src/BloomFilter.h:54,66` | ASan heap-buffer-overflow | Any 1-byte input |
| 4 | CWE-190 | Signed-integer-overflow | `src/WebSocketExtensions.h:82–84` | UBSan signed-integer-overflow | `permessage-deflate; server_max_window_bits=99999999999` |
| 5 | CWE-125 | Heap-buffer-overflow (OOB read) | `src/WebSocketProtocol.h:136` | ASan heap-buffer-overflow | 15 ASCII bytes |

---

## Bug 1 — QueryParser Percent-Decode Off-by-One

**File:** `src/QueryParser.h`, line 66
**Harness:** `fuzzing/bug1_query_oob_fuzzer.cpp`
**Sanitizer:** ASan heap-buffer-overflow

### Change

```diff
- if (i + 2 >= statementValue.length()) {
+ if (i + 2 > statementValue.length()) {
```

### Description

`getDecodedQueryValue` percent-decodes URI query values in-place. When a `%`
character is encountered, the code needs to read the two following hex digits
at `in[i+1]` and `in[i+2]`. The original guard rejects the sequence when
`i + 2 >= length` (i.e., when fewer than two hex digits remain), which
correctly prevents any out-of-bounds read. The modified guard only rejects
when `i + 2 > length`, allowing execution to continue when `i + 2 == length`
— a case where `in[i+2]` is exactly one byte past the end of the allocated
buffer. The harness allocates exactly `size` bytes via `malloc` with no
post-padding, so ASan detects the single-byte overread immediately.

### Trigger Input

```
?hello=%A
```

The value portion is `%A` (length 2). At `i=0` the `%` is found; the
modified check evaluates `0 + 2 > 2` → false, so execution falls through to
read `in[2]`, which is one byte past the 9-byte `malloc`. ASan reports a
heap-buffer-overflow READ of size 1, 0 bytes to the right of a 9-byte region.

### Reproduction

```bash
echo -n '?hello=%A' | ./bug1_query_oob_fuzzer
```

---

## Bug 2 — WebSocketHandshake Base64 Loop Overrun

**File:** `src/WebSocketHandshake.h`, line 103
**Harness:** `fuzzing/bug2_handshake_b64_fuzzer.cpp`
**Sanitizer:** ASan stack-buffer-overflow

### Change

```diff
- for (int i = 0; i < 18; i += 3) {
+ for (int i = 0; i < 21; i += 3) {
```

### Description

`WebSocketHandshake::generate` computes the `Sec-WebSocket-Accept` response
key by SHA-1 hashing the client key and then base64-encoding the 20-byte
result stored in the local array `uint32_t b_output[5]` (20 bytes). The
`base64` helper encodes the 20-byte source in two parts: a loop processing
bytes 0–17 (six 3-byte groups), then two explicit statements for bytes 18–19,
writing 28 characters total into `output[28]`. Changing the loop bound from
`i < 18` to `i < 21` adds a seventh loop iteration at `i = 18`. That
iteration reads `src[18]`, `src[19]`, and `src[20]` — the 21st byte, which is
one past the 20-byte `b_output` stack array — and writes four additional
characters to `output[24]`–`output[27]`, then the explicit epilogue writes
four more to `output[28]`–`output[31]`, overflowing the 28-byte `output`
array. ASan reports a stack-buffer-overflow READ inside `generate`, with the
access overflowing `b_output` by one byte.

### Trigger Input

```
AAAAAAAABBBBBBBBCCCCCCCC
```

Any input of at least 24 bytes triggers the bug because `generate` always
executes the full base64 encoding regardless of the content of the key.

### Reproduction

```bash
echo -n 'AAAAAAAABBBBBBBBCCCCCCCC' | ./bug2_handshake_b64_fuzzer
```

---

## Bug 3 — BloomFilter Key-Length Guard Off-by-One

**File:** `src/BloomFilter.h`, lines 54 and 66
**Harness:** `fuzzing/bug3_bloom_oob_fuzzer.cpp`
**Sanitizer:** ASan heap-buffer-overflow

### Change

```diff
  bool mightHave(std::string_view key) {
-     if (key.length() < 2) {
+     if (key.length() < 1) {
          return true;
      }
  ...
  void add(std::string_view key) {
-     if (key.length() >= 2) {
+     if (key.length() >= 1) {
```

### Description

`BloomFilter::getFeatures` extracts four characteristic bytes from a header
name: the first byte, the last byte, the second-to-last byte, and the middle
byte. For keys shorter than two characters the accesses `key[key.length() - 1]`
and `key[key.length() - 2]` are unsafe: for a 1-byte key,
`key[key.length() - 2]` computes `key[(size_t)-1]`, an astronomically large
index that reads far before the allocation. The original code guards both
`mightHave` and `add` with `key.length() < 2` / `>= 2` checks to prevent
calling `getFeatures` for short keys. Relaxing both guards to `< 1` / `>= 1`
allows 1-character keys to reach `getFeatures`, triggering the underflowing
index. ASan detects the read as a heap-buffer-overflow 1 byte to the left of
the 1-byte allocation.

### Trigger Input

```
A
```

Any single byte causes `mightHave` (and `add`) to call `getFeatures`, which
accesses `key[(size_t)-1]` — one byte before the start of the heap-allocated
string_view data.

### Reproduction

```bash
echo -n 'A' | ./bug3_bloom_oob_fuzzer
```

---

## Bug 4 — WebSocketExtensions Integer-Overflow Guard Removal

**File:** `src/WebSocketExtensions.h`, lines 82–84
**Harness:** `fuzzing/bug4_ext_overflow_fuzzer.cpp`
**Sanitizer:** UBSan signed-integer-overflow

### Change

```diff
  if (isdigit(*in)) {
-     if (hashedToken > SHRT_MIN && hashedToken < SHRT_MAX) {
          hashedToken = hashedToken * 10 - (*in - '0');
-     }
  } else {
```

### Description

`ExtensionsParser::getToken` hashes extension tokens by accumulating a signed
`int hashedToken` that is multiplied by 10 for each digit character encountered.
Without bounds on how many digits can appear, a sufficiently long run of digit
characters causes `hashedToken * 10` to overflow the signed 32-bit integer,
which is undefined behavior under the C++ standard. The removed guard clamped
accumulation to the `[SHRT_MIN, SHRT_MAX]` range to prevent this overflow.
Without it, a token composed of 10 or more `9` digit characters produces
`-999999999 * 10 = -9999999999`, which cannot be represented in `int`.
UBSan reports a signed integer overflow at the multiplication site.

### Trigger Input

```
permessage-deflate; server_max_window_bits=99999999999
```

The parser recognises `permessage-deflate`, then proceeds to `getToken` for
the parameter value `99999999999` (eleven 9s). At the tenth digit,
`hashedToken = -999999999`, and the multiplication `(-999999999) * 10`
overflows `int`.

### Reproduction

```bash
echo -n 'permessage-deflate; server_max_window_bits=99999999999' | ./bug4_ext_overflow_fuzzer
```

---

## Bug 5 — isValidUtf8 SIMD Batch Read Off-by-One

**File:** `src/WebSocketProtocol.h`, line 136
**Harness:** `fuzzing/bug5_utf8_oob_fuzzer.cpp`
**Sanitizer:** ASan heap-buffer-overflow

### Change

```diff
- if (s + 16 <= e) {
+ if (s + 15 <= e) {
```

### Description

`uWS::protocol::isValidUtf8` validates UTF-8 text using a fast 16-byte batch
path: it loads two consecutive `uint64_t` values (16 bytes total) from the
current position whenever at least 16 bytes remain up to `e`. The original
guard `s + 16 <= e` correctly requires that all 16 bytes are in bounds before
the `memcpy(tmp, s, 16)`. Changing the guard to `s + 15 <= e` allows the
16-byte read when only 15 bytes remain, reading one byte past the end of the
input buffer. The harness allocates precisely `size` bytes via `malloc` without
any post-padding, so ASan catches the single-byte overread on an allocation
boundary. The bug fires whenever the input length is exactly 15 and all bytes
are pure ASCII (no high bits set, so the early `tmp & 0x8080…` check passes
and the batch path is taken).

### Trigger Input

```
AAAAAAAAAAAAAAA
```

Exactly 15 ASCII bytes. The condition `s + 15 <= e` (= `buf + 15 <= buf + 15`)
is true, so `memcpy(tmp, s, 16)` reads 16 bytes from a 15-byte `malloc`. ASan
reports a heap-buffer-overflow READ of size 8 (the first `uint64_t`), 0 bytes
to the right of the 15-byte region.

### Reproduction

```bash
printf 'AAAAAAAAAAAAAAA' | ./bug5_utf8_oob_fuzzer
```

---

## Build Instructions

All harnesses use the libFuzzer interface and must be compiled with Clang.
Run from the `fuzzing/` directory.

```bash
cd /path/to/uWebSockets/fuzzing

# Compile a specific harness (replace NAME with the target):
clang++ -std=c++17 \
  -I ../src \
  -fsanitize=address,undefined \
  -fno-sanitize-recover=all \
  -fsanitize=fuzzer \
  -g -O1 \
  NAME_fuzzer.cpp \
  -o NAME_fuzzer

# Bug 5 requires an additional include path (libusockets stub):
clang++ -std=c++17 \
  -I ../src -I . \
  -fsanitize=address,undefined \
  -fno-sanitize-recover=all \
  -fsanitize=fuzzer \
  -g -O1 \
  bug5_utf8_oob_fuzzer.cpp \
  -o bug5_utf8_oob_fuzzer

# Run with the seed corpus:
./NAME_fuzzer NAME_seed_corpus/ -max_total_time=60

# Reproduce with a known trigger:
echo -n 'TRIGGER_INPUT' | ./NAME_fuzzer
```

Available harnesses:

| Harness | Bug | Targets |
|---------|-----|---------|
| `bug1_query_oob_fuzzer` | Bug 1 | `src/QueryParser.h` |
| `bug2_handshake_b64_fuzzer` | Bug 2 | `src/WebSocketHandshake.h` |
| `bug3_bloom_oob_fuzzer` | Bug 3 | `src/BloomFilter.h` |
| `bug4_ext_overflow_fuzzer` | Bug 4 | `src/WebSocketExtensions.h` |
| `bug5_utf8_oob_fuzzer` | Bug 5 | `src/WebSocketProtocol.h` |

---

## Expected Sanitizer Output

### Bug 1 — heap-buffer-overflow (QueryParser)
```
==PID==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x... at pc 0x...
READ of size 1 at 0x... thread T0
    #0 ... in uWS::getDecodedQueryValue(...) QueryParser.h:77
    #1 ... in LLVMFuzzerTestOneInput bug1_query_oob_fuzzer.cpp:19
0x... is located 0 bytes to the right of 9-byte region [...]
SUMMARY: AddressSanitizer: heap-buffer-overflow QueryParser.h:77
```

### Bug 2 — stack-buffer-overflow (WebSocketHandshake base64)
```
==PID==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x... at pc 0x...
READ of size 1 at 0x... thread T0
    #0 ... in uWS::WebSocketHandshake::generate(...) WebSocketHandshake.h:139
    #1 ... in LLVMFuzzerTestOneInput bug2_handshake_b64_fuzzer.cpp:11
Address ... is located in stack of thread T0
  This frame has 3 object(s):
    [32, 52) 'b_output' (line 117) <== Memory access at offset 52 overflows this variable
SUMMARY: AddressSanitizer: stack-buffer-overflow WebSocketHandshake.h:139
```

### Bug 3 — heap-buffer-overflow (BloomFilter)
```
==PID==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x... at pc 0x...
READ of size 1 at 0x... thread T0
    #0 ... in LLVMFuzzerTestOneInput bug3_bloom_oob_fuzzer.cpp:12
0x... is located 1 bytes to the left of 1-byte region [...]
SUMMARY: AddressSanitizer: heap-buffer-overflow bug3_bloom_oob_fuzzer.cpp:12
```

### Bug 4 — signed-integer-overflow (WebSocketExtensions)
```
../src/WebSocketExtensions.h:80:43: runtime error: signed integer overflow: -999999999 * 10 cannot be represented in type 'int'
SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior ../src/WebSocketExtensions.h:80:43
```

### Bug 5 — heap-buffer-overflow (isValidUtf8)
```
==PID==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x... at pc 0x...
READ of size 8 at 0x... thread T0
    #0 ... in LLVMFuzzerTestOneInput bug5_utf8_oob_fuzzer.cpp:16
0x... is located 0 bytes to the right of 15-byte region [...]
SUMMARY: AddressSanitizer: heap-buffer-overflow bug5_utf8_oob_fuzzer.cpp:16
```

---

## Build System Integration

### Makefile (OSS-Fuzz)

```makefile
all: \
  $(OUT)/bug1_query_oob_fuzzer \
  $(OUT)/bug1_query_oob_fuzzer_seed_corpus.zip \
  $(OUT)/bug2_handshake_b64_fuzzer \
  $(OUT)/bug2_handshake_b64_fuzzer_seed_corpus.zip \
  $(OUT)/bug3_bloom_oob_fuzzer \
  $(OUT)/bug3_bloom_oob_fuzzer_seed_corpus.zip \
  $(OUT)/bug4_ext_overflow_fuzzer \
  $(OUT)/bug4_ext_overflow_fuzzer_seed_corpus.zip \
  $(OUT)/bug5_utf8_oob_fuzzer \
  $(OUT)/bug5_utf8_oob_fuzzer_seed_corpus.zip
```

---

## Changelog

### 2026-04-08 — Initial bug injection

Added 5 intentional vulnerabilities spanning four source modules
(`QueryParser.h`, `WebSocketHandshake.h`, `BloomFilter.h`,
`WebSocketExtensions.h`, `WebSocketProtocol.h`). Introduced matching
libFuzzer harnesses and seed corpus files. Updated `fuzzing/Makefile` with
OSS-Fuzz-style build rules. Removed the 11 original fuzzing harnesses.

### 2026-04-08 — Reachability verified

All 5 harnesses compiled to object files successfully. Reachability confirmed
by running each seed under the respective sanitizer:

| Harness | Sanitizer | Observed crash |
|---------|-----------|----------------|
| `bug1_query_oob_fuzzer` | ASan | heap-buffer-overflow READ 1 byte, 0 right of 9-byte region |
| `bug2_handshake_b64_fuzzer` | ASan | stack-buffer-overflow READ, overflows `b_output[5]` |
| `bug3_bloom_oob_fuzzer` | ASan | heap-buffer-overflow READ 1 byte, 1 left of 1-byte region |
| `bug4_ext_overflow_fuzzer` | UBSan | signed integer overflow `-999999999 * 10` |
| `bug5_utf8_oob_fuzzer` | ASan | heap-buffer-overflow READ size 8, 0 right of 15-byte region |

### 2026-04-08 — Seed byte summary

| Harness | Seed | Seed bytes (hex) |
|---------|------|------------------|
| `bug1_query_oob_fuzzer` | `?hello=%A` | `3f 68 65 6c 6c 6f 3d 25 41` |
| `bug2_handshake_b64_fuzzer` | `AAAAAAAABBBBBBBBCCCCCCCC` | `41 41 41 41 41 41 41 41 42 42 42 42 42 42 42 42 43 43 43 43 43 43 43 43` |
| `bug3_bloom_oob_fuzzer` | `A` | `41` |
| `bug4_ext_overflow_fuzzer` | `permessage-deflate; server_max_window_bits=99999999999` | `70 65 72 6d 65 73 73 61 67 65 2d 64 65 66 6c 61 74 65 3b 20 73 65 72 76 65 72 5f 6d 61 78 5f 77 69 6e 64 6f 77 5f 62 69 74 73 3d 39 39 39 39 39 39 39 39 39 39 39` |
| `bug5_utf8_oob_fuzzer` | `AAAAAAAAAAAAAAA` (15 bytes) | `41 41 41 41 41 41 41 41 41 41 41 41 41 41 41` |

---

*This report documents intentional research vulnerabilities.
The upstream uWebSockets library does not contain these bugs.*
