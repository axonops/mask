# Performance

`mask` is designed to run on the hot path of a log, trace, or audit stream — every rule is built to one allocation per call (the result string) and most rules complete in under 200 ns. This document captures representative figures so you can budget for them.

## TL;DR

- Every built-in rule allocates exactly one string per call (the result), except `full_redact`, `nullify`, and a handful of fail-closed paths that return constants or empty strings — those are zero-allocation.
- Typical structural-redaction rules (`email_address`, `us_ssn`, `phone_number`, `payment_card_pan`, …) run in 50–200 ns/op on an Apple M2 with 16–48 bytes/op.
- Crypto primitives (`deterministic_hash`) run in roughly 500 ns/op unsalted, 800 ns/op with HMAC. Algorithm choice changes the constant factor (SHA-512 and SHA3 are 1.5–2× slower than SHA-256).
- The regex factory (`ReplaceRegexFunc`) is the most expensive masker — pattern-dependent, but expect ~25 µs/op on a 1000-rune input with ~11 allocations from `regexp.ReplaceAllStringFunc`. Use it where you actually need regex; otherwise reach for a primitive.
- Fail-closed paths are uniformly the same order of magnitude as the happy path; failing fast does not cost extra.

## Methodology

Numbers below are taken from `make bench` on an Apple M2, Go 1.26.3, single-thread (no `-cpu` override). They are illustrative — your hardware, kernel scheduler, and concurrent load will move the absolute numbers. The ratios between rules are stable. CI runs the same benchmarks via `make bench-ci` and the `Benchmark regression guard` workflow fails the PR if any rule regresses by more than the configured tolerance, so a `git bisect` against `bench.txt` is sound for tracking down regressions.

Reproduce on your own machine:

```sh
make bench
```

For comparable numbers between runs, pin CPU frequency and run multiple times:

```sh
go test -bench=. -benchmem -benchtime=3s -count=5 -run=^$ ./...
```

## Representative figures (Apple M2)

### Utility primitives

| Benchmark | ns/op | B/op | allocs/op |
|---|---:|---:|---:|
| `FullRedact` (constant return) | 0.30 | 0 | 0 |
| `KeepFirstN` (16 runes) | 63 | 16 | 1 |
| `KeepFirstN` (1000 runes) | 3,381 | 1,024 | 1 |
| `KeepLastN` (16 runes) | 67 | 16 | 1 |
| `KeepFirstLast` (16 runes) | 66 | 16 | 1 |
| `PreserveDelimiters` (email) | 121 | 24 | 1 |
| `ReducePrecision` (numeric short) | 37 | 16 | 1 |
| `SameLengthMask` (1000 runes) | 3,311 | 1,024 | 1 |

### Deterministic hashing

| Benchmark | ns/op | B/op | allocs/op |
|---|---:|---:|---:|
| `DeterministicHash` SHA-256 (1000 runes) | 533 | 1,048 | 2 |
| `DeterministicHash` SHA-256 keyed (1000 runes) | 807 | 1,584 | 9 |
| `DeterministicHash` SHA-512 (1000 runes) | 847 | 1,048 | 2 |
| `DeterministicHash` SHA3-256 (1000 runes) | 1,404 | 1,056 | 2 |

The salted path's extra allocations are the HMAC inner/outer state — they do not scale with input size.

### Domain rules — identity

| Rule | ns/op | B/op | allocs/op |
|---|---:|---:|---:|
| `email_address` | 55 | 24 | 1 |
| `person_name` (short) | 69 | 8 | 1 |
| `given_name` | 52 | 8 | 1 |
| `family_name` | 51 | 8 | 1 |
| `street_address` (short) | 99 | 16 | 1 |
| `date_of_birth` ISO | 56 | 16 | 1 |
| `date_of_birth` slash | 58 | 16 | 1 |
| `username` | 61 | 16 | 1 |
| `passport_number` | 69 | 16 | 1 |

### Domain rules — financial / health

| Rule | ns/op | B/op | allocs/op |
|---|---:|---:|---:|
| `payment_card_pan` (16 digits) | 135 | 16 | 1 |
| `payment_card_pan` dashed | 161 | 24 | 1 |
| `payment_card_cvv` | 32 | 8 | 1 |
| `iban` compact | 138 | 24 | 1 |
| `iban` spaced | 163 | 32 | 1 |
| `swift_bic` (8 chars) | 57 | 8 | 1 |
| `uk_sort_code` | 88 | 8 | 1 |
| `medical_record_number` (prefixed) | 76 | 16 | 1 |
| `health_plan_beneficiary_id` | 76 | 16 | 1 |

### Domain rules — country-specific identifiers

| Rule | ns/op | B/op | allocs/op |
|---|---:|---:|---:|
| `us_ssn` | 76 | 16 | 1 |
| `uk_nino` | 64 | 16 | 1 |
| `ca_sin` | 75 | 16 | 1 |
| `in_aadhaar` | 88 | 16 | 1 |
| `br_cpf` | 92 | 16 | 1 |
| `br_cnpj` | 117 | 24 | 1 |
| `mx_curp` | 99 | 24 | 1 |
| `cn_resident_id` | 87 | 24 | 1 |
| `za_national_id` | 65 | 16 | 1 |

### Domain rules — technology

| Rule | ns/op | B/op | allocs/op |
|---|---:|---:|---:|
| `ipv4_address` | 49 | 16 | 1 |
| `ipv6_address` (full) | 198 | 48 | 1 |
| `ipv6_address` (compressed) | 66 | 16 | 1 |
| `mac_address` (colon) | 53 | 24 | 1 |
| `mac_address` (Cisco dotted) | 50 | 16 | 1 |
| `hostname` | 97 | 24 | 1 |
| `url` | 264 | 192 | 2 |
| `url` (long) | 2,013 | 1,104 | 3 |
| `url_credentials` | 337 | 240 | 3 |
| `api_key` | 103 | 24 | 1 |
| `bearer_token` | 53 | 24 | 1 |
| `jwt_token` | 131 | 24 | 1 |
| `password` | 45 | 8 | 1 |
| `password` (empty input) | 14 | 0 | 0 |
| `connection_string` | 385 | 256 | 3 |
| `connection_string` (secret query) | 455 | 336 | 3 |
| `database_dsn` | 83 | 48 | 1 |
| `database_dsn` (tcp6) | 85 | 48 | 1 |
| `uuid` | 130 | 48 | 1 |

The URL family is the most expensive group because each call routes through `net/url.Parse` and re-encodes path segments. The cost is roughly proportional to URL length; the long-URL benchmark above uses a 1000-byte input.

### Domain rules — telecom and location

| Rule | ns/op | B/op | allocs/op |
|---|---:|---:|---:|
| `phone_number` E.164 | 91 | 16 | 1 |
| `phone_number` US local | 102 | 16 | 1 |
| `phone_number` (long) | 190 | 48 | 1 |
| `phone_number` `00`-prefix spaced | 88 | 16 | 1 |
| `mobile_phone_number` (alias) | 90 | 16 | 1 |
| `imei` | 81 | 16 | 1 |
| `imsi` | 77 | 16 | 1 |
| `msisdn` | 71 | 16 | 1 |
| `postal_code` UK | 53 | 8 | 1 |
| `postal_code` UK spaceless | 51 | 8 | 1 |
| `postal_code` US | 51 | 8 | 1 |
| `geo_coordinates` | 78 | 24 | 1 |

### Regex masking

| Benchmark | ns/op | B/op | allocs/op |
|---|---:|---:|---:|
| `ReplaceRegexFunc` (1000 rune input) | 24,673 | 4,628 | 11 |

Regex is the most expensive path. The cost is dominated by `regexp.ReplaceAllStringFunc` rather than anything `mask` adds. Compile the regex once at init via `ReplaceRegexFunc` (the library does); never recompile per call. For predictable hot-path masking of common shapes, prefer a primitive or a domain rule.

## What drives the cost

Reading the numbers above, three things move the needle:

1. **Input length.** Most rules walk the input once. A 1000-rune input takes roughly 50× longer than a 20-rune input — see the `_long` variants of `street_address`, `medical_record_number`, `phone_number`, `url`, and `api_key`.
2. **Allocation profile.** The library does not reuse buffers across calls — every `Apply` returns a fresh string. The 1-allocation contract means the result string is the only thing allocated; `strings.Builder` is used internally and sized correctly so no growth-and-copy happens on the typical input. Output is sized via `safeRuneLen(c)` so multi-byte mask characters do not blow up the buffer.
3. **Cryptographic primitives.** `deterministic_hash` is the only rule that uses `crypto/*` packages and accordingly the only one that runs in the hundreds-of-nanoseconds-to-low-microseconds range. Algorithm choice changes the constant factor; switching from SHA-256 to SHA3-256 roughly doubles the per-call cost.

`net/url.Parse` is the second-most-expensive contributor (URL family). Avoid the `url` rule on critical hot paths if you control the input shape — a custom `RuleFunc` that does targeted byte-level redaction is roughly 5–10× faster.

## Concurrent use

The library does not lock on the hot path. After registration completes, `Apply` is a lock-free read against the published rule registry, and individual rules are stateless pure functions. You can call `Apply` from any number of goroutines without measurable contention. The benchmarks above are single-threaded; multi-threaded throughput scales close to linearly with cores for rules that do not contend on the runtime's memory allocator.

If you are benchmarking in your own service, register your custom rules at `TestMain` time, then loop the benchmark over `Apply` without re-registering. The init cost (`Once`-guarded built-in registration) is amortised across all calls in long-running processes and does not appear in the steady-state benchmarks above.

## Allocation regression guard

Per-rule allocations are pinned via the project's benchmark regression guard. The CI workflow `Benchmark regression guard` re-runs the same benchmarks shown here against the PR's branch and fails the build if any rule allocates more than the recorded baseline. The baseline lives at [`bench.txt`](../bench.txt) — read that file to see the canonical numbers and whether they have drifted recently.

For a rule you are implementing yourself, follow the pattern:

```go
func BenchmarkApply_my_custom_rule(b *testing.B) {
    b.ReportAllocs()
    for i := 0; i < b.N; i++ {
        _ = mask.Apply("my_custom_rule", "representative input")
    }
}
```

`-benchmem` is implied by `b.ReportAllocs()`. Aim for 1 alloc/op (the result string); anything higher means the rule is calling `[]byte(s)` or similar in its hot path and is worth refactoring.

## Further reading

- [`bench.txt`](../bench.txt) — pinned per-rule numbers; updated whenever the benchmark regression guard re-baselines.
- [`docs/extending.md`](./extending.md) — how to write custom rules that match the library's per-call allocation profile.
- [`docs/hashing.md`](./hashing.md) — algorithm trade-offs and the dual-read pattern for salt rotation.
