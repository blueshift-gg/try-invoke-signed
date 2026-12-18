# try-invoke-signed

A prototype of `sol_try_invoke_signed_v2` for Agave 4.5.1, tested with Mollusk 0.18.1.

`sol_try_invoke_signed_v2` follows the convention of `sol_invoke_signed_v2`, with these differences:

- It takes a compute-unit sub-meter.
- It can only be called from a top-level instruction.
- If the callee fails, it rolls back every account the callee could change and returns `Err`.

Discussion: https://github.com/solana-foundation/solana-improvement-documents/discussions/755

## Semantics

- **Calling it.** Only a top-level instruction (stack height 1) may call it. Asking for more compute units than remain aborts the transaction.
- **Before the call.** Writable accounts are checkpointed copy-on-write. The checkpoint saves lamports, data, owner, the resize budget, return data and the trace length.
- **When the callee fails:**
  - Everything in the checkpoint is restored and the whole sub-meter is charged.
  - The callee's logs, events and inner instructions are dropped.
  - The log byte limit and its truncation flag are restored.
  - Trace entries already used still count against the 64-entry trace limit.
- **When the callee succeeds:**
  - Unused compute units are refunded.
  - The try still fails and rolls back if either of these is true:
    - the callee broke a rent rule, using the same check as the SVM's `check_transitions`;
    - an account grew past the space reserved in the caller's view of it.
- **Allowed and banned callees.** The system program is allowed inside a try. The upgradeable loader is banned, because rolling back a loader instruction would leave the program cache out of sync with the accounts.
- **What the caller sees.** The caller's own writes, both before and after the try, are kept.
- **Logs.** A try adds two lines to the standard log format:

  ```
  Program <caller> invoke [1]
  Program <caller> try invoke [1]     <- always logged; survives a rollback
  Program <callee> invoke [2]         <- on success, the callee's logs follow,
  ...                                    identical to a plain CPI's
  Program <callee> success
  ```

  ```
  Program <caller> invoke [1]
  Program <caller> try invoke [1]
  Program <callee> try failed         <- on failure, the only callee line
  ```

  Neither line matches the `Program <id> invoke [N]` form, so existing log parsers that track the call stack skip them. A failed try leaves no `Program data:` events behind, including events from nested calls that succeeded inside it.
- **Feature gate.** The syscall is treated as always active. A real rollout needs its own feature gate.

## Layout

| Path | Contents |
| --- | --- |
| `runtime.patch` | The change, as a diff against the upstream crates |
| `vendor/` | Patched `solana-program-runtime`, `solana-syscalls`, `solana-transaction-context`, `mollusk-svm` and `mollusk-svm-result` |
| `try-invoke/` | The `#[must_use]` Rust wrapper that returns a `Result` |
| `programs/try-probe/` | A test program that can produce every failure mode |
| `harness/tests/try_invoke.rs` | Behaviour tests (20) |
| `harness/tests/attacks.rs` | Consensus, rollback and log attacks (15) |
| `results/` | Result files from the runs below |

## Running

The vendored 4.5.1 crates require Rust 1.99.1 or newer.

```sh
cargo build-sbf --manifest-path programs/try-probe/Cargo.toml
cargo test -p harness --release
```

## Results

All 35 tests pass on each machine:

| Machine | sBPF execution |
| --- | --- |
| macOS arm64 | interpreter |
| macOS x86_64 under Rosetta | JIT |
| Linux x86_64, native | JIT |

### Failure matrix

- The probe makes the callee fail in 35 different ways, covering:
  - program errors and panics;
  - running out of compute;
  - VM faults (memory access, stack and heap);
  - call depth and reentrancy;
  - privilege escalation;
  - unbalanced lamports;
  - changes to accounts the callee doesn't own or that are read-only;
  - realloc limits;
  - oversized return data;
  - bad CPI pointers and seeds;
  - invoking a non-program account;
  - system program errors and missing signatures;
  - rent and resize-budget violations;
  - the loader ban.
- Each mode runs with and without direct mapping, giving 70 rows.
- Every failure is caught and fully rolled back.
- Every failure costs exactly 101,067 CU at `max_cu = 100_000`.
- All three machines produce byte-identical matrices (`results/attack-matrix-*.json`).

### Random sequences

300 random sequences of tries, mixing successes and failures, keep exactly the successful tries' changes. Each failure costs `max_cu` plus the same fixed overhead.

### Program cache

To see why the loader ban matters, remove it and run this transaction:

1. A try whose callee calls loader-v3 `Close` on a third program, then fails.
2. An instruction that calls that third program.

The rollback restores the program's accounts, but the cache keeps the `Closed` entry. So step 2 fails with "Program is not deployed", even though the accounts say the program is deployed.

That would fork nodes that keep the cache entry from nodes that reload the program from its accounts. With the ban in place, step 2 succeeds. Both runs' logs are in `results/cache-desync-*.json`.

### Logs and events

The probe's callee logs a message, emits a `sol_log_data` event, and self-CPIs into a call that does the same.

- **A mixed sequence.** For a run of success, failure, success, the transaction's full log is checked line by line. It shows both successful tries' messages and events, and only the `try failed` marker for the failure.
- **Matches a plain CPI.** A successful try logs exactly what a plain CPI does, plus the `try invoke` line.
- **Log limit.**
  - A failed callee that logs past the 10 KB limit leaves no `Log truncated` behind, so later tries still log their events.
  - If a later try then fills the log again, `Log truncated` is reported once.

### Mutation checks

Removing any one of these makes at least one test fail:

- the account restore;
- the lamport-delta restore;
- the return-data restore;
- the resize-budget restore;
- the log truncation;
- the log-limit flag restore;
- the loader ban.

## Open questions for the SIMD

A second client implementation could reasonably choose differently on these points, so the SIMD should state them:

- Which errors abort the transaction and which return `Err`.
- The order of the checks when a try starts.
- Which reverted CPIs count toward the 64-entry trace limit.
- That a failed callee can use up the trace-limit budget left for later plain CPIs.

## Not covered

- The full `solana-svm` transaction processor; only Mollusk is tested.
- ABIv2.
- Firedancer.
