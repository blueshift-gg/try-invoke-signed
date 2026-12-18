//! Attempts to break `sol_try_invoke_signed_v2`: every way a callee can fail, compute unit edge
//! cases, caller memory around a rollback, the transaction-wide resize budget, and the program
//! cache.
//!
//! Every test runs with and without direct mapping of account data.

use {
    mollusk_svm::{
        Mollusk,
        program::{
            create_program_account_loader_v3, keyed_account_for_bpf_loader_v3_program,
            keyed_account_for_system_program,
        },
        result::{InstructionResult, ProgramResult, types::TransactionResult},
    },
    serde_json::json,
    solana_account::Account,
    solana_instruction::{AccountMeta, Instruction},
    solana_pubkey::Pubkey,
    solana_svm_log_collector::LogCollector,
    try_probe::*,
};

const ELF_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/deploy/try_probe.so");
const A_LAMPORTS: u64 = 10_000_000;
const B_LAMPORTS: u64 = 10_000_000;
const USER_LAMPORTS: u64 = 100_000_000_000;
const A_DATA_LEN: usize = 64;
const MAX_CU: u64 = 100_000;
const MODES: [bool; 2] = [true, false];
/// Caller-side instructions that turn the try's status into a Result
const CALLER_RESULT_CU: u64 = 6;

#[derive(Clone, Copy, Default)]
struct Options {
    direct_mapping: bool,
    /// The caller tries itself, so A and B are owned by the caller.
    self_try: bool,
    /// Caller index 7 is a third program X (writable) and index 9 is its program data.
    with_target_program: bool,
    a_data_len: Option<usize>,
    a_lamports: Option<u64>,
}

struct Env {
    mollusk: Mollusk,
    caller: Pubkey,
    callee: Pubkey,
    target: Pubkey,
    state: Pubkey,
    a: Pubkey,
    b: Pubkey,
    user: Pubkey,
    program_data: Pubkey,
    options: Options,
}

impl Env {
    fn new(options: Options) -> Self {
        let mut mollusk = Mollusk::default();
        if !options.direct_mapping {
            let mut feature_set = mollusk.feature_set().clone();
            feature_set.account_data_direct_mapping = false;
            feature_set.virtual_address_space_adjustments = false;
            mollusk.set_feature_set(feature_set);
        }
        // loader-v3 Close refuses programs deployed in the current slot.
        mollusk.warp_to_slot(10);
        let elf = std::fs::read(ELF_PATH).expect("run `cargo build-sbf` in programs/try-probe");
        let loader = solana_sdk_ids::bpf_loader_upgradeable::id();
        let caller = Pubkey::new_unique();
        let callee = if options.self_try {
            caller
        } else {
            Pubkey::new_unique()
        };
        let target = Pubkey::new_unique();
        mollusk.add_program_with_loader_and_elf(&caller, &loader, &elf);
        mollusk.add_program_with_loader_and_elf(&callee, &loader, &elf);
        mollusk.add_program_with_loader_and_elf(&target, &loader, &elf);
        mollusk.logger = Some(LogCollector::new_ref());
        mollusk.config.panic = false;
        let program_data = if options.with_target_program {
            Pubkey::find_program_address(&[target.as_ref()], &loader).0
        } else {
            Pubkey::new_unique()
        };
        Self {
            mollusk,
            caller,
            callee,
            target,
            state: Pubkey::new_unique(),
            a: Pubkey::new_unique(),
            b: Pubkey::new_unique(),
            user: Pubkey::new_unique(),
            program_data,
            options,
        }
    }

    fn metas(&self) -> Vec<AccountMeta> {
        let index_7 = if self.options.with_target_program {
            AccountMeta::new(self.target, false)
        } else {
            AccountMeta::new_readonly(self.caller, false)
        };
        vec![
            AccountMeta::new(self.state, false),
            AccountMeta::new_readonly(self.callee, false),
            AccountMeta::new(self.a, false),
            AccountMeta::new(self.b, false),
            AccountMeta::new_readonly(self.callee, false),
            AccountMeta::new(self.user, true),
            AccountMeta::new_readonly(solana_sdk_ids::system_program::id(), false),
            index_7,
            AccountMeta::new_readonly(solana_sdk_ids::bpf_loader_upgradeable::id(), false),
            AccountMeta::new(self.program_data, false),
        ]
    }

    fn accounts(&self) -> Vec<(Pubkey, Account)> {
        let owned = |owner: Pubkey, lamports: u64, len: usize| Account {
            lamports,
            data: vec![0; len],
            owner,
            executable: false,
            rent_epoch: 0,
        };
        let a_len = self.options.a_data_len.unwrap_or(A_DATA_LEN);
        let mut accounts = vec![
            (self.state, owned(self.caller, 10_000_000, state::ATTACK_LEN)),
            (self.callee, create_program_account_loader_v3(&self.callee)),
            (
                self.a,
                owned(self.callee, self.options.a_lamports.unwrap_or(A_LAMPORTS), a_len),
            ),
            (self.b, owned(self.callee, B_LAMPORTS, 0)),
            (self.user, owned(solana_sdk_ids::system_program::id(), USER_LAMPORTS, 0)),
            keyed_account_for_system_program(),
            keyed_account_for_bpf_loader_v3_program(),
            (self.program_data, program_data_account(self.user)),
        ];
        if !self.options.self_try {
            accounts.push((self.caller, create_program_account_loader_v3(&self.caller)));
        }
        if self.options.with_target_program {
            accounts.push((self.target, create_program_account_loader_v3(&self.target)));
        }
        accounts
    }

    fn clear_logs(&self) {
        if let Some(logger) = &self.mollusk.logger {
            logger.borrow_mut().messages.clear();
            logger.borrow_mut().bytes_written = 0;
            logger.borrow_mut().limit_warning = false;
        }
    }

    /// Runs several instructions as one transaction, sharing one program cache.
    fn run_transaction(&self, ixs: &[Instruction]) -> TransactionResult {
        self.clear_logs();
        self.mollusk
            .process_transaction_instructions(ixs, &self.accounts(), None)
    }

    fn ix(&self, data: Vec<u8>) -> Instruction {
        Instruction::new_with_bytes(self.caller, &data, self.metas())
    }

    fn run(&self, data: Vec<u8>) -> InstructionResult {
        self.clear_logs();
        self.mollusk.process_instruction(&self.ix(data), &self.accounts())
    }

    fn try_data(max_cu: u64, flags: u8, inner: &[u8]) -> Vec<u8> {
        let mut data = vec![OP_TRY];
        data.extend_from_slice(&max_cu.to_le_bytes());
        data.push(flags);
        data.extend_from_slice(inner);
        data
    }

    fn try_(&self, max_cu: u64, flags: u8, inner: &[u8]) -> InstructionResult {
        self.run(Self::try_data(max_cu, flags, inner))
    }

    fn try_seq_data(steps: &[(u64, &[u8])]) -> Vec<u8> {
        let mut data = vec![OP_TRY_SEQ, steps.len() as u8];
        for (max_cu, inner) in steps {
            data.extend_from_slice(&max_cu.to_le_bytes());
            data.push(inner.len() as u8);
            data.extend_from_slice(inner);
        }
        data
    }

    /// OP_TRY_SEQ_LOGGED: the caller logs a line before and after each try.
    fn try_seq_logged(&self, steps: &[(u64, &[u8])]) -> InstructionResult {
        let mut data = Self::try_seq_data(steps);
        data[0] = OP_TRY_SEQ_LOGGED;
        self.run(data)
    }

    /// Logs with compute unit amounts removed, so they can be compared exactly.
    fn logs_without_cu(&self) -> Vec<String> {
        self.logs()
            .into_iter()
            .map(|l| match l.find(" consumed ") {
                Some(i) => format!("{} consumed", &l[..i]),
                None => l,
            })
            .collect()
    }

    fn try_seq(&self, steps: &[(u64, &[u8])]) -> InstructionResult {
        self.run(Self::try_seq_data(steps))
    }

    fn invoke(&self, inner: &[u8]) -> InstructionResult {
        let mut data = vec![OP_INVOKE];
        data.extend_from_slice(inner);
        self.run(data)
    }

    fn logs(&self) -> Vec<String> {
        let logs = self
            .mollusk
            .logger
            .as_ref()
            .map(|l| l.borrow().messages.clone())
            .unwrap_or_default();
        logs.into_iter()
            .map(|l| {
                l.replace(&self.caller.to_string(), "caller")
                    .replace(&self.callee.to_string(), "callee")
                    .replace(&self.target.to_string(), "target")
            })
            .collect()
    }

    fn state_u64(&self, result: &InstructionResult, offset: usize) -> u64 {
        let data = &account(result, &self.state).data;
        u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap())
    }

    /// Every account but the caller's state is exactly as it was before the transaction.
    fn assert_untouched(&self, result: &InstructionResult, what: &str) {
        for (key, before) in self.accounts() {
            if key == self.state {
                continue;
            }
            assert_eq!(account(result, &key), &before, "{what}: account {key} changed");
        }
    }
}

/// A loader-v3 `ProgramData` account whose upgrade authority is `authority`.
fn program_data_account(authority: Pubkey) -> Account {
    let mut data = Vec::new();
    data.extend_from_slice(&3u32.to_le_bytes()); // UpgradeableLoaderState::ProgramData
    data.extend_from_slice(&0u64.to_le_bytes()); // slot
    data.push(1); // Some(upgrade_authority_address)
    data.extend_from_slice(authority.as_ref());
    data.extend_from_slice(&[0; 64]); // program bytes, never executed
    Account {
        lamports: 1_000_000_000,
        data,
        owner: solana_sdk_ids::bpf_loader_upgradeable::id(),
        executable: false,
        rent_epoch: 0,
    }
}

fn account<'a>(result: &'a InstructionResult, key: &Pubkey) -> &'a Account {
    &result
        .resulting_accounts
        .iter()
        .find(|(k, _)| k == key)
        .unwrap()
        .1
}

fn total_lamports(accounts: impl IntoIterator<Item = Account>) -> u128 {
    accounts.into_iter().map(|a| a.lamports as u128).sum()
}

fn assert_success(env: &Env, result: &InstructionResult, what: &str) {
    assert!(
        matches!(result.program_result, ProgramResult::Success),
        "{what}: {:?}\n{:#?}",
        result.program_result,
        env.logs()
    );
    let before = total_lamports(env.accounts().into_iter().map(|(_, a)| a));
    let after = total_lamports(result.resulting_accounts.iter().map(|(_, a)| a.clone()));
    assert_eq!(before, after, "{what}: lamports created or destroyed");
}

fn assert_only_marker_logged(env: &Env, what: &str) {
    let logs = env.logs();
    let mentions: Vec<_> = logs.iter().filter(|l| l.contains("callee")).collect();
    assert_eq!(mentions, vec!["Program callee try failed"], "{what}: {logs:#?}");
}

/// The callee failures under test, and the error each produces in a plain CPI.
const FAILURES: &[(u8, &str)] = &[
    (OP_WRITE_FLUSH_FAIL, "program returns an error"),
    (F_ABORT, "program panics"),
    (OP_BURN, "out of compute units in the VM"),
    (F_CU_IN_SYSCALL, "out of compute units in a syscall"),
    (OP_FAULT, "store into read-only program memory"),
    (F_FAULT_READ, "load from an unmapped address"),
    (F_HEAP_OOB, "store past the end of the heap"),
    (F_STACK_OVERFLOW, "VM call stack overflow"),
    (F_CALL_DEPTH, "CPI too deep"),
    (OP_REENTER, "reentrancy into the caller"),
    (OP_TRY_AT_DEPTH_2, "nested try"),
    (OP_FILL_TRACE, "instruction trace full"),
    (F_NESTED_FAIL, "failure at stack height 3"),
    (F_PRIV_WRITE, "CPI escalates write"),
    (F_PRIV_SIGN, "CPI escalates signer"),
    (F_BAD_CPI_POINTER, "CPI with an unmapped instruction"),
    (F_BAD_SEEDS, "CPI with a 33-byte seed"),
    (F_INVOKE_NON_PROGRAM, "CPI into a non-program"),
    (F_UNBALANCED, "mints a lamport, returns success"),
    (F_EXTERNAL_SPEND, "debits an account it doesn't own"),
    (F_EXTERNAL_DATA, "writes data it doesn't own"),
    (F_READONLY_DATA, "writes read-only data"),
    (F_READONLY_LAMPORTS, "credits a read-only account"),
    (F_OWNER_CHANGE, "changes owner of non-empty account"),
    (OP_REALLOC_FAIL, "grows A, then errors"),
    (F_REALLOC_TOO_BIG, "grows A past 10 KiB"),
    (F_RETURN_DATA_TOO_BIG, "1,025 bytes of return data"),
    (OP_RETURN_DATA_FAIL, "sets return data, then errors"),
    (OP_SYSTEM_TRANSFER_FAIL, "system transfer, then errors"),
    (F_SYSTEM_ERROR, "system transfer, insufficient funds"),
    (F_MISSING_SIGNATURE, "system transfer, missing signature"),
    (F_ALLOCATE, "system allocates 1 KiB, then errors"),
    (F_GROW_10K, "grows A by 10 KiB, then errors"),
    (OP_LOADER_SET_AUTHORITY, "CPI into the loader"),
    (OP_DRAIN_OK, "leaves A below rent exemption"),
];

fn plain_error(env: &Env, op: u8) -> String {
    let result = env.invoke(&[op]);
    if matches!(result.program_result, ProgramResult::Success) {
        // Loader CPIs are only refused inside a try.
        assert_eq!(op, OP_LOADER_SET_AUTHORITY, "op {op} must fail as a plain CPI");
        return "succeeds (refused only inside a try)".to_string();
    }
    // The innermost failure, or the transaction error when the runtime raised it at exit.
    env.logs()
        .iter()
        .find(|l| l.contains(" failed: "))
        .map(|l| l.split(" failed: ").nth(1).unwrap().to_string())
        .unwrap_or_else(|| format!("{:?}", result.program_result))
}

#[test]
fn every_failure_mode_is_caught_rolled_back_and_charged_alike() {
    let mut rows = Vec::new();
    for direct_mapping in MODES {
        let env = Env::new(Options {
            direct_mapping,
            ..Options::default()
        });
        let mut charges = Vec::new();
        for &(op, name) in FAILURES {
            let what = format!("{name} (direct mapping {direct_mapping})");
            let plain = plain_error(&env, op);
            let result = env.try_(MAX_CU, 0, &[op]);
            assert_success(&env, &result, &what);
            assert_eq!(env.state_u64(&result, state::COMMIT), COMMIT_MARK, "{what}");
            assert_eq!(env.state_u64(&result, state::RESULT), 1, "{what}: try failed");
            assert_eq!(env.state_u64(&result, state::A_DATA), 0, "{what}: caller sees A");
            assert_eq!(
                env.state_u64(&result, state::A_LAMPORTS),
                A_LAMPORTS,
                "{what}: caller sees A"
            );
            assert_eq!(
                env.state_u64(&result, state::RETURN_DATA_LEN),
                0,
                "{what}: return data"
            );
            env.assert_untouched(&result, &what);
            assert_only_marker_logged(&env, &what);
            let try_cu = env.state_u64(&result, state::TRY_CU);
            charges.push(try_cu);
            rows.push(json!({
                "op": op,
                "name": name,
                "direct_mapping": direct_mapping,
                "plain_error": plain,
                "try_cu": try_cu,
                "total_cu": result.compute_units_consumed,
            }));
        }
        assert!(
            charges.iter().all(|&c| c == charges[0]),
            "every failure must cost the same: {charges:?}"
        );
    }
    let path = format!(
        "{}/../target/attack-matrix-{}.json",
        env!("CARGO_MANIFEST_DIR"),
        std::env::consts::ARCH
    );
    std::fs::write(path, serde_json::to_string_pretty(&rows).unwrap()).unwrap();
}

#[test]
fn caller_writes_before_and_after_a_failed_try_survive() {
    for direct_mapping in MODES {
        for inner in [OP_WRITE_FLUSH_FAIL, OP_REALLOC_FAIL, F_FAULT_READ] {
            let env = Env::new(Options {
                direct_mapping,
                self_try: true,
                ..Options::default()
            });
            let what = format!("inner {inner} (direct mapping {direct_mapping})");
            let flags = FLAG_PREWRITE_A | FLAG_PREGROW_A | FLAG_POSTWRITE_A | FLAG_SECOND_TRY;
            let result = env.try_(MAX_CU, flags, &[inner]);
            assert_success(&env, &result, &what);
            assert_eq!(env.state_u64(&result, state::RESULT), 1, "{what}");
            assert_eq!(env.state_u64(&result, state::SECOND_RESULT), 0, "{what}");
            assert_eq!(env.state_u64(&result, state::PRE_SEEN), PRE_MARK, "{what}");
            assert_eq!(
                env.state_u64(&result, state::A_DATA_LEN),
                (A_DATA_LEN + PREGROW_LEN) as u64,
                "{what}: caller sees its own growth, not the callee's"
            );

            // The second try (OP_WRITE_FLUSH_OK) succeeded on top of the caller's writes.
            let a = account(&result, &env.a);
            let u = |o: usize| u64::from_le_bytes(a.data[o..o + 8].try_into().unwrap());
            assert_eq!(a.data.len(), A_DATA_LEN + PREGROW_LEN, "{what}");
            assert_eq!(u(0), CALLEE_MARK, "{what}: second try's write");
            assert_eq!(u(16), PRE_MARK, "{what}: write before the failed try");
            assert_eq!(u(24), POST_MARK, "{what}: write after the failed try");
            assert!(a.data[A_DATA_LEN..].iter().all(|&b| b == 0xCC), "{what}: growth");
            assert_eq!(a.lamports, A_LAMPORTS - MOVED_LAMPORTS, "{what}");
            assert_eq!(
                account(&result, &env.b).lamports,
                B_LAMPORTS + MOVED_LAMPORTS,
                "{what}"
            );
        }
    }
}

#[test]
fn interleaved_successes_and_failures_keep_only_the_successes() {
    for direct_mapping in MODES {
        let env = Env::new(Options {
            direct_mapping,
            ..Options::default()
        });
        let ok: &[u8] = &[OP_WRITE_FLUSH_OK];
        let fail: &[u8] = &[OP_WRITE_FLUSH_FAIL];
        let fault: &[u8] = &[OP_FAULT];
        let result = env.try_seq(&[
            (MAX_CU, ok),
            (MAX_CU, fail),
            (MAX_CU, ok),
            (MAX_CU, fault),
            (MAX_CU, ok),
        ]);
        assert_success(&env, &result, "sequence");
        assert_eq!(env.state_u64(&result, state::SEQ_RESULTS), 0b01010);
        let a = account(&result, &env.a);
        assert_eq!(a.lamports, A_LAMPORTS - 3 * MOVED_LAMPORTS);
        assert_eq!(
            account(&result, &env.b).lamports,
            B_LAMPORTS + 3 * MOVED_LAMPORTS
        );
        assert_eq!(u64::from_le_bytes(a.data[..8].try_into().unwrap()), CALLEE_MARK);
        // Each failure costs the same, each success the same.
        let cu: Vec<u64> = (0..5)
            .map(|i| env.state_u64(&result, state::SEQ_CU + 8 * i))
            .collect();
        assert_eq!(cu[1], cu[3], "{cu:?}");
        assert!(cu[1] > MAX_CU && cu[0] < MAX_CU, "{cu:?}");
    }
}

#[test]
fn duplicate_writable_account_is_checkpointed_once() {
    for direct_mapping in MODES {
        let env = Env::new(Options {
            direct_mapping,
            ..Options::default()
        });
        let result = env.try_(MAX_CU, FLAG_DUP_A, &[OP_WRITE_FLUSH_FAIL]);
        assert_success(&env, &result, "dup fail");
        assert_eq!(env.state_u64(&result, state::RESULT), 1);
        env.assert_untouched(&result, "dup fail");

        let result = env.try_(MAX_CU, FLAG_DUP_A, &[OP_WRITE_FLUSH_OK]);
        assert_success(&env, &result, "dup ok");
        assert_eq!(env.state_u64(&result, state::RESULT), 0);
        let a = account(&result, &env.a);
        assert_eq!(a.lamports, A_LAMPORTS, "A moved lamports to itself");
        assert_eq!(u64::from_le_bytes(a.data[..8].try_into().unwrap()), CALLEE_MARK);
    }
}

#[test]
fn resize_budget_is_restored_after_a_failed_try() {
    // Two top-level allocations leave 15 KiB of the transaction's 20 MiB growth budget. Two
    // tries each grow A by 10 KiB: the second fits only if the first, failed one gave its
    // growth back.
    const BUDGET: u64 = 20 * 1024 * 1024;
    for direct_mapping in MODES {
        let env = Env::new(Options {
            direct_mapping,
            a_lamports: Some(1_000_000_000),
            ..Options::default()
        });
        let x = Pubkey::new_unique();
        let y = Pubkey::new_unique();
        let allocate = |key: Pubkey, space: u64| {
            let mut data = 8u32.to_le_bytes().to_vec(); // SystemInstruction::Allocate
            data.extend_from_slice(&space.to_le_bytes());
            Instruction::new_with_bytes(
                solana_sdk_ids::system_program::id(),
                &data,
                vec![AccountMeta::new(key, true)],
            )
        };
        let fail: &[u8] = &[F_GROW_10K];
        let ok: &[u8] = &[OP_GROW_10K];
        let mut accounts = env.accounts();
        for key in [x, y] {
            accounts.push((
                key,
                Account::new(100_000_000_000, 0, &solana_sdk_ids::system_program::id()),
            ));
        }
        env.clear_logs();
        let tx = env.mollusk.process_transaction_instructions(
            &[
                allocate(x, 10 * 1024 * 1024),
                allocate(y, BUDGET - 10 * 1024 * 1024 - 15 * 1024),
                env.ix(Env::try_seq_data(&[(MAX_CU, fail), (MAX_CU, ok)])),
            ],
            &accounts,
            None,
        );
        assert_eq!(tx.raw_result, Ok(()), "{:#?}", env.logs());
        let state = &tx.resulting_accounts.iter().find(|(k, _)| *k == env.state).unwrap().1;
        let results = u64::from_le_bytes(
            state.data[state::SEQ_RESULTS..state::SEQ_RESULTS + 8]
                .try_into()
                .unwrap(),
        );
        assert_eq!(results, 0b01, "only the first try fails");
        let a = &tx.resulting_accounts.iter().find(|(k, _)| *k == env.a).unwrap().1;
        assert_eq!(a.data.len(), A_DATA_LEN + GROW_LEN);
    }
}

#[test]
fn callee_sees_only_its_sub_meter() {
    for direct_mapping in MODES {
        let env = Env::new(Options {
            direct_mapping,
            ..Options::default()
        });
        let result = env.try_(5_000, 0, &[OP_REPORT_CU]);
        assert_success(&env, &result, "report");
        assert_eq!(env.state_u64(&result, state::RESULT), 0);
        let seen = u64::from_le_bytes(account(&result, &env.a).data[8..16].try_into().unwrap());
        assert!(seen > 0 && seen < 5_000, "callee saw {seen}");
    }
}

#[test]
fn zero_compute_units_fails_without_running_the_callee() {
    for direct_mapping in MODES {
        let env = Env::new(Options {
            direct_mapping,
            ..Options::default()
        });
        let result = env.try_(0, 0, &[OP_NOOP]);
        assert_success(&env, &result, "zero");
        assert_eq!(env.state_u64(&result, state::RESULT), 1);
        env.assert_untouched(&result, "zero");
    }
}

#[test]
fn successful_try_costs_a_plain_cpi_plus_the_checkpoint_charge() {
    for direct_mapping in MODES {
        for a_len in [64, 100_000, 1_000_000] {
            let env = Env::new(Options {
                direct_mapping,
                a_data_len: Some(a_len),
                a_lamports: Some(10_000_000_000),
                ..Options::default()
            });
            let tried = env.try_(1_000_000, 0, &[OP_WRITE_FLUSH_OK]);
            assert_success(&env, &tried, "try");
            assert_eq!(env.state_u64(&tried, state::RESULT), 0);
            let plain = env.try_(1_000_000, FLAG_PLAIN, &[OP_WRITE_FLUSH_OK]);
            assert_success(&env, &plain, "plain");
            // Writable forwarded accounts: A, B, the user and the program data.
            let bytes = a_len + program_data_account(env.user).data.len();
            let charge = bytes as u64 / 250;
            let extra =
                env.state_u64(&tried, state::TRY_CU) - env.state_u64(&plain, state::TRY_CU);
            // The rest is the caller's own code turning the status into a Result.
            assert_eq!(
                extra - charge,
                CALLER_RESULT_CU,
                "A of {a_len} bytes (direct mapping {direct_mapping})"
            );
        }
    }
}

/// Loader-v3 Close inside a failed try. The ban makes the callee fail before the loader runs.
/// Without the ban, the loader would mark the program closed in the program cache while the
/// rollback restores its accounts. Run with the ban removed to see the second instruction fail.
#[test]
fn program_cache_matches_accounts_after_a_failed_try() {
    for direct_mapping in MODES {
        let env = Env::new(Options {
            direct_mapping,
            with_target_program: true,
            ..Options::default()
        });
        let run_target = Instruction::new_with_bytes(env.target, &[OP_NOOP], vec![]);
        let tx = env.run_transaction(&[
            env.ix(Env::try_data(MAX_CU, 0, &[F_LOADER_CLOSE])),
            run_target,
        ]);
        let logs = env.logs();
        let result = InstructionResult {
            compute_units_consumed: tx.compute_units_consumed,
            program_result: match &tx.raw_result {
                Ok(()) => ProgramResult::Success,
                Err(solana_transaction_error::TransactionError::InstructionError(_, e)) => {
                    ProgramResult::UnknownError(e.clone())
                }
                Err(e) => panic!("{e:?}"),
            },
            resulting_accounts: tx.resulting_accounts.clone(),
            ..Default::default()
        };
        let path = format!(
            "{}/../target/cache-desync-{direct_mapping}.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let report = json!({ "result": format!("{:?}", tx.raw_result), "logs": logs });
        std::fs::write(path, serde_json::to_string_pretty(&report).unwrap()).unwrap();
        assert_success(&env, &result, "close then run");
        assert_eq!(env.state_u64(&result, state::RESULT), 1);
        env.assert_untouched(&result, "close");
        assert!(logs.contains(&"Program target success".to_string()), "{logs:#?}");
    }
}

/// Random sequences of tries mixing successes with every failure mode, on random sub-meters.
/// Whatever happens, the accounts must show exactly the successful tries, and every failed try
/// must cost exactly its sub-meter plus the same fixed entry cost.
#[test]
fn random_try_sequences_keep_exactly_the_successes() {
    let mut seed: u64 = 0x5EED_1234_ABCD_0001;
    let mut next = move |bound: u64| {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (seed >> 33) % bound
    };
    // The trace-filling failure is left out: it would end every later try in the sequence.
    let failures: Vec<u8> = FAILURES
        .iter()
        .map(|&(op, _)| op)
        .filter(|&op| op != OP_FILL_TRACE)
        .collect();
    let mut runs = 0;
    for direct_mapping in MODES {
        let env = Env::new(Options {
            direct_mapping,
            ..Options::default()
        });
        let mut overheads = std::collections::BTreeSet::new();
        for _ in 0..150 {
            let len = 1 + next(8) as usize;
            let steps: Vec<(u64, Vec<u8>)> = (0..len)
                .map(|_| {
                    let op = if next(3) == 0 {
                        OP_WRITE_FLUSH_OK
                    } else {
                        failures[next(failures.len() as u64) as usize]
                    };
                    // Sometimes too small for even a successful callee.
                    (next(12_000), vec![op])
                })
                .collect();
            let refs: Vec<(u64, &[u8])> = steps.iter().map(|(c, i)| (*c, i.as_slice())).collect();
            let result = env.try_seq(&refs);
            assert_success(&env, &result, &format!("{steps:?}"));
            let failed = env.state_u64(&result, state::SEQ_RESULTS);
            let mut successes = 0;
            for (i, (max_cu, inner)) in steps.iter().enumerate() {
                let cu = env.state_u64(&result, state::SEQ_CU + 8 * i);
                if failed & (1 << i) != 0 {
                    overheads.insert(cu - max_cu);
                } else {
                    assert_eq!(inner[0], OP_WRITE_FLUSH_OK, "only the ok op can succeed");
                    assert!(cu <= max_cu + 2_000, "success refunds the rest");
                    successes += 1;
                }
            }
            let a = account(&result, &env.a);
            assert_eq!(a.lamports, A_LAMPORTS - successes * MOVED_LAMPORTS, "{steps:?}");
            assert_eq!(
                account(&result, &env.b).lamports,
                B_LAMPORTS + successes * MOVED_LAMPORTS
            );
            let mark = u64::from_le_bytes(a.data[..8].try_into().unwrap());
            assert_eq!(mark, if successes > 0 { CALLEE_MARK } else { 0 });
            assert_eq!(a.data.len(), A_DATA_LEN);
            for key in [env.user, env.program_data, env.callee] {
                let before = env.accounts().into_iter().find(|(k, _)| *k == key).unwrap().1;
                assert_eq!(account(&result, &key), &before);
            }
            runs += 1;
        }
        assert_eq!(overheads.len(), 1, "failure cost beyond max_cu: {overheads:?}");
    }
    assert_eq!(runs, 300);
}

/// A callee may grow an account by 10 KiB within its own view. After an earlier try already grew
/// it, that can exceed what the caller's view can hold, which used to abort the transaction from
/// inside a successful try.
#[test]
fn callee_growth_past_the_callers_reserve_fails_the_try() {
    for direct_mapping in MODES {
        let env = Env::new(Options {
            direct_mapping,
            a_lamports: Some(1_000_000_000),
            ..Options::default()
        });
        let grow: &[u8] = &[OP_GROW_10K];
        let result = env.try_seq(&[(MAX_CU, grow), (MAX_CU, grow)]);
        assert_success(&env, &result, "grow twice");
        assert_eq!(env.state_u64(&result, state::SEQ_RESULTS), 0b10);
        assert_eq!(account(&result, &env.a).data.len(), A_DATA_LEN + GROW_LEN);
    }
}

/// What a callee running OP_EMIT_OK logs, from its invoke line to its success line.
fn emitted_logs() -> Vec<String> {
    [
        "Program callee invoke [2]",
        "Program log: callee message",
        "Program data: Y2FsbGVl ZXZlbnQ=",
        "Program callee invoke [3]",
        "Program log: nested message",
        "Program data: bmVzdGVk ZXZlbnQ=",
        "Program callee consumed",
        "Program callee success",
        "Program callee consumed",
        "Program callee success",
    ]
    .map(String::from)
    .to_vec()
}

#[test]
fn only_successful_tries_leave_logs_and_events() {
    for direct_mapping in MODES {
        let env = Env::new(Options { direct_mapping, ..Default::default() });
        let ok: &[u8] = &[OP_EMIT_OK];
        let fail: &[u8] = &[F_EMIT];
        let result = env.try_seq_logged(&[(MAX_CU, ok), (MAX_CU, fail), (MAX_CU, ok)]);
        assert_success(&env, &result, "emit");
        assert_eq!(env.state_u64(&result, state::SEQ_RESULTS), 0b010);

        let mut expected = vec!["Program caller invoke [1]".to_string()];
        for (i, failed) in [false, true, false].into_iter().enumerate() {
            expected.push(format!("Program log: caller before try {i}"));
            expected.push("Program caller try invoke [1]".into());
            if failed {
                // The failed callee's events are gone, including those of its successful
                // nested call.
                expected.push("Program callee try failed".into());
                expected.push(format!("Program log: caller after try {i} failed"));
            } else {
                expected.extend(emitted_logs());
                expected.push(format!("Program log: caller after try {i} ok"));
            }
        }
        expected.push("Program caller consumed".into());
        expected.push("Program caller success".into());
        assert_eq!(env.logs_without_cu(), expected, "direct mapping {direct_mapping}");
    }
}

#[test]
fn successful_try_logs_match_a_plain_cpi_apart_from_the_try_line() {
    for direct_mapping in MODES {
        let env = Env::new(Options { direct_mapping, ..Default::default() });
        let result = env.invoke(&[OP_EMIT_OK]);
        assert_success(&env, &result, "plain");
        let plain = env.logs_without_cu();

        let result = env.try_(MAX_CU, 0, &[OP_EMIT_OK]);
        assert_success(&env, &result, "try");
        assert_eq!(env.state_u64(&result, state::RESULT), 0);
        let mut tried = env.logs_without_cu();
        assert_eq!(tried.remove(1), "Program caller try invoke [1]");
        assert_eq!(tried, plain, "direct mapping {direct_mapping}");
        assert_eq!(plain[1..11], emitted_logs()[..]);
    }
}

#[test]
fn failed_try_gives_back_the_log_limit() {
    for direct_mapping in MODES {
        let env = Env::new(Options { direct_mapping, ..Default::default() });
        let ok: &[u8] = &[OP_EMIT_OK];

        // A failed callee that fills the log leaves no truncation behind, so later events
        // are still logged.
        let result = env.try_seq_logged(&[(MAX_CU, &[F_EMIT_FLOOD]), (MAX_CU, ok)]);
        assert_success(&env, &result, "flood then emit");
        assert_eq!(env.state_u64(&result, state::SEQ_RESULTS), 0b01);
        let mut expected = [
            "Program caller invoke [1]",
            "Program log: caller before try 0",
            "Program caller try invoke [1]",
            "Program callee try failed",
            "Program log: caller after try 0 failed",
            "Program log: caller before try 1",
            "Program caller try invoke [1]",
        ]
        .map(String::from)
        .to_vec();
        expected.extend(emitted_logs());
        expected.extend(
            ["Program log: caller after try 1 ok", "Program caller consumed", "Program caller success"]
                .map(String::from),
        );
        assert_eq!(env.logs_without_cu(), expected, "direct mapping {direct_mapping}");

        // A successful callee that fills the log truncates everything after it.
        let result = env.try_seq_logged(&[(MAX_CU, &[OP_EMIT_FLOOD]), (MAX_CU, ok)]);
        assert_success(&env, &result, "flood ok then emit");
        assert_eq!(env.state_u64(&result, state::SEQ_RESULTS), 0);
        let logs = env.logs();
        assert!(logs.contains(&"Log truncated".to_string()));
        assert!(!logs.iter().any(|l| l.starts_with("Program data:")));
        assert!(!logs.iter().any(|l| l.contains("caller before try 1")));

        // Filling the log again after a failed flood reports the truncation again.
        let result = env.try_seq_logged(&[(MAX_CU, &[F_EMIT_FLOOD]), (MAX_CU, &[OP_EMIT_FLOOD])]);
        assert_success(&env, &result, "flood fail then flood ok");
        assert_eq!(env.state_u64(&result, state::SEQ_RESULTS), 0b01);
        let logs = env.logs();
        assert_eq!(logs.iter().filter(|l| *l == "Log truncated").count(), 1);
    }
}

/// Residual risk: the instruction trace is the one transaction-wide limit a failed try does not
/// give back. A callee that fills it makes every later try fail (the limit is checked when the
/// callee is pushed, inside the try) and every later plain CPI abort.
#[test]
fn callee_that_fills_the_trace_makes_later_tries_fail() {
    for direct_mapping in MODES {
        let env = Env::new(Options { direct_mapping, ..Default::default() });
        let result = env.try_seq(&[(1_000_000, &[OP_FILL_TRACE]), (MAX_CU, &[OP_NOOP])]);
        assert_success(&env, &result, "fill then noop");
        assert_eq!(env.state_u64(&result, state::SEQ_RESULTS), 0b11);
        let starved = env.state_u64(&result, state::SEQ_CU + 8);

        // It costs what any other failed try costs.
        let result = env.try_seq(&[(MAX_CU, &[OP_WRITE_FLUSH_FAIL])]);
        assert_eq!(env.state_u64(&result, state::SEQ_CU), starved);
    }
}
