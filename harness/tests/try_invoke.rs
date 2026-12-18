//! Exercises the prototype `sol_try_invoke_signed_v2` syscall through mollusk.
//!
//! Every scenario runs twice: with direct mapping of account data (the mainnet default), and with
//! the older serialization path where the caller works on a copy of each account.

use {
    mollusk_svm::{
        Mollusk,
        program::{
            create_program_account_loader_v3, keyed_account_for_bpf_loader_v3_program,
            keyed_account_for_system_program,
        },
        result::{InstructionResult, ProgramResult},
    },
    mollusk_svm_log_collector_shim::LogCollector,
    solana_account::Account,
    solana_instruction::{AccountMeta, Instruction},
    solana_pubkey::Pubkey,
    try_probe::*,
};

// mollusk re-exports neither the log collector nor the loader ids under stable paths.
mod mollusk_svm_log_collector_shim {
    pub use solana_svm_log_collector::LogCollector;
}

const ELF_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/deploy/try_probe.so");
const A_LAMPORTS: u64 = 10_000_000;
const B_LAMPORTS: u64 = 10_000_000;
const USER_LAMPORTS: u64 = 10_000_000_000;
const A_DATA_LEN: usize = 64;

struct Env {
    mollusk: Mollusk,
    caller: Pubkey,
    callee: Pubkey,
    state: Pubkey,
    a: Pubkey,
    b: Pubkey,
    user: Pubkey,
    program_data: Pubkey,
}

#[derive(Debug)]
struct State {
    commit: u64,
    result: u64,
    try_cu: u64,
    a_lamports: u64,
    a_data_len: u64,
    a_data: u64,
    second_result: u64,
    return_data_len: u64,
}

impl Env {
    fn new(direct_mapping: bool) -> Self {
        let mut mollusk = Mollusk::default();
        if !direct_mapping {
            let mut feature_set = mollusk.feature_set().clone();
            feature_set.account_data_direct_mapping = false;
            feature_set.virtual_address_space_adjustments = false;
            mollusk.set_feature_set(feature_set);
        }
        let elf = std::fs::read(ELF_PATH).expect("run `cargo build-sbf` in programs/try-probe");
        let caller = Pubkey::new_unique();
        let callee = Pubkey::new_unique();
        let loader = solana_sdk_ids::bpf_loader_upgradeable::id();
        mollusk.add_program_with_loader_and_elf(&caller, &loader, &elf);
        mollusk.add_program_with_loader_and_elf(&callee, &loader, &elf);
        mollusk.logger = Some(LogCollector::new_ref());
        // Report the post-execution rent check as a failed result instead of panicking.
        mollusk.config.panic = false;
        Self {
            mollusk,
            caller,
            callee,
            state: Pubkey::new_unique(),
            a: Pubkey::new_unique(),
            b: Pubkey::new_unique(),
            user: Pubkey::new_unique(),
            program_data: Pubkey::new_unique(),
        }
    }

    fn metas(&self) -> Vec<AccountMeta> {
        vec![
            AccountMeta::new(self.state, false),
            AccountMeta::new_readonly(self.callee, false),
            AccountMeta::new(self.a, false),
            AccountMeta::new(self.b, false),
            AccountMeta::new_readonly(self.callee, false),
            AccountMeta::new(self.user, true),
            AccountMeta::new_readonly(solana_sdk_ids::system_program::id(), false),
            AccountMeta::new_readonly(self.caller, false),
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
        vec![
            (self.state, owned(self.caller, 10_000_000, state::LEN)),
            (self.callee, create_program_account_loader_v3(&self.callee)),
            (self.caller, create_program_account_loader_v3(&self.caller)),
            (self.a, owned(self.callee, A_LAMPORTS, A_DATA_LEN)),
            (self.b, owned(self.callee, B_LAMPORTS, 0)),
            (self.user, owned(solana_sdk_ids::system_program::id(), USER_LAMPORTS, 0)),
            keyed_account_for_system_program(),
            keyed_account_for_bpf_loader_v3_program(),
            (self.program_data, program_data_account(self.user)),
        ]
    }

    fn run(&self, data: Vec<u8>) -> InstructionResult {
        if let Some(logger) = &self.mollusk.logger {
            logger.borrow_mut().messages.clear();
            logger.borrow_mut().bytes_written = 0;
        }
        let ix = Instruction::new_with_bytes(self.caller, &data, self.metas());
        self.mollusk.process_instruction(&ix, &self.accounts())
    }

    fn try_(&self, max_cu: u64, flags: u8, inner: &[u8]) -> InstructionResult {
        let mut data = vec![OP_TRY];
        data.extend_from_slice(&max_cu.to_le_bytes());
        data.push(flags);
        data.extend_from_slice(inner);
        self.run(data)
    }

    fn invoke(&self, inner: &[u8]) -> InstructionResult {
        let mut data = vec![OP_INVOKE];
        data.extend_from_slice(inner);
        self.run(data)
    }

    fn logs(&self) -> Vec<String> {
        self.mollusk
            .logger
            .as_ref()
            .map(|l| l.borrow().messages.clone())
            .unwrap_or_default()
    }

    fn state(&self, result: &InstructionResult) -> State {
        let data = &account(result, &self.state).data;
        let u = |o: usize| u64::from_le_bytes(data[o..o + 8].try_into().unwrap());
        State {
            commit: u(state::COMMIT),
            result: u(state::RESULT),
            try_cu: u(state::TRY_CU),
            a_lamports: u(state::A_LAMPORTS),
            a_data_len: u(state::A_DATA_LEN),
            a_data: u(state::A_DATA),
            second_result: u(state::SECOND_RESULT),
            return_data_len: u(state::RETURN_DATA_LEN),
        }
    }

    /// Asserts A, B and the user are exactly as they were before the transaction.
    fn assert_untouched(&self, result: &InstructionResult) {
        let a = account(result, &self.a);
        assert_eq!(a.lamports, A_LAMPORTS, "A lamports");
        assert_eq!(a.data, vec![0; A_DATA_LEN], "A data");
        assert_eq!(account(result, &self.b).lamports, B_LAMPORTS, "B lamports");
        assert_eq!(account(result, &self.user).lamports, USER_LAMPORTS, "user lamports");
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

fn upgrade_authority(result: &InstructionResult, program_data: &Pubkey) -> Option<Pubkey> {
    let data = &account(result, program_data).data;
    (data[12] == 1).then(|| Pubkey::try_from(&data[13..45]).unwrap())
}

fn account<'a>(result: &'a InstructionResult, key: &Pubkey) -> &'a Account {
    &result
        .resulting_accounts
        .iter()
        .find(|(k, _)| k == key)
        .unwrap()
        .1
}

fn assert_success(env: &Env, result: &InstructionResult) {
    assert!(
        matches!(result.program_result, ProgramResult::Success),
        "{:?}\n{:#?}",
        result.program_result,
        env.logs()
    );
}

/// Asserts the caller committed, the try failed, and the caller saw A as it was before.
fn assert_reverted(env: &Env, result: &InstructionResult) -> State {
    assert_success(env, result);
    let s = env.state(result);
    assert_eq!(s.commit, COMMIT_MARK, "caller's commit before the try survives");
    assert_eq!(s.result, 1, "try reports failure");
    assert_eq!(s.a_lamports, A_LAMPORTS, "caller sees A's original lamports");
    assert_eq!(s.a_data_len, A_DATA_LEN as u64, "caller sees A's original length");
    assert_eq!(s.a_data, 0, "caller sees A's original data");
    env.assert_untouched(result);
    assert_callee_logs_omitted(env);
    s
}

/// The failed callee left no logs: only the runtime's marker mentions it.
fn assert_callee_logs_omitted(env: &Env) {
    let logs = env.logs();
    let callee = env.callee.to_string();
    let mentions: Vec<_> = logs.iter().filter(|l| l.contains(&callee)).collect();
    assert_eq!(
        mentions,
        vec![&format!("Program {callee} try failed")],
        "{logs:#?}"
    );
}

const MODES: [bool; 2] = [true, false];

#[test]
fn failed_try_rolls_back_nested_writes_and_lamports() {
    for direct_mapping in MODES {
        let env = Env::new(direct_mapping);
        let result = env.try_(100_000, 0, &[OP_WRITE_FLUSH_FAIL]);
        assert_reverted(&env, &result);
    }
}

#[test]
fn failed_try_rolls_back_in_place_writes() {
    for direct_mapping in MODES {
        let env = Env::new(direct_mapping);
        assert_reverted(&env, &env.try_(100_000, 0, &[OP_WRITE_FAIL]));
    }
}

#[test]
fn successful_try_commits_and_refunds_unused_compute() {
    for direct_mapping in MODES {
        let env = Env::new(direct_mapping);
        let result = env.try_(100_000, 0, &[OP_WRITE_FLUSH_OK]);
        assert_success(&env, &result);
        let s = env.state(&result);
        assert_eq!(s.result, 0);
        assert_eq!(s.a_lamports, A_LAMPORTS - MOVED_LAMPORTS);
        assert_eq!(s.a_data, CALLEE_MARK);
        assert_eq!(s.return_data_len, 2, "callee's return data is visible");
        assert!(s.try_cu < 100_000, "unused sub-meter is refunded, used {}", s.try_cu);
        assert_eq!(account(&result, &env.b).lamports, B_LAMPORTS + MOVED_LAMPORTS);
    }
}

#[test]
fn failed_try_spends_exactly_the_sub_meter() {
    for direct_mapping in MODES {
        let env = Env::new(direct_mapping);
        let cu = |max_cu, op| env.state(&env.try_(max_cu, 0, &[op])).try_cu;

        let write_fail_50k = cu(50_000, OP_WRITE_FAIL);
        let write_fail_80k = cu(80_000, OP_WRITE_FAIL);
        let burn_50k = cu(50_000, OP_BURN);
        let fault_50k = cu(50_000, OP_FAULT);
        let flush_fail_50k = cu(50_000, OP_WRITE_FLUSH_FAIL);

        // The charge only depends on max_cu, never on how or where the callee failed.
        assert_eq!(write_fail_80k - write_fail_50k, 30_000);
        assert_eq!(burn_50k, write_fail_50k);
        assert_eq!(fault_50k, write_fail_50k);
        assert_eq!(flush_fail_50k, write_fail_50k);
        println!("direct_mapping={direct_mapping}: failed try with max_cu=50k costs {write_fail_50k} CU");
    }
}

#[test]
fn compute_exhaustion_and_vm_faults_are_recoverable() {
    for direct_mapping in MODES {
        let env = Env::new(direct_mapping);
        assert_reverted(&env, &env.try_(50_000, 0, &[OP_BURN]));
        assert_reverted(&env, &env.try_(50_000, 0, &[OP_FAULT]));
    }
}

#[test]
fn failed_try_rolls_back_realloc() {
    for direct_mapping in MODES {
        let env = Env::new(direct_mapping);
        assert_reverted(&env, &env.try_(100_000, 0, &[OP_REALLOC_FAIL]));
        // Sanity check: without try, the same realloc reaches the transaction accounts before
        // the failure aborts everything.
        let result = env.invoke(&[OP_REALLOC_FAIL]);
        assert!(!matches!(result.program_result, ProgramResult::Success));
    }
}

#[test]
fn failed_try_rolls_back_system_program_transfer() {
    for direct_mapping in MODES {
        let env = Env::new(direct_mapping);
        assert_reverted(&env, &env.try_(100_000, 0, &[OP_SYSTEM_TRANSFER_FAIL]));
    }
}

#[test]
fn failed_try_rolls_back_return_data() {
    for direct_mapping in MODES {
        let env = Env::new(direct_mapping);
        let s = assert_reverted(&env, &env.try_(100_000, 0, &[OP_RETURN_DATA_FAIL]));
        assert_eq!(s.return_data_len, 0, "callee's return data must not leak");
    }
}

#[test]
fn reentrancy_inside_try_is_recoverable() {
    for direct_mapping in MODES {
        let env = Env::new(direct_mapping);
        assert_reverted(&env, &env.try_(100_000, 0, &[OP_REENTER]));
    }
}

#[test]
fn sequential_tries_after_a_failure() {
    for direct_mapping in MODES {
        let env = Env::new(direct_mapping);
        let result = env.try_(100_000, FLAG_SECOND_TRY, &[OP_REALLOC_FAIL]);
        assert_success(&env, &result);
        let s = env.state(&result);
        assert_eq!((s.result, s.second_result), (1, 0));
        let a = account(&result, &env.a);
        assert_eq!(a.data.len(), A_DATA_LEN);
        assert_eq!(a.lamports, A_LAMPORTS - MOVED_LAMPORTS);
        assert_eq!(&a.data[..8], &CALLEE_MARK.to_le_bytes());
    }
}

#[test]
fn reverted_cpi_is_not_a_processed_sibling() {
    for direct_mapping in MODES {
        let env = Env::new(direct_mapping);
        let sibling_found = |inner| {
            let result = env.try_(100_000, FLAG_SIBLING, &[inner]);
            assert_success(&env, &result);
            u64::from_le_bytes(account(&result, &env.a).data[8..16].try_into().unwrap())
        };
        assert_eq!(sibling_found(OP_WRITE_FLUSH_OK), 1, "a committed try is a sibling");
        assert_eq!(sibling_found(OP_WRITE_FLUSH_FAIL), 0, "a reverted try is not");
    }
}

#[test]
fn try_below_top_level_aborts_the_transaction() {
    for direct_mapping in MODES {
        let env = Env::new(direct_mapping);
        let result = env.invoke(&[OP_TRY_AT_DEPTH_2]);
        assert!(!matches!(result.program_result, ProgramResult::Success));
        assert!(
            env.logs().iter().any(|l| l.contains("top-level instruction")),
            "{:#?}",
            env.logs()
        );
    }
}

#[test]
fn requesting_more_compute_than_remains_aborts_the_transaction() {
    for direct_mapping in MODES {
        let env = Env::new(direct_mapping);
        let result = env.try_(10_000_000, 0, &[OP_NOOP]);
        assert!(!matches!(result.program_result, ProgramResult::Success));
        assert!(
            env.logs().iter().any(|l| l.contains("compute units, only")),
            "{:#?}",
            env.logs()
        );
    }
}

#[test]
fn reverted_cpis_are_omitted_from_inner_instructions() {
    let env = Env::new(true);
    let result = env.try_(100_000, 0, &[OP_WRITE_FLUSH_OK]);
    assert_success(&env, &result);
    // The tried CPI and its nested flush.
    assert_eq!(result.inner_instructions.len(), 2);

    let result = env.try_(100_000, 0, &[OP_WRITE_FLUSH_FAIL]);
    assert_reverted(&env, &result);
    assert!(result.inner_instructions.is_empty(), "{:#?}", result.inner_instructions);
}

#[test]
fn loader_is_banned_inside_a_try() {
    for direct_mapping in MODES {
        let env = Env::new(direct_mapping);

        // Control: a plain CPI may hand over the upgrade authority.
        let result = env.invoke(&[OP_LOADER_SET_AUTHORITY]);
        assert_success(&env, &result);
        assert_eq!(upgrade_authority(&result, &env.program_data), Some(env.b));

        // Inside a try the loader is refused before it runs, so the program cache can't change.
        let result = env.try_(100_000, 0, &[OP_LOADER_SET_AUTHORITY]);
        assert_reverted(&env, &result);
        assert_eq!(upgrade_authority(&result, &env.program_data), Some(env.user));
    }
}

/// A try that would leave an account in a state the post-execution rent check rejects fails
/// instead, so nothing a successful try did can fail the transaction later.
#[test]
fn try_fails_if_it_would_break_rent_rules() {
    for direct_mapping in MODES {
        let env = Env::new(direct_mapping);
        assert_reverted(&env, &env.try_(100_000, 0, &[OP_DRAIN_OK]));
        // Control: the same CPI without try fails the transaction at the end.
        let result = env.invoke(&[OP_DRAIN_OK]);
        assert!(!matches!(result.program_result, ProgramResult::Success));
    }
}

/// CPIs undone by a failed try are left out of the trace and the logs, but still count toward
/// the 64-instruction trace limit. A callee that fills the trace can therefore make the caller's
/// later CPIs fail.
#[test]
fn failed_try_keeps_its_trace_limit_usage() {
    for direct_mapping in MODES {
        let env = Env::new(direct_mapping);
        let result = env.try_(1_000_000, 0, &[OP_FILL_TRACE]);
        assert_reverted(&env, &result);
        assert!(result.inner_instructions.is_empty(), "{:#?}", result.inner_instructions);
        assert!(!env.logs().iter().any(|l| l == "Log truncated"));

        // The trace limit is used up, so a plain CPI after the failed try aborts.
        let result = env.try_(1_000_000, FLAG_SIBLING, &[OP_FILL_TRACE]);
        assert_eq!(
            result.raw_result,
            Err(solana_instruction_error::InstructionError::MaxInstructionTraceLengthExceeded)
        );

        // A small failed try costs only the slots it used.
        let result = env.try_(100_000, FLAG_SIBLING, &[OP_WRITE_FLUSH_FAIL]);
        assert_success(&env, &result);
    }
}

/// An imbalance the caller created before the try is the caller's error: it aborts at the try
/// instead of being caught as a callee failure.
#[test]
fn unbalanced_caller_aborts_instead_of_failing_the_try() {
    for direct_mapping in MODES {
        let env = Env::new(direct_mapping);
        let result = env.try_(100_000, FLAG_UNBALANCE, &[OP_NOOP]);
        assert_eq!(
            result.raw_result,
            Err(solana_instruction_error::InstructionError::UnbalancedInstruction)
        );
        let callee = env.callee.to_string();
        assert!(!env.logs().iter().any(|l| l.contains(&callee)), "{:#?}", env.logs());
    }
}

/// The result flips at the callee's exact compute unit cost. This is the same exactness clients
/// already need for a transaction's compute unit limit.
#[test]
fn compute_unit_boundary_is_exact() {
    let env = Env::new(true);
    let tried = |max_cu: u64| env.state(&env.try_(max_cu, 0, &[OP_WRITE_FLUSH_OK])).result;
    let (mut lo, mut hi) = (0u64, 100_000u64); // tried(lo) == 1, tried(hi) == 0
    while hi - lo > 1 {
        let mid = (lo + hi) / 2;
        if tried(mid) == 0 { hi = mid } else { lo = mid }
    }
    assert_eq!((tried(hi), tried(hi - 1)), (0, 1));
    println!("callee succeeds with max_cu={hi} and fails with max_cu={}", hi - 1);
}


// ---------------------------------------------------------------------------------------------
// Scenarios from the SIMD's motivation, each run with try and with a plain CPI
// ---------------------------------------------------------------------------------------------

struct Run {
    result: InstructionResult,
    logs: Vec<String>,
}

impl Env {
    fn scenario(&self, op: u8, mode: u8, inner: &[u8]) -> Run {
        let mut data = vec![op];
        data.extend_from_slice(&100_000u64.to_le_bytes());
        data.push(mode);
        data.extend_from_slice(inner);
        let result = self.run(data);
        Run { result, logs: self.logs() }
    }

    fn report(&self, name: &str, mode: u8, run: &Run) -> serde_json::Value {
        let r = &run.result;
        let ok = matches!(r.program_result, ProgramResult::Success) && r.raw_result.is_ok();
        let state = &account(r, &self.state).data;
        let u = |o: usize| u64::from_le_bytes(state[o..o + 8].try_into().unwrap());
        let a = account(r, &self.a);
        serde_json::json!({
            "scenario": name,
            "mode": if mode == MODE_TRY { "try" } else { "plain" },
            "transaction_ok": ok,
            "error": if ok { None } else { Some(format!("{:?}", r.raw_result.clone().err().unwrap_or(solana_instruction_error::InstructionError::GenericError))) },
            "compute_units": r.compute_units_consumed,
            "nonce": u(state::NONCE),
            "action_failed": u(state::RESULT) == 1,
            "route": u(state::ROUTE),
            "a_lamports": a.lamports,
            "a_written": a.data[..8] == CALLEE_MARK.to_le_bytes(),
            "b_lamports": account(r, &self.b).lamports,
            "user_lamports": account(r, &self.user).lamports,
            "inner_instructions": r.inner_instructions.len(),
            "logs": run.logs,
        })
    }
}

fn is_ok(run: &Run) -> bool {
    matches!(run.result.program_result, ProgramResult::Success) && run.result.raw_result.is_ok()
}

#[test]
fn scenarios() {
    let env = Env::new(true);
    let mut report = Vec::new();

    // 1. Stateful signatures: the nonce advance must survive a failing action.
    for mode in [MODE_TRY, MODE_PLAIN] {
        let run = env.scenario(OP_NONCE_THEN_ACT, mode, &[OP_WRITE_FLUSH_FAIL]);
        let entry = env.report("nonce", mode, &run);
        if mode == MODE_TRY {
            assert!(is_ok(&run));
            assert_eq!(entry["nonce"], 1, "nonce advanced");
            assert_eq!(entry["action_failed"], true);
            assert_eq!(entry["a_written"], false);
        } else {
            assert!(!is_ok(&run));
            assert_eq!(entry["nonce"], 0, "nonce advance lost with the failed transaction");
        }
        report.push(entry);
    }

    // 2. Fee sponsorship: the sponsor is repaid even if the user's action fails.
    for mode in [MODE_TRY, MODE_PLAIN] {
        let run = env.scenario(OP_SPONSOR_THEN_ACT, mode, &[OP_SYSTEM_TRANSFER_FAIL]);
        let entry = env.report("sponsor", mode, &run);
        if mode == MODE_TRY {
            assert!(is_ok(&run));
            assert_eq!(entry["b_lamports"], B_LAMPORTS + SPONSOR_FEE, "sponsor repaid");
            assert_eq!(entry["user_lamports"], USER_LAMPORTS - SPONSOR_FEE, "action's transfer undone");
        } else {
            assert!(!is_ok(&run));
            assert_eq!(entry["b_lamports"], B_LAMPORTS, "sponsor unpaid");
        }
        report.push(entry);
    }

    // 3. Router fallback: route A fails halfway, route B is taken, nothing of A remains.
    for mode in [MODE_TRY, MODE_PLAIN] {
        let run = env.scenario(OP_ROUTE, mode, &[OP_REALLOC_FAIL, OP_WRITE_FLUSH_OK]);
        let entry = env.report("router", mode, &run);
        if mode == MODE_TRY {
            assert!(is_ok(&run));
            assert_eq!(entry["route"], 2);
            assert_eq!(entry["a_written"], true);
            assert_eq!(account(&run.result, &env.a).data.len(), A_DATA_LEN, "route A's realloc undone");
        } else {
            assert!(!is_ok(&run));
            assert_eq!(entry["route"], 0);
        }
        report.push(entry);
    }

    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/scenario-results.json");
    std::fs::write(path, serde_json::to_string_pretty(&report).unwrap()).unwrap();
}
