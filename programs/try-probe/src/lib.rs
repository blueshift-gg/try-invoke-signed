//! Test program for `sol_try_invoke_signed_v2`.
//!
//! The same binary is deployed twice: once as the top-level *caller*, which tries a CPI and
//! records what it observed, and once as the *callee*, which misbehaves in a selectable way.
//!
//! Caller accounts:
//!   0 state (writable, owned by caller)   4 callee program (for the callee's self-CPI)
//!   1 callee program                      5 user (writable, signer, system owned)
//!   2 A (writable, owned by callee)       6 system program
//!   3 B (writable, owned by callee)       7 caller program
//!   8 loader-v3 program                   9 program data (authority: user)
//!
//! The callee receives the caller's accounts 2.. as its accounts 0..
#![no_std]
#![cfg_attr(not(target_os = "solana"), allow(dead_code))]

use {
    pinocchio::{AccountView, Address, ProgramResult, error::ProgramError},
    try_invoke::{CpiAccountMeta, CpiInstruction, invoke_signed_v2, try_invoke_signed_v2},
};

#[cfg(target_os = "solana")]
mod entrypoint {
    pinocchio::program_entrypoint!(super::process_instruction);
    pinocchio::no_allocator!();
    pinocchio::nostd_panic_handler!();
}

// Caller operations
pub const OP_TRY: u8 = 0;
pub const OP_INVOKE: u8 = 1;
/// Scenario: advance a nonce (commit), then run the action
pub const OP_NONCE_THEN_ACT: u8 = 2;
/// Scenario: repay a fee sponsor (B) from the user, then run the action
pub const OP_SPONSOR_THEN_ACT: u8 = 3;
/// Scenario: run route A, fall back to route B if A fails
pub const OP_ROUTE: u8 = 4;
/// Try a sequence of callee operations, recording which failed and what each cost
pub const OP_TRY_SEQ: u8 = 5;

/// Scenario modes: run the action with sol_try_invoke_signed_v2 or a plain CPI
pub const MODE_TRY: u8 = 0;
pub const MODE_PLAIN: u8 = 1;
pub const SPONSOR_FEE: u64 = 5_000;

/// OP_TRY flag: after the try, invoke the callee's OP_SIBLING normally
pub const FLAG_SIBLING: u8 = 1;
/// OP_TRY flag: after the try, try OP_WRITE_FLUSH_OK as well
pub const FLAG_SECOND_TRY: u8 = 2;
/// OP_TRY flag: mint a lamport into A, which the callee receives, before the try (unbalanced)
pub const FLAG_UNBALANCE: u8 = 4;
/// OP_TRY flag: write PRE_MARK to A[16..24] before the try (A must be owned by the caller)
pub const FLAG_PREWRITE_A: u8 = 8;
/// OP_TRY flag: grow A by PREGROW_LEN bytes of 0xCC before the try (A must be owned by the caller)
pub const FLAG_PREGROW_A: u8 = 16;
/// OP_TRY flag: after the try, record A[16..24] in PRE_SEEN and write POST_MARK to A[24..32]
pub const FLAG_POSTWRITE_A: u8 = 32;
/// OP_TRY flag: use a plain CPI instead of the try, everything else unchanged
pub const FLAG_PLAIN: u8 = 64;
/// OP_TRY flag: pass A in B's place too, so the callee sees A twice
pub const FLAG_DUP_A: u8 = 128;
pub const PRE_MARK: u64 = 0xBEEF;
pub const POST_MARK: u64 = 0xF00D;
pub const PREGROW_LEN: usize = 100;

// Callee operations
/// Write A, move lamports A -> B, flush through a nested CPI, then fail
pub const OP_WRITE_FLUSH_FAIL: u8 = 10;
/// Same as OP_WRITE_FLUSH_FAIL but succeed
pub const OP_WRITE_FLUSH_OK: u8 = 11;
/// Grow A by 1 KiB, flush through a nested CPI, then fail
pub const OP_REALLOC_FAIL: u8 = 12;
/// Loop until out of compute units
pub const OP_BURN: u8 = 13;
/// Store to an unmapped address
pub const OP_FAULT: u8 = 14;
/// System transfer user -> B, then fail
pub const OP_SYSTEM_TRANSFER_FAIL: u8 = 15;
/// Set return data, then fail
pub const OP_RETURN_DATA_FAIL: u8 = 16;
/// CPI back into the caller (reentrancy)
pub const OP_REENTER: u8 = 17;
/// Call sol_try_invoke_signed_v2 from stack height 2
pub const OP_TRY_AT_DEPTH_2: u8 = 18;
pub const OP_NOOP: u8 = 19;
/// Record whether sol_get_processed_sibling_instruction(0) finds anything into A[8..16]
pub const OP_SIBLING: u8 = 20;
/// Write A in place (no flush), then fail
pub const OP_WRITE_FAIL: u8 = 21;
/// Move all but one lamport A -> B and succeed, leaving A below rent exemption
pub const OP_DRAIN_OK: u8 = 23;
/// Self-CPI until the instruction trace is full
pub const OP_FILL_TRACE: u8 = 24;
/// Loader-v3 SetAuthority on the program data, handing it to B
pub const OP_LOADER_SET_AUTHORITY: u8 = 25;

// Attack operations. Each one writes A, moves lamports A -> B and flushes them through a nested
// CPI, then fails in its own way. The harness checks every failure is caught, fully rolled back
// and charged the same compute units.
/// Panic, which aborts the program
pub const F_ABORT: u8 = 30;
/// Load from an unmapped address (low addresses are readable program rodata)
pub const F_FAULT_READ: u8 = 31;
/// Recurse until the VM's call stack overflows
pub const F_STACK_OVERFLOW: u8 = 32;
/// Run out of compute units inside a syscall (sol_log_) rather than in the VM
pub const F_CU_IN_SYSCALL: u8 = 33;
/// Self-CPI until the invoke stack is too deep
pub const F_CALL_DEPTH: u8 = 34;
/// Self-CPI forever, used by F_CALL_DEPTH
pub const OP_RECURSE: u8 = 35;
/// CPI that passes a read-only account as writable
pub const F_PRIV_WRITE: u8 = 36;
/// CPI that passes a non-signer as a signer
pub const F_PRIV_SIGN: u8 = 37;
/// Mint a lamport into A and return success
pub const F_UNBALANCED: u8 = 38;
/// Debit the system-owned user and credit B
pub const F_EXTERNAL_SPEND: u8 = 39;
/// Write the data of the loader-owned program data account
pub const F_EXTERNAL_DATA: u8 = 40;
/// Write the data of the read-only callee program account
pub const F_READONLY_DATA: u8 = 41;
/// Change A's owner while its data is not zeroed
pub const F_OWNER_CHANGE: u8 = 42;
/// Grow A by more than MAX_PERMITTED_DATA_INCREASE
pub const F_REALLOC_TOO_BIG: u8 = 43;
/// Set 1025 bytes of return data
pub const F_RETURN_DATA_TOO_BIG: u8 = 44;
/// Pass an unmapped address as the CPI instruction
pub const F_BAD_CPI_POINTER: u8 = 45;
/// Sign a CPI with a 33-byte seed
pub const F_BAD_SEEDS: u8 = 46;
/// CPI into OP_WRITE_FLUSH_FAIL, so the failure comes from stack height 3
pub const F_NESTED_FAIL: u8 = 47;
/// CPI into the program data account, which is not a program
pub const F_INVOKE_NON_PROGRAM: u8 = 48;
/// System transfer of more lamports than the user has
pub const F_SYSTEM_ERROR: u8 = 49;
/// System transfer from B, which did not sign
pub const F_MISSING_SIGNATURE: u8 = 50;
/// Store past the end of the heap
pub const F_HEAP_OOB: u8 = 51;
/// Set A's executable flag and return success
pub const F_EXECUTABLE: u8 = 52;
/// Move a lamport from A into the read-only callee program account
pub const F_READONLY_LAMPORTS: u8 = 53;
/// System Allocate of 1 KiB on the user, then fail
pub const F_ALLOCATE: u8 = 54;
/// Grow A by 10 KiB, and succeed
pub const OP_GROW_10K: u8 = 55;
/// Write sol_remaining_compute_units() as seen on entry into A[8..16], and succeed
pub const OP_REPORT_CU: u8 = 56;
/// Loader-v3 Close of the program at callee index 5 (program data at 7, authority user), then fail
pub const F_LOADER_CLOSE: u8 = 57;
/// Grow A by 10 KiB, then fail
pub const F_GROW_10K: u8 = 58;
/// OP_TRY_SEQ that logs a line before and after each try
pub const OP_TRY_SEQ_LOGGED: u8 = 59;
/// Log a message and an event, self-CPI into OP_EMIT_NESTED, then succeed
pub const OP_EMIT_OK: u8 = 60;
/// Same as OP_EMIT_OK, then fail
pub const F_EMIT: u8 = 61;
/// Log a message and an event, and succeed
pub const OP_EMIT_NESTED: u8 = 62;
/// Log past the transaction's log limit, then fail
pub const F_EMIT_FLOOD: u8 = 63;
/// Log past the transaction's log limit, and succeed
pub const OP_EMIT_FLOOD: u8 = 64;
pub const ALLOCATE_LEN: u64 = 1024;
pub const GROW_LEN: usize = 10 * 1024;

pub const COMMIT_MARK: u64 = 0xC0FFEE;
pub const CALLEE_MARK: u64 = 0xAAAA_AAAA_AAAA_AAAA;
pub const MOVED_LAMPORTS: u64 = 100;
pub const TRANSFERRED_LAMPORTS: u64 = 1_000_000;
pub const CALLEE_ERROR: u32 = 42;

/// Layout of the caller's state account
pub mod state {
    pub const COMMIT: usize = 0;
    pub const RESULT: usize = 8;
    pub const TRY_CU: usize = 16;
    pub const A_LAMPORTS: usize = 24;
    pub const A_DATA_LEN: usize = 32;
    pub const A_DATA: usize = 40;
    pub const SECOND_RESULT: usize = 48;
    pub const RETURN_DATA_LEN: usize = 56;
    pub const NONCE: usize = 64;
    pub const ROUTE: usize = 72;
    pub const LEN: usize = 80;
    /// OP_TRY_SEQ: bit i is set if try i failed
    pub const SEQ_RESULTS: usize = 80;
    /// OP_TRY_SEQ: compute units each try cost the caller, 8 entries
    pub const SEQ_CU: usize = 88;
    /// FLAG_POSTWRITE_A: A[16..24] as the caller read it after the try
    pub const PRE_SEEN: usize = 152;
    pub const ATTACK_LEN: usize = 160;
}

#[cfg(target_os = "solana")]
use pinocchio::syscalls::{
    sol_get_processed_sibling_instruction, sol_get_return_data, sol_log_, sol_log_data,
    sol_remaining_compute_units, sol_set_return_data,
};

#[cfg(not(target_os = "solana"))]
mod host_stubs {
    pub unsafe fn sol_remaining_compute_units() -> u64 {
        0
    }
    pub unsafe fn sol_get_return_data(_: *mut u8, _: u64, _: *mut u8) -> u64 {
        0
    }
    pub unsafe fn sol_set_return_data(_: *const u8, _: u64) {}
    pub unsafe fn sol_log_(_: *const u8, _: u64) {}
    pub unsafe fn sol_log_data(_: *const u8, _: u64) {}
    pub unsafe fn sol_get_processed_sibling_instruction(
        _: u64,
        _: *mut u8,
        _: *mut u8,
        _: *mut u8,
        _: *mut u8,
    ) -> u64 {
        0
    }
}
#[cfg(not(target_os = "solana"))]
use host_stubs::*;

fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    let (&op, rest) = data.split_first().ok_or(ProgramError::InvalidInstructionData)?;
    match op {
        OP_TRY => caller_try(accounts, rest),
        OP_INVOKE => {
            let metas = forwarded_metas(accounts);
            let ix = CpiInstruction::new(accounts[1].address().as_array(), &metas, rest);
            invoke_signed_v2(&ix, &[]);
            Ok(())
        }
        OP_NONCE_THEN_ACT | OP_SPONSOR_THEN_ACT | OP_ROUTE => scenario(op, accounts, rest),
        OP_TRY_SEQ => caller_try_seq(accounts, rest, false),
        OP_TRY_SEQ_LOGGED => caller_try_seq(accounts, rest, true),
        F_ABORT..=F_GROW_10K => attack(op, program_id, accounts),
        _ => callee(op, accounts),
    }
}

/// Calls the callee with `inner`, either tried or as a plain CPI that aborts on failure.
fn act(accounts: &[AccountView], inner: &[u8], max_cu: u64, mode: u8) -> bool {
    let metas = forwarded_metas(accounts);
    let ix = CpiInstruction::new(accounts[1].address().as_array(), &metas, inner);
    match mode {
        MODE_TRY => try_invoke_signed_v2(&ix, &[], max_cu).is_ok(),
        _ => {
            invoke_signed_v2(&ix, &[]);
            true
        }
    }
}

fn scenario(op: u8, accounts: &mut [AccountView], args: &[u8]) -> ProgramResult {
    let max_cu = u64::from_le_bytes(args[..8].try_into().unwrap());
    let mode = args[8];
    let inner = &args[9..];
    let ok = match op {
        OP_NONCE_THEN_ACT => {
            let nonce = read_u64(&accounts[0], state::NONCE);
            write_u64(&mut accounts[0], state::NONCE, nonce + 1)?;
            act(accounts, inner, max_cu, mode)
        }
        OP_SPONSOR_THEN_ACT => {
            let mut data = [0u8; 12];
            data[0] = 2; // SystemInstruction::Transfer
            data[4..].copy_from_slice(&SPONSOR_FEE.to_le_bytes());
            let metas = [CpiAccountMeta::new(5, true, true), CpiAccountMeta::new(3, true, false)];
            let ix = CpiInstruction::new(accounts[6].address().as_array(), &metas, &data);
            invoke_signed_v2(&ix, &[]);
            act(accounts, inner, max_cu, mode)
        }
        _ => {
            let route = if act(accounts, &inner[..1], max_cu, mode) {
                1
            } else if act(accounts, &inner[1..2], max_cu, mode) {
                2
            } else {
                0
            };
            write_u64(&mut accounts[0], state::ROUTE, route)?;
            route != 0
        }
    };
    write_u64(&mut accounts[0], state::RESULT, !ok as u64)
}

const FORWARDED: usize = 8;

/// Metas for the caller's accounts 2.., which become the callee's accounts 0..
fn forwarded_metas(accounts: &[AccountView]) -> [CpiAccountMeta; FORWARDED] {
    core::array::from_fn(|i| {
        let account = &accounts[i + 2];
        CpiAccountMeta::new((i + 2) as u16, account.is_writable(), account.is_signer())
    })
}

fn write_u64(account: &mut AccountView, offset: usize, value: u64) -> ProgramResult {
    account.try_borrow_mut()?[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn read_u64(account: &AccountView, offset: usize) -> u64 {
    let data = account.try_borrow().unwrap();
    u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap())
}

fn caller_try(accounts: &mut [AccountView], args: &[u8]) -> ProgramResult {
    let max_cu = u64::from_le_bytes(args[..8].try_into().unwrap());
    let flags = args[8];
    let inner = &args[9..];

    // Commit something before the try, it must survive the callee's failure.
    write_u64(&mut accounts[0], state::COMMIT, COMMIT_MARK)?;

    if flags & FLAG_UNBALANCE != 0 {
        let lamports = accounts[2].lamports();
        accounts[2].set_lamports(lamports + 1);
    }
    if flags & FLAG_PREWRITE_A != 0 {
        write_u64(&mut accounts[2], 16, PRE_MARK)?;
    }
    if flags & FLAG_PREGROW_A != 0 {
        let a = &mut accounts[2];
        let old_len = a.data_len();
        unsafe {
            (*a.account_mut_ptr()).data_len = (old_len + PREGROW_LEN) as u64;
            core::ptr::write_bytes(a.data_mut_ptr().add(old_len), 0xCC, PREGROW_LEN);
        }
    }

    let mut metas = forwarded_metas(accounts);
    if flags & FLAG_DUP_A != 0 {
        metas[1] = CpiAccountMeta::new(2, true, false);
    }
    let callee_id = *accounts[1].address().as_array();
    let ix = CpiInstruction::new(&callee_id, &metas, inner);

    let before = unsafe { sol_remaining_compute_units() };
    let result = if flags & FLAG_PLAIN != 0 {
        invoke_signed_v2(&ix, &[]);
        Ok(())
    } else {
        try_invoke_signed_v2(&ix, &[], max_cu)
    };
    let after = unsafe { sol_remaining_compute_units() };

    // What the caller sees of A after the try.
    let a_lamports = accounts[2].lamports();
    let a_data_len = accounts[2].data_len() as u64;
    let a_data = read_u64(&accounts[2], 0);
    let return_data_len =
        unsafe { sol_get_return_data(core::ptr::null_mut(), 0, [0u8; 32].as_mut_ptr()) };

    let state = &mut accounts[0];
    write_u64(state, state::RESULT, result.is_err() as u64)?;
    write_u64(state, state::TRY_CU, before - after)?;
    write_u64(state, state::A_LAMPORTS, a_lamports)?;
    write_u64(state, state::A_DATA_LEN, a_data_len)?;
    write_u64(state, state::A_DATA, a_data)?;
    write_u64(state, state::RETURN_DATA_LEN, return_data_len)?;
    write_u64(state, state::SECOND_RESULT, u64::MAX)?;

    if flags & FLAG_POSTWRITE_A != 0 {
        let seen = read_u64(&accounts[2], 16);
        write_u64(&mut accounts[0], state::PRE_SEEN, seen)?;
        write_u64(&mut accounts[2], 24, POST_MARK)?;
    }

    if flags & FLAG_SECOND_TRY != 0 {
        let ix = CpiInstruction::new(&callee_id, &metas, &[OP_WRITE_FLUSH_OK]);
        let second = try_invoke_signed_v2(&ix, &[], max_cu);
        write_u64(&mut accounts[0], state::SECOND_RESULT, second.is_err() as u64)?;
    }

    if flags & FLAG_SIBLING != 0 {
        let ix = CpiInstruction::new(&callee_id, &metas, &[OP_SIBLING]);
        invoke_signed_v2(&ix, &[]);
    }
    Ok(())
}

fn caller_try_seq(accounts: &mut [AccountView], args: &[u8], logged: bool) -> ProgramResult {
    let metas = forwarded_metas(accounts);
    let callee_id = *accounts[1].address().as_array();
    let count = args[0] as usize;
    let mut rest = &args[1..];
    let mut failures = 0u64;
    for i in 0..count {
        let max_cu = u64::from_le_bytes(rest[..8].try_into().unwrap());
        let len = rest[8] as usize;
        let inner = &rest[9..9 + len];
        rest = &rest[9 + len..];
        let ix = CpiInstruction::new(&callee_id, &metas, inner);
        if logged {
            log(&numbered(b"caller before try ?", i));
        }
        let before = unsafe { sol_remaining_compute_units() };
        let failed = try_invoke_signed_v2(&ix, &[], max_cu).is_err();
        let after = unsafe { sol_remaining_compute_units() };
        if logged {
            match failed {
                true => log(&numbered(b"caller after try ? failed", i)),
                false => log(&numbered(b"caller after try ? ok", i)),
            }
        }
        failures |= (failed as u64) << i;
        write_u64(&mut accounts[0], state::SEQ_CU + 8 * i, before - after)?;
    }
    write_u64(&mut accounts[0], state::SEQ_RESULTS, failures)
}

fn log(message: &[u8]) {
    unsafe { sol_log_(message.as_ptr(), message.len() as u64) };
}

/// Logs `fields` as a `Program data:` event.
fn event(fields: &[&[u8]]) {
    unsafe { sol_log_data(fields.as_ptr() as *const u8, fields.len() as u64) };
}

/// Replaces the `?` in `template` with the digit `i`.
fn numbered<const N: usize>(template: &[u8; N], i: usize) -> [u8; N] {
    let mut message = *template;
    for b in message.iter_mut() {
        if *b == b'?' {
            *b = b'0' + i as u8;
        }
    }
    message
}

/// Logs a message and an event, then self-CPIs (callee account 2 is this program) into
/// OP_EMIT_NESTED, which logs one more of each.
fn emit(accounts: &[AccountView]) {
    log(b"callee message");
    event(&[b"callee", b"event"]);
    let metas = [CpiAccountMeta::new(2, false, false)];
    let ix = CpiInstruction::new(accounts[2].address().as_array(), &metas, &[OP_EMIT_NESTED]);
    invoke_signed_v2(&ix, &[]);
}

/// Logs 100 messages of 200 bytes, twice the transaction's 10 KB log limit.
fn emit_flood() {
    let message = [b'x'; 200];
    for _ in 0..100 {
        log(&message);
    }
}

/// Nested self-CPI that makes the runtime sync A and B into the transaction accounts.
fn flush(accounts: &[AccountView]) {
    let metas = [CpiAccountMeta::new(0, true, false), CpiAccountMeta::new(1, true, false)];
    let ix = CpiInstruction::new(accounts[2].address().as_array(), &metas, &[OP_NOOP]);
    invoke_signed_v2(&ix, &[]);
}

fn write_and_move(accounts: &mut [AccountView]) -> ProgramResult {
    write_u64(&mut accounts[0], 0, CALLEE_MARK)?;
    let a = accounts[0].lamports();
    accounts[0].set_lamports(a - MOVED_LAMPORTS);
    let b = accounts[1].lamports();
    accounts[1].set_lamports(b + MOVED_LAMPORTS);
    Ok(())
}

fn callee(op: u8, accounts: &mut [AccountView]) -> ProgramResult {
    match op {
        OP_WRITE_FLUSH_FAIL => {
            write_and_move(accounts)?;
            flush(accounts);
            Err(ProgramError::Custom(CALLEE_ERROR))
        }
        OP_WRITE_FLUSH_OK => {
            write_and_move(accounts)?;
            flush(accounts);
            unsafe { sol_set_return_data(b"ok".as_ptr(), 2) };
            Ok(())
        }
        OP_WRITE_FAIL => {
            write_u64(&mut accounts[0], 0, CALLEE_MARK)?;
            Err(ProgramError::Custom(CALLEE_ERROR))
        }
        OP_REALLOC_FAIL => {
            let a = &mut accounts[0];
            let old_len = a.data_len();
            unsafe {
                (*a.account_mut_ptr()).data_len = (old_len + 1024) as u64;
                core::ptr::write_bytes(a.data_mut_ptr().add(old_len), 0xEE, 1024);
            }
            flush(accounts);
            Err(ProgramError::Custom(CALLEE_ERROR))
        }
        OP_BURN => loop {
            core::hint::black_box(());
        },
        OP_FAULT => {
            unsafe { core::ptr::write_volatile(8 as *mut u64, 1) };
            Ok(())
        }
        OP_SYSTEM_TRANSFER_FAIL => {
            let mut data = [0u8; 12];
            data[0] = 2; // SystemInstruction::Transfer
            data[4..].copy_from_slice(&TRANSFERRED_LAMPORTS.to_le_bytes());
            let metas = [CpiAccountMeta::new(3, true, true), CpiAccountMeta::new(1, true, false)];
            let ix = CpiInstruction::new(accounts[4].address().as_array(), &metas, &data);
            invoke_signed_v2(&ix, &[]);
            Err(ProgramError::Custom(CALLEE_ERROR))
        }
        OP_RETURN_DATA_FAIL => {
            unsafe { sol_set_return_data(b"poison".as_ptr(), 6) };
            Err(ProgramError::Custom(CALLEE_ERROR))
        }
        OP_REENTER => {
            let ix = CpiInstruction::new(accounts[5].address().as_array(), &[], &[OP_NOOP]);
            invoke_signed_v2(&ix, &[]);
            Ok(())
        }
        OP_TRY_AT_DEPTH_2 => {
            let ix = CpiInstruction::new(accounts[2].address().as_array(), &[], &[OP_NOOP]);
            // Never returns: the runtime aborts the transaction.
            let _ = try_invoke_signed_v2(&ix, &[], 10_000);
            Ok(())
        }
        OP_NOOP => Ok(()),
        OP_EMIT_OK => {
            emit(accounts);
            Ok(())
        }
        F_EMIT => {
            emit(accounts);
            Err(ProgramError::Custom(CALLEE_ERROR))
        }
        OP_EMIT_NESTED => {
            log(b"nested message");
            event(&[b"nested", b"event"]);
            Ok(())
        }
        F_EMIT_FLOOD => {
            emit_flood();
            Err(ProgramError::Custom(CALLEE_ERROR))
        }
        OP_EMIT_FLOOD => {
            emit_flood();
            Ok(())
        }
        OP_DRAIN_OK => {
            let drained = accounts[0].lamports() - 1;
            accounts[0].set_lamports(1);
            let b = accounts[1].lamports();
            accounts[1].set_lamports(b + drained);
            Ok(())
        }
        OP_FILL_TRACE => {
            let ix = CpiInstruction::new(accounts[2].address().as_array(), &[], &[OP_NOOP]);
            // The runtime aborts this program once the trace is full.
            loop {
                invoke_signed_v2(&ix, &[]);
            }
        }
        OP_LOADER_SET_AUTHORITY => {
            let metas = [
                CpiAccountMeta::new(7, true, false),
                CpiAccountMeta::new(3, false, true),
                CpiAccountMeta::new(1, false, false),
            ];
            let data = [4, 0, 0, 0]; // UpgradeableLoaderInstruction::SetAuthority
            let ix = CpiInstruction::new(accounts[6].address().as_array(), &metas, &data);
            invoke_signed_v2(&ix, &[]);
            Ok(())
        }
        OP_SIBLING => {
            let mut meta = [0u64; 2]; // ProcessedSiblingInstruction { data_len, accounts_len }
            let mut program_id = [0u8; 32];
            let found = unsafe {
                sol_get_processed_sibling_instruction(
                    0,
                    meta.as_mut_ptr() as *mut u8,
                    program_id.as_mut_ptr(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                )
            };
            write_u64(&mut accounts[0], 8, found)
        }
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

/// Recurses until the VM's call stack overflows.
#[inline(never)]
fn recurse(depth: u64) -> u64 {
    if depth == u64::MAX {
        return 0;
    }
    let frame = core::hint::black_box([depth; 64]);
    frame[0].wrapping_add(recurse(depth + 1))
}

fn system_transfer(accounts: &[AccountView], from: u16, to: u16, lamports: u64, from_signs: bool) {
    let mut data = [0u8; 12];
    data[0] = 2; // SystemInstruction::Transfer
    data[4..].copy_from_slice(&lamports.to_le_bytes());
    let metas = [CpiAccountMeta::new(from, true, from_signs), CpiAccountMeta::new(to, true, false)];
    let ix = CpiInstruction::new(accounts[4].address().as_array(), &metas, &data);
    invoke_signed_v2(&ix, &[]);
}

fn grow_a(accounts: &mut [AccountView]) {
    unsafe { (*accounts[0].account_mut_ptr()).data_len += GROW_LEN as u64 };
}

fn system_allocate_user(accounts: &[AccountView]) {
    let mut data = [0u8; 12];
    data[0] = 8; // SystemInstruction::Allocate
    data[4..].copy_from_slice(&ALLOCATE_LEN.to_le_bytes());
    let metas = [CpiAccountMeta::new(3, true, true)];
    let ix = CpiInstruction::new(accounts[4].address().as_array(), &metas, &data);
    invoke_signed_v2(&ix, &[]);
}

/// Callee operations that misbehave after leaving writes behind. Accounts as in `callee`:
///   0 A, 1 B, 2 callee program, 3 user (signer), 4 system, 5 caller program, 6 loader-v3,
///   7 program data.
fn attack(op: u8, program_id: &Address, accounts: &mut [AccountView]) -> ProgramResult {
    let self_id = program_id.as_array();
    if op == OP_RECURSE {
        // Account 0 is this program, which a v2 CPI must be able to find in its accounts.
        let metas = [CpiAccountMeta::new(0, false, false)];
        let ix = CpiInstruction::new(self_id, &metas, &[OP_RECURSE]);
        invoke_signed_v2(&ix, &[]);
        return Ok(());
    }
    if op == OP_GROW_10K {
        grow_a(accounts);
        return Ok(());
    }
    if op == OP_REPORT_CU {
        let remaining = unsafe { sol_remaining_compute_units() };
        return write_u64(&mut accounts[0], 8, remaining);
    }

    write_and_move(accounts)?;
    flush(accounts);

    match op {
        F_ABORT => panic!("attack"),
        F_FAULT_READ => {
            core::hint::black_box(unsafe { core::ptr::read_volatile(0xA_0000_0000 as *const u64) });
        }
        F_STACK_OVERFLOW => {
            core::hint::black_box(recurse(0));
        }
        F_CU_IN_SYSCALL => unsafe {
            // sol_log_ charges max(100, len) before it reads the message.
            let remaining = sol_remaining_compute_units();
            sol_log_(accounts[0].data_ptr(), remaining + 1);
        },
        F_CALL_DEPTH => {
            let metas = [CpiAccountMeta::new(2, false, false)];
            let ix = CpiInstruction::new(self_id, &metas, &[OP_RECURSE]);
            invoke_signed_v2(&ix, &[]);
        }
        F_PRIV_WRITE => {
            let metas = [CpiAccountMeta::new(2, true, false)];
            let ix = CpiInstruction::new(self_id, &metas, &[OP_NOOP]);
            invoke_signed_v2(&ix, &[]);
        }
        F_PRIV_SIGN => {
            let metas = [CpiAccountMeta::new(0, true, true)];
            let ix = CpiInstruction::new(self_id, &metas, &[OP_NOOP]);
            invoke_signed_v2(&ix, &[]);
        }
        F_UNBALANCED => {
            let a = accounts[0].lamports();
            accounts[0].set_lamports(a + 1);
        }
        F_EXTERNAL_SPEND => {
            let user = accounts[3].lamports();
            accounts[3].set_lamports(user - 1);
            let b = accounts[1].lamports();
            accounts[1].set_lamports(b + 1);
        }
        F_EXTERNAL_DATA => unsafe {
            *accounts[7].data_mut_ptr() ^= 1;
        },
        F_READONLY_DATA => unsafe {
            *accounts[2].data_mut_ptr() ^= 1;
        },
        F_OWNER_CHANGE => unsafe {
            (*accounts[0].account_mut_ptr()).owner = Address::new_from_array([0; 32]);
        },
        F_REALLOC_TOO_BIG => unsafe {
            (*accounts[0].account_mut_ptr()).data_len += 10 * 1024 + 1;
        },
        F_RETURN_DATA_TOO_BIG => {
            let data = [7u8; 1025];
            unsafe { sol_set_return_data(data.as_ptr(), data.len() as u64) };
        }
        F_BAD_CPI_POINTER => {
            unsafe { try_invoke::invoke_signed_v2_raw(0x10, 0, 0) };
        }
        F_BAD_SEEDS => {
            let seed = [1u8; 33];
            let seeds: &[&[u8]] = &[&seed];
            let ix = CpiInstruction::new(self_id, &[], &[OP_NOOP]);
            invoke_signed_v2(&ix, &[seeds]);
        }
        F_NESTED_FAIL => {
            let metas = [
                CpiAccountMeta::new(0, true, false),
                CpiAccountMeta::new(1, true, false),
                CpiAccountMeta::new(2, false, false),
            ];
            let ix = CpiInstruction::new(self_id, &metas, &[OP_WRITE_FLUSH_FAIL]);
            invoke_signed_v2(&ix, &[]);
        }
        F_INVOKE_NON_PROGRAM => {
            let ix = CpiInstruction::new(accounts[7].address().as_array(), &[], &[]);
            invoke_signed_v2(&ix, &[]);
        }
        F_SYSTEM_ERROR => system_transfer(accounts, 3, 1, u64::MAX / 2, true),
        F_MISSING_SIGNATURE => system_transfer(accounts, 1, 3, 1, false),
        F_HEAP_OOB => unsafe {
            core::ptr::write_volatile((0x3_0000_0000u64 + 64 * 1024) as *mut u64, 1);
        },
        F_EXECUTABLE => unsafe {
            (*accounts[0].account_mut_ptr()).executable = 1;
        },
        F_READONLY_LAMPORTS => {
            let a = accounts[0].lamports();
            accounts[0].set_lamports(a - 1);
            let p = accounts[2].lamports();
            accounts[2].set_lamports(p + 1);
        }
        F_GROW_10K => {
            grow_a(accounts);
            flush(accounts);
            return Err(ProgramError::Custom(CALLEE_ERROR));
        }
        F_ALLOCATE => {
            system_allocate_user(accounts);
            return Err(ProgramError::Custom(CALLEE_ERROR));
        }
        F_LOADER_CLOSE => {
            let metas = [
                CpiAccountMeta::new(7, true, false),
                CpiAccountMeta::new(3, true, true),
                CpiAccountMeta::new(3, true, true),
                CpiAccountMeta::new(5, true, false),
            ];
            let data = [5, 0, 0, 0]; // UpgradeableLoaderInstruction::Close
            let ix = CpiInstruction::new(accounts[6].address().as_array(), &metas, &data);
            invoke_signed_v2(&ix, &[]);
            return Err(ProgramError::Custom(CALLEE_ERROR));
        }
        _ => return Err(ProgramError::InvalidInstructionData),
    }
    // Operations that are only invalid at exit (unbalanced, external spend, ...) end here.
    Ok(())
}
