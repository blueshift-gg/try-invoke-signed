//! Program-side bindings for `sol_invoke_signed_v2` and the proposed `sol_try_invoke_signed_v2`.
//!
//! Both syscalls take an instruction whose accounts are referenced by their index in the
//! calling instruction, instead of `AccountInfo`s.
#![no_std]

use core::marker::PhantomData;

/// An account passed to a CPI, by its index in the calling instruction.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CpiAccountMeta {
    pub account_index: u16,
    pub is_writable: u8,
    pub is_signer: u8,
}

impl CpiAccountMeta {
    pub const fn new(account_index: u16, is_writable: bool, is_signer: bool) -> Self {
        Self {
            account_index,
            is_writable: is_writable as u8,
            is_signer: is_signer as u8,
        }
    }
}

/// The instruction layout read by the runtime (`SolInstruction`).
#[repr(C)]
pub struct CpiInstruction<'a> {
    program_id: *const [u8; 32],
    accounts: *const CpiAccountMeta,
    accounts_len: u64,
    data: *const u8,
    data_len: u64,
    _borrows: PhantomData<&'a ()>,
}

impl<'a> CpiInstruction<'a> {
    pub fn new(program_id: &'a [u8; 32], accounts: &'a [CpiAccountMeta], data: &'a [u8]) -> Self {
        Self {
            program_id,
            accounts: accounts.as_ptr(),
            accounts_len: accounts.len() as u64,
            data: data.as_ptr(),
            data_len: data.len() as u64,
            _borrows: PhantomData,
        }
    }
}

/// The tried CPI failed. Every account it could write was restored, and the whole compute
/// unit sub-meter was spent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TryInvokeError;

#[cfg(target_os = "solana")]
mod syscalls {
    solana_define_syscall::define_syscall!(fn sol_invoke_signed_v2(instruction_addr: *const u8, signers_seeds_addr: *const u8, signers_seeds_len: u64) -> u64);
    solana_define_syscall::define_syscall!(fn sol_try_invoke_signed_v2(instruction_addr: *const u8, signers_seeds_addr: *const u8, signers_seeds_len: u64, max_compute_units: u64) -> u64);
}

/// Invokes a program. Any failure in the callee aborts the transaction.
pub fn invoke_signed_v2(instruction: &CpiInstruction, signers_seeds: &[&[&[u8]]]) -> u64 {
    #[cfg(target_os = "solana")]
    unsafe {
        syscalls::sol_invoke_signed_v2(
            instruction as *const _ as *const u8,
            signers_seeds.as_ptr() as *const u8,
            signers_seeds.len() as u64,
        )
    }
    #[cfg(not(target_os = "solana"))]
    {
        let _ = (instruction, signers_seeds);
        unimplemented!("sol_invoke_signed_v2 is only available on-chain")
    }
}

/// Calls `sol_invoke_signed_v2` with raw addresses, for testing how the runtime handles bad ones.
///
/// # Safety
/// The runtime validates every address, but the call may abort the transaction.
pub unsafe fn invoke_signed_v2_raw(
    instruction_addr: u64,
    signers_seeds_addr: u64,
    signers_seeds_len: u64,
) -> u64 {
    #[cfg(target_os = "solana")]
    unsafe {
        syscalls::sol_invoke_signed_v2(
            instruction_addr as *const u8,
            signers_seeds_addr as *const u8,
            signers_seeds_len,
        )
    }
    #[cfg(not(target_os = "solana"))]
    {
        let _ = (instruction_addr, signers_seeds_addr, signers_seeds_len);
        unimplemented!("sol_invoke_signed_v2 is only available on-chain")
    }
}

/// Invokes a program on a sub-meter of `max_compute_units`, recovering from its failure.
///
/// Only callable from a top-level instruction. Errors in the arguments themselves (bad pointers,
/// privilege escalation, unknown accounts, more compute units than remain) still abort the
/// transaction.
#[must_use = "a failed try is rolled back silently, the caller must handle the error"]
pub fn try_invoke_signed_v2(
    instruction: &CpiInstruction,
    signers_seeds: &[&[&[u8]]],
    max_compute_units: u64,
) -> Result<(), TryInvokeError> {
    #[cfg(target_os = "solana")]
    let status = unsafe {
        syscalls::sol_try_invoke_signed_v2(
            instruction as *const _ as *const u8,
            signers_seeds.as_ptr() as *const u8,
            signers_seeds.len() as u64,
            max_compute_units,
        )
    };
    #[cfg(not(target_os = "solana"))]
    let status: u64 = {
        let _ = (instruction, signers_seeds, max_compute_units);
        unimplemented!("sol_try_invoke_signed_v2 is only available on-chain")
    };
    match status {
        0 => Ok(()),
        _ => Err(TryInvokeError),
    }
}
