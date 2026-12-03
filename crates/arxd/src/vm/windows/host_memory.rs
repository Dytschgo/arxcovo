use crate::vm::qualification_record::ReserveCheck;
use std::mem::size_of;
use windows_sys::Win32::System::{
    SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX},
    Threading::GetActiveProcessorCount,
};

pub(super) fn measured_host_resources() -> Result<(u32, u64), ReserveCheck> {
    measured_host_memory().map(|(cpus, memory)| (cpus, memory.ullAvailPhys))
}

pub(super) fn measured_host_memory() -> Result<(u32, MEMORYSTATUSEX), ReserveCheck> {
    let mut memory = MEMORYSTATUSEX {
        dwLength: u32::try_from(size_of::<MEMORYSTATUSEX>())
            .expect("MEMORYSTATUSEX size fits in u32"),
        ..Default::default()
    };
    // Processor count spans groups; effective Job scope still needs qualification.
    let cpus = unsafe { GetActiveProcessorCount(u16::MAX) };
    check_host_resources(
        cpus,
        || (unsafe { GlobalMemoryStatusEx(&raw mut memory) } != 0).then_some(memory),
        |sample| sample.ullAvailPhys,
    )
}

fn check_host_resources<T>(
    cpus: u32,
    memory: impl FnOnce() -> Option<T>,
    physical_bytes: impl FnOnce(&T) -> u64,
) -> Result<(u32, T), ReserveCheck> {
    if cpus == 0 {
        return Err(ReserveCheck::ActiveCpusUnavailable);
    }
    let memory = memory().ok_or(ReserveCheck::MemoryStatusUnavailable)?;
    if physical_bytes(&memory) == 0 {
        return Err(ReserveCheck::AvailableRamSourceZero);
    }
    Ok((cpus, memory))
}

#[cfg(test)]
#[test]
fn host_memory_distinguishes_unavailable_and_measured_zero() {
    assert_eq!(
        check_host_resources(16, || None, |sample: &u64| *sample),
        Err(ReserveCheck::MemoryStatusUnavailable)
    );
    assert_eq!(
        check_host_resources(16, || Some(0), |sample| *sample),
        Err(ReserveCheck::AvailableRamSourceZero)
    );
    assert_eq!(
        check_host_resources(16, || Some(1), |sample| *sample),
        Ok((16, 1))
    );
    assert_eq!(
        check_host_resources(
            0,
            || panic!("CPU count failed before memory could be read"),
            |sample: &u64| *sample
        ),
        Err(ReserveCheck::ActiveCpusUnavailable)
    );
}
