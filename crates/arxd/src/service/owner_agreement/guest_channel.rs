//! Guest end of tools/ci/paired_nss/boots.py. The boot supervisor supplies
//! the private virtio port and independently selects the enrolled boot. Its
//! external watchdog must cover all I/O, including READY and the final ACK.
#![forbid(unsafe_code)]

use super::*;
use sha2::{Digest as _, Sha256};
use std::io::{Read, Write};

const CONTROL: &[u8] = b"A Bind=OK Revalidate=OK Preflight=OK \
    local=base candidate=base service=base observer=base custody=OK finish=OK\n";
const CHANGED: &[u8] =
    b"B Bind=Identity@Compare.Disagreement Preflight=PreflightFailed@Compare.Disagreement \
    local=base candidate=base service=alternate observer=alternate custody=OK finish=OK\n";
const ACK: &[u8] = b"ARXNSS1 ACK\n";
const MAX_BINDING: usize = 16 * 1024;
const FIXTURE: &str = "7fe1cfb74f627be1fad345923bed8c120933fe6c10154fe42e0e5327a00690df";

fn read<const N: usize>(port: &mut impl Read) -> Checked<[u8; N]> {
    let mut bytes = [0; N];
    port.read_exact(&mut bytes).map_err(|_| Stop::Frame)?;
    Ok(bytes)
}

fn send(port: &mut impl Write, bytes: &[u8]) -> Checked<()> {
    port.write_all(bytes).map_err(|_| Stop::Frame)
}

fn binding(bytes: &[u8]) -> Checked<Digest> {
    if !(1..=MAX_BINDING).contains(&bytes.len()) {
        return Err(Stop::Capacity);
    }
    let digest = Sha256::digest(bytes);
    if hex::encode(digest) != FIXTURE {
        return Err(Stop::Decision);
    }
    Ok(digest.into())
}

// Only the proof tests supply a fixture driver. The actual entry below
// obtains Outcome from GuestBoot::candidate after the final rendezvous.
pub(in super::super) fn exchange(
    port: &mut (impl Read + Write),
    enrolled: Boot,
    run: impl FnOnce(Trial<'_>) -> Checked<Outcome>,
) -> Checked<()> {
    send(port, b"ARXNSS1 READY\n")?;
    port.flush().map_err(|_| Stop::Frame)?;
    let [tag] = read(port)?;
    let nonce: Digest = read(port)?;
    match (enrolled, tag) {
        (Boot::Control, b'A') => {
            let Outcome::Bound(bytes) = run(Trial::Control)? else {
                return Err(Stop::Decision);
            };
            binding(&bytes)?;
            let size = u32::try_from(bytes.len()).map_err(|_| Stop::Capacity)?;
            send(port, &nonce)?;
            send(port, CONTROL)?;
            send(port, &size.to_be_bytes())?;
            send(port, &bytes)?;
        }
        (Boot::Changed, b'B') => {
            let pin: Digest = read(port)?;
            let size = u32::from_be_bytes(read(port)?) as usize;
            if !(1..=MAX_BINDING).contains(&size) {
                return Err(Stop::Capacity);
            }
            let mut prior = vec![0; size];
            port.read_exact(&mut prior).map_err(|_| Stop::Frame)?;
            if binding(&prior)? != pin {
                return Err(Stop::Decision);
            }
            let Outcome::RefusedBoth = run(Trial::Changed {
                prior: &prior,
                pin: &pin,
            })?
            else {
                return Err(Stop::Decision);
            };
            let receipt = Sha256::new()
                .chain_update(nonce)
                .chain_update(&prior)
                .finalize();
            send(port, &nonce)?;
            send(port, CHANGED)?;
            send(port, &receipt)?;
        }
        _ => return Err(Stop::Enrollment),
    }
    port.flush().map_err(|_| Stop::Frame)?;
    if read::<{ ACK.len() }>(port)? != ACK {
        return Err(Stop::Frame);
    }
    Ok(())
}

impl<M: Manager<Pidfd>, E: Evidence<Pidfd>, W: Witness, F: FnMut(Scope) -> Observation<W>>
    GuestBoot<'_, M, E, F>
{
    pub fn candidate_on(
        self,
        port: &mut (impl Read + Write),
        enrolled: Boot,
        supervisor: &mut impl Supervisor,
    ) -> Checked<()> {
        exchange(port, enrolled, |trial| self.candidate(trial, supervisor))
    }
}
