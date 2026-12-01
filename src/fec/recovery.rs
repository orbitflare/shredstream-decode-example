use super::fec_set::{FecSet, RecoveredShred};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::time::{Duration, Instant};

pub struct RecoveryJob {
    pub slot: u64,
    pub set: FecSet,
}

pub struct Recovered {
    pub slot: u64,
    pub shreds: Vec<RecoveredShred>,
}

/// Runs Reed-Solomon recovery on its own thread so the receive loop never
/// stalls. Most rebuilt shreds are in flight rather than lost, so recovery
/// races the network. Busy-polls for `spin` after each job.
pub fn spawn_recovery_worker(spin: Duration) -> (Sender<RecoveryJob>, Receiver<Recovered>) {
    let (job_tx, job_rx) = mpsc::channel::<RecoveryJob>();
    let (result_tx, result_rx) = mpsc::channel();

    std::thread::Builder::new()
        .name("fec-recovery".into())
        .spawn(move || {
            let mut idle_since = Instant::now();
            loop {
                let job = match job_rx.try_recv() {
                    Ok(job) => job,
                    Err(TryRecvError::Empty) if idle_since.elapsed() < spin => {
                        std::hint::spin_loop();
                        continue;
                    }
                    Err(TryRecvError::Empty) => match job_rx.recv() {
                        Ok(job) => job,
                        Err(_) => return,
                    },
                    Err(TryRecvError::Disconnected) => return,
                };

                let RecoveryJob { slot, mut set } = job;
                match set.reassemble() {
                    Ok(shreds) if shreds.is_empty() => {}
                    Ok(shreds) => {
                        if result_tx.send(Recovered { slot, shreds }).is_err() {
                            return;
                        }
                    }
                    Err(e) => {
                        tracing::warn!(slot, fec_idx = set.fec_set_index, error = %e, "FEC reassembly failed");
                    }
                }
                idle_since = Instant::now();
            }
        })
        .expect("spawn fec-recovery thread");

    (job_tx, result_rx)
}
