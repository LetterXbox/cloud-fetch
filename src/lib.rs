pub mod budget;
pub mod commands;
pub mod config;
pub mod gcp;
pub mod locks;
pub mod proc_unix;
pub mod provider;
pub mod runner;
pub mod ssh;
pub mod vm_assets;

use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, OnceLock};
use std::thread;
use std::time::Duration;

static STDERR_STALLED: AtomicBool = AtomicBool::new(false);

fn stderr_sender() -> &'static mpsc::SyncSender<(String, mpsc::SyncSender<()>)> {
    static TX: OnceLock<mpsc::SyncSender<(String, mpsc::SyncSender<()>)>> = OnceLock::new();
    TX.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<(String, mpsc::SyncSender<()>)>(64);
        let _ = thread::Builder::new().name("stderr-writer".into()).spawn(move || {
            while let Ok((msg, done)) = rx.recv() {
                let mut err = io::stderr().lock();
                let _ = err.write_all(msg.as_bytes());
                let _ = err.flush();
                drop(err);
                STDERR_STALLED.store(false, Ordering::Release);
                let _ = done.send(());
            }
        });
        tx
    })
}

pub fn write_stdout_line(line: &str) -> io::Result<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "{line}")?;
    out.flush()
}

pub fn write_stderr_line(line: &str) {
    if STDERR_STALLED.load(Ordering::Acquire) {
        return;
    }
    let tx = stderr_sender();
    let (done_tx, done_rx) = mpsc::sync_channel(1);
    let msg = format!("{line}\n");
    if tx.try_send((msg, done_tx)).is_err() {
        return;
    }
    if done_rx.recv_timeout(Duration::from_millis(250)).is_err() {
        STDERR_STALLED.store(true, Ordering::Release);
    }
}
