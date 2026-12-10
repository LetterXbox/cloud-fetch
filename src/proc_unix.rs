use std::io;
use std::process::Child;
use std::sync::atomic::{AtomicI32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

static STOP_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn handle_signal(sig: libc::c_int) {
    STOP_SIGNAL.store(sig, Ordering::SeqCst);
}

pub struct SignalGuard {
    old_int: libc::sigaction,
    old_term: libc::sigaction,
}

impl SignalGuard {
    pub fn install() -> Self {
        STOP_SIGNAL.store(0, Ordering::SeqCst);
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = handle_signal as *const () as usize;
            libc::sigemptyset(&mut action.sa_mask);
            action.sa_flags = 0;
            let mut old_int: libc::sigaction = std::mem::zeroed();
            let mut old_term: libc::sigaction = std::mem::zeroed();
            libc::sigaction(libc::SIGINT, &action, &mut old_int);
            libc::sigaction(libc::SIGTERM, &action, &mut old_term);
            Self { old_int, old_term }
        }
    }

    pub fn received(&self) -> Option<i32> {
        let sig = STOP_SIGNAL.load(Ordering::SeqCst);
        if sig != 0 { Some(sig) } else { None }
    }
}

impl Drop for SignalGuard {
    fn drop(&mut self) {
        unsafe {
            libc::sigaction(libc::SIGINT, &self.old_int, std::ptr::null_mut());
            libc::sigaction(libc::SIGTERM, &self.old_term, std::ptr::null_mut());
        }
    }
}

pub fn global_stop_signal() -> Option<i32> {
    let sig = STOP_SIGNAL.load(Ordering::SeqCst);
    if sig != 0 { Some(sig) } else { None }
}

pub fn process_group_alive(pgid: i32) -> bool {
    let rc = unsafe { libc::killpg(pgid, 0) };
    if rc == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

pub fn terminate_process_group(child: &mut Child, term_timeout: Duration, kill_timeout: Duration) {
    let pgid = child.id() as i32;
    let leader_done = matches!(child.try_wait(), Ok(Some(_)));
    if !leader_done || process_group_alive(pgid) {
        unsafe {
            libc::killpg(pgid, libc::SIGTERM);
        }
    }
    let deadline = Instant::now() + term_timeout;
    while Instant::now() < deadline {
        let done = matches!(child.try_wait(), Ok(Some(_)));
        if done && !process_group_alive(pgid) {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let done = matches!(child.try_wait(), Ok(Some(_)));
    if !done || process_group_alive(pgid) {
        unsafe {
            libc::killpg(pgid, libc::SIGKILL);
        }
    }
    let kill_deadline = Instant::now() + kill_timeout;
    while Instant::now() < kill_deadline {
        let done = matches!(child.try_wait(), Ok(Some(_)));
        if done && !process_group_alive(pgid) {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let _ = child.try_wait();
}

pub fn configure_child_session(cmd: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    let parent_pid = unsafe { libc::getpid() };
    unsafe {
        cmd.pre_exec(move || {
            libc::setsid();
            #[cfg(target_os = "linux")]
            {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
            }
            if libc::getppid() != parent_pid {
                libc::_exit(143);
            }
            Ok(())
        });
    }
}
