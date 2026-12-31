//! Starts the real program.

use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpListener};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::{Duration, Instant};

use crate::support::net::{TempFile, TestCert};

const PROGRAM: &str = env!("CARGO_BIN_EXE_rmbt-server");

/// Run the program with `args`, which must end by itself.
pub fn run(args: &[&str]) -> Output {
    let mut child = Command::new(PROGRAM)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if wait(&mut child).is_none() {
        child.kill().unwrap();
        panic!("still running: {args:?}: {:?}", child.wait_with_output());
    }
    child.wait_with_output().unwrap()
}

/// Wait for up to five seconds until the program ends.
fn wait(child: &mut Child) -> Option<ExitStatus> {
    let until = Instant::now() + Duration::from_secs(5);
    while Instant::now() < until {
        if let Some(status) = child.try_wait().unwrap() {
            return Some(status);
        }
        thread::sleep(Duration::from_millis(10));
    }
    None
}

/// A local address that is free at the moment. Each one is given out once, and the system does not
/// use these ports for outgoing connections, so that no other test takes it.
pub fn free_addr() -> SocketAddr {
    static NEXT_PORT: AtomicU16 = AtomicU16::new(20_000);
    std::iter::repeat_with(|| NEXT_PORT.fetch_add(1, Ordering::Relaxed))
        .map(|port| SocketAddr::from(([127, 0, 0, 1], port)))
        .find(|addr| TcpListener::bind(addr).is_ok())
        .unwrap()
}

/// The running program; it is stopped at the end of the test.
pub struct Program {
    pub tcp: SocketAddr,
    pub tls: SocketAddr,
    pub cert: TestCert,
    child: Child,
    lines: Receiver<String>,
    log: Vec<String>,
    _keys: TempFile,
}

impl Program {
    /// Start with a TCP and a TLS address, 4 workers, the key `new-secret` (label `new`), and
    /// `extra`, which may override these. Returns once it is ready for connections.
    pub fn start(extra: &[&str]) -> Self {
        Self::start_as(|| Command::new(PROGRAM), extra)
    }

    /// The same, with this environment variable `HOSTNAME`, or without one.
    pub fn start_with_hostname(name: Option<&str>, extra: &[&str]) -> Self {
        let command = || {
            let mut program = Command::new(PROGRAM);
            match name {
                Some(name) => program.env("HOSTNAME", name),
                None => program.env_remove("HOSTNAME"),
            };
            program
        };
        Self::start_as(command, extra)
    }

    /// The same, but with a limit for open files and connections, such as `-n 20`. With `-S`, the
    /// program itself may raise it.
    #[cfg(unix)]
    pub fn start_with_open_files(limit: &str, extra: &[&str]) -> Self {
        let limited = format!("ulimit {limit} && exec \"$0\" \"$@\"");
        let command = || {
            let mut shell = Command::new("sh");
            shell.args(["-c", &limited, PROGRAM]);
            shell
        };
        Self::start_as(command, extra)
    }

    fn start_as(command: impl Fn() -> Command, extra: &[&str]) -> Self {
        // Another test may take a free port first, so try again.
        for _ in 0..5 {
            let mut program = Self::spawn(command(), extra);
            if program.logged("ready for connections") {
                return program;
            }
            eprintln!("the program did not start: {:#?}", program.log);
        }
        panic!("the program does not start");
    }

    fn spawn(mut command: Command, extra: &[&str]) -> Self {
        let (tcp, tls) = (free_addr(), free_addr());
        let cert = TestCert::new();
        let keys = TempFile::new("old-secret old\nnew-secret new\n");
        let mut child = command
            .args([
                "-l",
                &tcp.to_string(),
                "-L",
                &tls.to_string(),
                "-c",
                cert.cert.path(),
                "-k",
                cert.key.path(),
            ])
            .args(["-S", keys.path(), "-t", "4", "-log", "debug"])
            .args(extra)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = BufReader::new(child.stderr.take().unwrap());
        let (sender, lines) = channel();
        thread::spawn(move || {
            stderr
                .lines()
                .map_while(Result::ok)
                .all(|line| sender.send(line).is_ok())
        });
        Self {
            tcp,
            tls,
            cert,
            child,
            lines,
            log: Vec::new(),
            _keys: keys,
        }
    }

    /// True once the log has a line with `text`; false if none comes within five seconds.
    pub fn logged(&mut self, text: &str) -> bool {
        let until = Instant::now() + Duration::from_secs(5);
        while !self.log.iter().any(|line| line.contains(text)) {
            match self
                .lines
                .recv_timeout(until.saturating_duration_since(Instant::now()))
            {
                Ok(line) => self.log.push(line),
                Err(_) => return false,
            }
        }
        true
    }

    /// The lines of the log so far.
    pub fn log(&mut self) -> &[String] {
        self.log.extend(self.lines.try_iter());
        &self.log
    }

    /// Send a signal such as `INT`.
    #[cfg(unix)]
    pub fn signal(&self, name: &str) {
        let kill = format!("kill -{name} {}", self.child.id());
        assert!(
            Command::new("sh")
                .args(["-c", &kill])
                .status()
                .unwrap()
                .success()
        );
    }

    /// The most memory it has had so far, in KiB.
    #[cfg(target_os = "linux")]
    pub fn peak_memory(&self) -> usize {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.child.id())).unwrap();
        let peak = status.lines().find_map(|line| line.strip_prefix("VmHWM:"));
        peak.unwrap().trim_end_matches("kB").trim().parse().unwrap()
    }

    /// How many files it may have open now, and how far it may raise that.
    #[cfg(target_os = "linux")]
    pub fn open_files(&self) -> (u64, u64) {
        let limits = std::fs::read_to_string(format!("/proc/{}/limits", self.child.id())).unwrap();
        let line = limits
            .lines()
            .find_map(|l| l.strip_prefix("Max open files"));
        let mut numbers = line.unwrap().split_whitespace().map(|n| n.parse().unwrap());
        (numbers.next().unwrap(), numbers.next().unwrap())
    }

    /// Wait for the program to end.
    #[cfg(unix)]
    pub fn ended(&mut self) -> ExitStatus {
        wait(&mut self.child).expect("still running")
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
