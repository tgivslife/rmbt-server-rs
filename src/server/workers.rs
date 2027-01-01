// Based on open-rmbt-server by RTR-NetTest (Apache-2.0), modified. See NOTICE.

//! The threads that serve the connections, and the queue in front of them.

use anyhow::Context;
use log::{debug, info, warn};
use std::net::TcpStream;
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::address_limit::{AddressLimit, Counted};
use super::{Shared, connection};
use crate::config::constants::STOP_GRACE_SECS;
use crate::events::ConnInfo;
use crate::logger::Sparing;
use crate::stream::{Tcp, TcpHandle};

/// A connection on its way to a worker.
struct Job {
    conn: ConnInfo,
    stream: TcpStream,
    waiting: Counted,
}

pub struct Workers {
    all: Vec<Worker>,
    /// The queue that all of them take their next connection from.
    jobs: SyncSender<Job>,
    /// Who is in it.
    waiting: Arc<AddressLimit>,
    /// Connections that were closed as it was full.
    dropped: Sparing,
}

/// A worker thread as seen from outside.
struct Worker {
    current: Arc<Current>,
    thread: JoinHandle<()>,
}

/// The connection a worker is serving, for ending it from outside.
#[derive(Default)]
struct Current(Mutex<CurrentState>);

#[derive(Default)]
struct CurrentState {
    tcp: TcpHandle,
    /// The worker must not serve any more connections.
    closed: bool,
}

impl Current {
    /// Called by the worker before it serves `tcp`. False if it must not.
    fn set(&self, tcp: &Tcp) -> bool {
        let mut state = self.lock();
        state.tcp = tcp.handle();
        !state.closed
    }

    fn is_open(&self) -> bool {
        self.lock().tcp.is_open()
    }

    fn end_if_overdue(&self) {
        self.lock().tcp.end_if_overdue();
    }

    /// End the connection, and keep the worker from serving another one. Returns false if
    /// there was none.
    fn close(&self) -> bool {
        let mut state = self.lock();
        state.closed = true;
        state.tcp.end("shutdown")
    }

    fn lock(&self) -> MutexGuard<'_, CurrentState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Workers {
    /// Start as many threads as configured.
    pub fn start(shared: &Arc<Shared>) -> anyhow::Result<Self> {
        let number = shared.config.num_workers;
        let queue_length = shared.config.queue_length();
        let (jobs, queue) = mpsc::sync_channel(queue_length);
        let queue = Arc::new(Mutex::new(queue));

        let mut all = Vec::new();
        for id in 0..number {
            let current = Arc::new(Current::default());
            let thread = thread::Builder::new()
                .name(format!("rmbt-worker-{id}"))
                .stack_size(2 * 1024 * 1024)
                .spawn({
                    let (queue, shared, current) = (queue.clone(), shared.clone(), current.clone());
                    move || work(id, &queue, &shared, &current)
                })
                .with_context(|| format!("cannot start worker thread {}", id + 1))?;
            all.push(Worker { current, thread });
        }
        let waiting = AddressLimit::waiting(&shared.config, queue_length);
        Ok(Self {
            all,
            jobs,
            waiting,
            dropped: Sparing::default(),
        })
    }

    /// Let the next free worker serve the connection. It is closed if too many are waiting, in
    /// all or from its address.
    pub fn serve(&mut self, conn: ConnInfo, stream: TcpStream) {
        let Some(waiting) = self.waiting.count(conn.ip, &conn.client) else {
            conn.report_refused("address_limit");
            return;
        };
        let job = Job {
            conn,
            stream,
            waiting,
        };
        if let Err(TrySendError::Full(job) | TrySendError::Disconnected(job)) =
            self.jobs.try_send(job)
        {
            job.conn.report_refused("busy");
            if self.dropped.happened(Instant::now()) {
                warn!(
                    "[conn {}] all workers busy — dropping connection from {}",
                    job.conn.id, job.conn.client
                );
            }
        }
    }

    /// Log how many connections were closed since the last time, if there is anything to say.
    pub fn log_dropped(&mut self) {
        if let Some(more) = self.dropped.more(Instant::now()) {
            warn!("all workers busy — dropped {more} more connection(s)");
        }
    }

    /// End the connections that have exceeded their time limit.
    pub fn end_overdue(&self) {
        for worker in &self.all {
            worker.current.end_if_overdue();
        }
    }

    /// Let the workers finish the connections they have, and end those that take too long.
    pub fn stop(self) {
        // Without its sender, the queue ends once it is empty, and with it each worker.
        drop(self.jobs);
        let all_ended = |time| {
            let until = Instant::now() + time;
            while self.all.iter().any(|w| !w.thread.is_finished()) {
                // The time limits still count, but nobody else looks at them any more.
                self.all.iter().for_each(|w| w.current.end_if_overdue());
                if Instant::now() >= until {
                    return false;
                }
                thread::sleep(Duration::from_millis(10));
            }
            true
        };

        let open = self.all.iter().filter(|w| w.current.is_open()).count();
        if open > 0 {
            info!("waiting up to {STOP_GRACE_SECS} s for {open} open connection(s)");
        }
        if all_ended(Duration::from_secs(STOP_GRACE_SECS)) {
            return;
        }
        let ended = self.all.iter().filter(|w| w.current.close()).count();
        warn!("ended {ended} connection(s) that were still open");
        // They only have to log it.
        if !all_ended(Duration::from_secs(1)) {
            warn!("not all workers have stopped");
        }
    }
}

/// What a worker thread does until the queue ends.
fn work(id: usize, queue: &Mutex<Receiver<Job>>, shared: &Shared, current: &Current) {
    debug!("worker {id} started");

    loop {
        // One free worker waits for a connection, the others for this lock. A statement of
        // its own, so that the lock is released before the connection is served.
        let job = queue.lock().unwrap_or_else(PoisonError::into_inner).recv();
        let Ok(Job {
            conn,
            stream,
            waiting,
        }) = job
        else {
            break; // the server stops
        };
        drop(waiting);
        let Some(login) = shared.logins.count(conn.ip, &conn.client) else {
            conn.report_refused("address_limit");
            continue; // which closes it
        };
        let tcp = Tcp::from(stream);
        if !current.set(&tcp) {
            break;
        }
        connection::serve(&conn, tcp, shared, login);
    }

    debug!("worker {id} stopped");
}
