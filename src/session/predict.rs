//! The client side of predictive echo and roaming (phase 5b and 5c), as
//! noiseshell_go's `session/predict.go`: the channel's output goes through
//! a [`Terminal`] with the `echo_ack` markers at their place in the
//! stream, the user's input is predicted before it is sent, and a
//! heartbeat measures the round trip, keeps the "last contact" banner and
//! moves the connection to a new socket when the server goes silent.

use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::Roam;
use crate::frame::MAX_PAYLOAD;
use crate::log::Logger;
use crate::mux::{Channel, Pinger};
use crate::predict::{TICK_INTERVAL, Terminal};

/// How often a predicting client measures the round trip with a ping
/// (mosh's `ACK_INTERVAL`, its heartbeat).
pub const PING_INTERVAL: Duration = Duration::from_secs(3);
/// A client that has heard nothing from the server for this long moves
/// its connection to a new socket, and again after as long (mosh's
/// `PORT_HOP_INTERVAL`).
pub const PORT_HOP_INTERVAL: Duration = Duration::from_secs(10);

/// Writes the channel's output through the terminal, with the `echo_ack`
/// markers at their place in the stream. Once the terminal fails, the
/// rest of the output is read and dropped.
pub(super) fn copy_predicted(terminal: &Terminal, channel: &Channel) {
    let mut buf = vec![0u8; MAX_PAYLOAD];
    loop {
        match channel.receive_echo(&mut buf) {
            Ok((0, 0)) | Err(_) => return,
            Ok((n, ack)) => {
                if terminal.output(&buf[..n], ack).is_err() {
                    while let Ok(1..) = channel.receive(&mut buf) {}
                    return;
                }
            }
        }
    }
}

/// Predicts each chunk of the user's input before it is sent; returns
/// when the input ends or the channel takes no more.
pub(super) fn copy_input(terminal: &Terminal, channel: &Channel, input: &mut dyn Read) -> bool {
    let mut buf = vec![0u8; MAX_PAYLOAD];
    loop {
        match input.read(&mut buf) {
            Ok(0) => return true,
            Ok(n) => {
                let _ = terminal.input(&buf[..n]);
                let mut w = channel;
                if std::io::Write::write_all(&mut w, &buf[..n]).is_err() {
                    return false;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return true,
        }
    }
}

/// The heartbeat thread; dropping it stops the thread and waits for it.
pub(super) struct Heartbeat {
    stop: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for Heartbeat {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// mosh's client timer loop: it re-checks pending predictions and the
/// "last contact" banner every [`TICK_INTERVAL`], pings the server every
/// [`PING_INTERVAL`] (the round-trip estimate, and a sign of life when
/// nothing else comes), and when the server has been silent for
/// `hop` ([`PORT_HOP_INTERVAL`]) calls `roam`, at most once per `hop`, to
/// move the connection to a fresh socket, as mosh hops ports. It keeps
/// trying for as long as the silence lasts, however long that is: there
/// is no count of failed tries after which it gives up, so a client back
/// from hours offline gets onto the connection again.
pub(super) fn heartbeat(
    pinger: Pinger,
    terminal: Arc<Terminal>,
    roam: Option<Roam>,
    hop: Duration,
    log: Logger,
) -> Heartbeat {
    let (stop, stopped) = mpsc::channel::<()>();
    let thread = thread::Builder::new()
        .name("noisesh-heartbeat".to_string())
        .spawn(move || {
            let (rtt_tx, rtt) = mpsc::channel::<Duration>();
            let ping = {
                let pinger = pinger.clone();
                move || {
                    let rtt_tx = rtt_tx.clone();
                    let pinger = pinger.clone();
                    let _ = thread::Builder::new()
                        .name("noisesh-ping".to_string())
                        .spawn(move || {
                            let start = Instant::now();
                            if pinger.ping(PING_INTERVAL).is_ok() {
                                let _ = rtt_tx.send(start.elapsed());
                            }
                        });
                }
            };
            ping();
            let mut next_ping = Instant::now() + PING_INTERVAL;
            let mut last_hop: Option<Instant> = None;
            let hopping = Arc::new(AtomicBool::new(false));
            loop {
                match stopped.recv_timeout(TICK_INTERVAL) {
                    Err(RecvTimeoutError::Timeout) => {}
                    Ok(()) | Err(RecvTimeoutError::Disconnected) => return,
                }
                while let Ok(d) = rtt.try_recv() {
                    terminal.heard();
                    terminal.rtt_sample(d);
                }
                let _ = terminal.tick();
                let now = Instant::now();
                if now >= next_ping {
                    next_ping = now + PING_INTERVAL;
                    ping();
                }
                let due = last_hop.is_none_or(|t| now.duration_since(t) >= hop);
                if let Some(roam) = &roam
                    && terminal.silence() >= hop
                    && due
                    && !hopping.swap(true, Ordering::AcqRel)
                {
                    last_hop = Some(now);
                    let (roam, flag, log) = (Arc::clone(roam), Arc::clone(&hopping), log.clone());
                    let spawned = thread::Builder::new()
                        .name("noisesh-roam".to_string())
                        .spawn(move || {
                            match roam(hop) {
                                Ok(()) => log.debug("migrated the connection to a new socket", &[]),
                                Err(e) => {
                                    log.debug("migrating the connection failed", &[("err", &e)])
                                }
                            }
                            flag.store(false, Ordering::Release);
                        });
                    if spawned.is_err() {
                        hopping.store(false, Ordering::Release);
                    }
                }
            }
        })
        .ok();
    Heartbeat {
        stop: Some(stop),
        thread,
    }
}
