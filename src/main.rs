//! main.rs - CLI entrypoint, signal coordination, capture thread, and TUI event loop.
mod flow_tracker;
mod net_socket;
mod packet_view;
mod parser;
mod terminal_ui;

use nix::errno::Errno::{EAGAIN, EINTR, ENETDOWN};
use std::{
    env,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use crate::{
    flow_tracker::{DashboardSnapshot, FlowTracker},
    net_socket::RawSocket,
    terminal_ui::{SortMode, TerminalGuard, UserCommand},
};

struct CliArgs {
    help: bool,
    promisc: bool,
    interface: Option<String>,
}

fn parse_args<I>(args: I) -> Result<CliArgs, String>
where
    I: IntoIterator<Item = String>,
{
    let mut parsed = CliArgs {
        help: false,
        promisc: false,
        interface: None,
    };

    for arg in args.into_iter().skip(1) {
        match arg.as_str() {
            "-h" | "--help" => parsed.help = true,
            "-p" | "--promisc" => parsed.promisc = true,
            _ if arg.starts_with('-') => {
                return Err(format!("Unknown flag: {arg}"));
            }
            _ => {
                if parsed.interface.is_some() {
                    return Err(format!("Unexpected extra argument: {arg}"));
                }
                parsed.interface = Some(arg);
            }
        }
    }

    Ok(parsed)
}

fn show_help() {
    println!("Wiremon: A layer 2/3 packet sniffer and TCP RTT Latency Analyzer for Linux");
    println!("Usage: wiremon [flags] [interface]");
    println!();
    println!("Flags:");
    println!("  -h, --help     Shows this help message");
    println!("  -p, --promisc  Runs the tool in promiscuous mode");
    println!();
    println!("Uses the default interface if no explicit interface name is provided.");
}

fn main() {
    let opts = match parse_args(env::args()) {
        Ok(opts) => opts,
        Err(err) => {
            eprintln!("Error: {err}\n");
            show_help();
            std::process::exit(2);
        }
    };

    if opts.help {
        show_help();
        return;
    }

    let if_name = match opts.interface {
        Some(iname) => iname,
        None => match net_socket::resolve_default_interface() {
            Ok(iname) => iname,
            Err(err) => {
                eprintln!("Failed to resolve default interface: {err}");
                std::process::exit(1);
            }
        },
    };

    let socket = match RawSocket::new(&if_name, opts.promisc) {
        Ok(sock) => sock,
        Err(err) => {
            eprintln!("Failed to open raw socket on {if_name}: {err}");
            eprintln!(
                "Hint: run with sudo or grant CAP_NET_RAW (and CAP_NET_ADMIN for --promisc)."
            );
            std::process::exit(1);
        }
    };

    let running = Arc::new(AtomicBool::new(true));
    let shared_snap = Arc::new(Mutex::new(FlowTracker::new().snapshot()));
    let running_capture = Arc::clone(&running);
    let snap_capture = Arc::clone(&shared_snap);

    let _capture_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 65536];
        let mut tracker = FlowTracker::new();
        let mut last_publish = Instant::now();

        while running_capture.load(Ordering::Relaxed) {
            match socket.recv_frame(&mut buf) {
                Ok((len, is_outgoing)) => {
                    if let Some(pkt) =
                        parser::dissect_frame(&buf[..len], is_outgoing, Instant::now())
                    {
                        tracker.ingest(&pkt);
                    }
                }
                Err(EAGAIN) => {
                    // Timeout woke us up; fall through to publish any trailing packets
                    // and re-check `running_capture` at the top of the loop.
                }
                Err(EINTR) => continue,
                Err(ENETDOWN) => {
                    running_capture.store(false, Ordering::SeqCst);
                    break;
                }
                Err(_) => break,
            }

            if last_publish.elapsed() >= Duration::from_millis(100) {
                tracker.evict_stale(Instant::now());
                if let Ok(mut guard) = snap_capture.lock() {
                    *guard = tracker.snapshot();
                }
                last_publish = Instant::now();
            }
        }
    });

    let _term = match TerminalGuard::new() {
        Ok(guard) => guard,
        Err(err) => {
            eprintln!("Failed to initialize terminal UI: {err}");
            running.store(false, Ordering::SeqCst);
            std::process::exit(1);
        }
    };

    let mut sort_mode = SortMode::Rtt;
    let mut paused = false;
    let mut frozen_snap: Option<DashboardSnapshot> = None;

    while running.load(Ordering::Relaxed) {
        match terminal_ui::poll_command() {
            Ok(Some(command)) => match command {
                UserCommand::Quit => {
                    running.store(false, Ordering::SeqCst);
                    break;
                }
                UserCommand::SortByBytes => sort_mode = SortMode::Bytes,
                UserCommand::SortByPackets => sort_mode = SortMode::Packets,
                UserCommand::SortByRTT => sort_mode = SortMode::Rtt,
                UserCommand::TogglePause => {
                    paused = !paused;
                    if paused {
                        frozen_snap = shared_snap.lock().ok().map(|g| g.clone());
                    } else {
                        frozen_snap = None;
                    }
                }
            },
            Ok(None) => {}
            Err(_) => {
                running.store(false, Ordering::SeqCst);
                break;
            }
        }

        let snap = match &frozen_snap {
            Some(s) => s.clone(),
            None => match shared_snap.lock() {
                Ok(guard) => guard.clone(),
                Err(_) => break,
            },
        };

        if let Err(_) = terminal_ui::render_dashboard(&snap, &if_name, sort_mode, paused) {
            running.store(false, Ordering::SeqCst);
            break;
        }

        std::thread::sleep(Duration::from_millis(90));
    }
    drop(_term);
    let _ = _capture_thread.join();
}
