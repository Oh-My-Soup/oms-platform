//! Verification helper binary spawned under `oms-confinement` in integration tests.

#![allow(
    clippy::expect_used,
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::let_underscore_must_use,
    reason = "test code"
)]
#![allow(
    unsafe_code,
    reason = "makes raw system calls to check that confinement blocks them"
)]

use std::{
    env,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    net::{TcpStream, UdpSocket},
    path::PathBuf,
    process::{self, Command, Stdio},
};

use oms_confinement::{ConfinementPolicy, spawn_confined};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(windows)]
use process::id as process_group;
#[cfg(unix)]
use unix::process_group;

fn format_io_err(error: &io::Error) -> String {
    format!(
        "ERR:{:?}:{}",
        error.kind(),
        error.raw_os_error().unwrap_or(-1)
    )
}

#[cfg(unix)]
fn errno<T>(result: io::Result<T>) -> i32 {
    result.map_or_else(|error| error.raw_os_error().unwrap_or(-1), |_| 0)
}

/// Path of this program: the third argument, because not every sandbox lets a program ask for it.
fn own_program(args: &[String]) -> PathBuf {
    args.get(2).map_or_else(
        || env::current_exe().expect("own path or missing self exe path"),
        PathBuf::from,
    )
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let Some(subcommand) = args.get(1) else {
        eprintln!("usage: confinement_probe <subcommand> [args...]");
        process::exit(2);
    };

    match subcommand.as_str() {
        "read" => {
            let path = args.get(2).expect("missing path");
            match fs::read_to_string(path) {
                Ok(content) => println!("OK:{content}"),
                Err(error) => println!("{}", format_io_err(&error)),
            }
        }
        "write" => {
            let path = args.get(2).expect("missing path");
            let content = args.get(3).map_or("probe", String::as_str);
            let res = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(path)
                .and_then(|mut file| file.write_all(content.as_bytes()));
            match res {
                Ok(()) => println!("OK"),
                Err(error) => println!("{}", format_io_err(&error)),
            }
        }
        "tcp-connect" => {
            let addr = args.get(2).expect("missing addr");
            match TcpStream::connect(addr) {
                Ok(_) => println!("OK"),
                Err(error) => println!("{}", format_io_err(&error)),
            }
        }
        "udp-bind" => {
            let addr = args.get(2).expect("missing addr");
            match UdpSocket::bind(addr) {
                Ok(_) => println!("OK"),
                Err(error) => println!("{}", format_io_err(&error)),
            }
        }
        "spawn-orphan-grandchild" => {
            let self_exe = own_program(&args);
            #[expect(
                clippy::zombie_processes,
                reason = "the test needs the leader to exit while this grandchild still runs"
            )]
            let mut grandchild = Command::new(self_exe)
                .arg("sleep-forever")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("spawn orphan grandchild");
            // Drop stdin pipe so grandchild sees EOF and enters its sleep loop (no /dev/null needed under Landlock).
            drop(grandchild.stdin.take());
            let mut g_stdout =
                io::BufReader::new(grandchild.stdout.take().expect("grandchild piped stdout"));
            let mut ready_line = String::new();
            io::BufRead::read_line(&mut g_stdout, &mut ready_line)
                .expect("read READY from grandchild");
            assert!(
                ready_line.starts_with("READY:"),
                "unexpected grandchild banner: {ready_line:?}"
            );
            let grandchild_pid = grandchild.id();
            println!(
                "ORPHAN:{}:{}:{grandchild_pid}",
                process::id(),
                process_group()
            );
            let _ = io::stdout().flush();
            // Intentionally exit leader immediately without waiting on grandchild!
        }
        "spawn-grandchild" => {
            let self_exe = own_program(&args);
            let mut grandchild = Command::new(self_exe)
                .arg("sleep-forever")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("spawn grandchild");
            // Take ownership of stdin BEFORE `grandchild.wait()` because `std::process::Child::wait`
            // automatically drops `self.stdin`, which would immediately send EOF to `sleep-forever`!
            let held_stdin = grandchild.stdin.take().expect("grandchild piped stdin");
            let mut g_stdout =
                io::BufReader::new(grandchild.stdout.take().expect("grandchild piped stdout"));
            let mut ready_line = String::new();
            io::BufRead::read_line(&mut g_stdout, &mut ready_line)
                .expect("read READY from grandchild");
            assert!(
                ready_line.starts_with("READY:"),
                "unexpected grandchild banner: {ready_line:?}"
            );
            let grandchild_pid = grandchild.id();
            println!(
                "GRANDCHILD:{}:{}:{grandchild_pid}",
                process::id(),
                process_group()
            );
            let _ = io::stdout().flush();
            let _ = grandchild.wait();
            drop(held_stdin);
        }
        "leave-output-open" => {
            #[expect(
                clippy::zombie_processes,
                reason = "the test needs the leader to exit while this grandchild still runs"
            )]
            let grandchild = Command::new(own_program(&args))
                .arg("sleep-forever")
                .stdin(Stdio::null())
                .spawn()
                .expect("spawn grandchild that holds stdout");
            println!("HOLDER:{}", grandchild.id());
        }
        "print" => {
            print!("{}", args.get(2).expect("missing stdout text"));
            eprint!("{}", args.get(3).expect("missing stderr text"));
            let code = args.get(4).expect("missing exit code");
            process::exit(code.parse().expect("invalid exit code"));
        }
        "start-sandboxed-and-exit" => {
            let policy = ConfinementPolicy::new(own_program(&args), "domain-dying-host");
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            let _entered = runtime.enter();
            let sleeper = spawn_confined(&policy, ["sleep-forever"]).expect("spawn sleeper");
            println!("SLEEPER:{}", sleeper.id().expect("sleeper pid"));
            // Nothing is dropped, so only the system can end the sleeper.
            process::exit(0);
        }
        "spawn-cmd" => {
            let bin = args.get(2).expect("missing bin");
            match Command::new(bin).status() {
                Ok(status) => println!("OK:{}", status.code().unwrap_or(-1)),
                Err(error) => println!("{}", format_io_err(&error)),
            }
        }
        "inspect-env-fd" => {
            let secret_env_key = args.get(2).expect("missing env key");
            #[cfg(target_os = "linux")]
            linux::print_proc_status();

            match env::var(secret_env_key) {
                Ok(val) => println!("SECRET_ENV=PRESENT:{val}"),
                Err(_) => println!("SECRET_ENV=ABSENT"),
            }
            match env::var("ALLOWED_TEST_VAR") {
                Ok(val) => println!("ALLOWED_ENV=PRESENT:{val}"),
                Err(_) => println!("ALLOWED_ENV=ABSENT"),
            }

            match env::current_dir() {
                Ok(cwd) => println!("CWD={}", cwd.display()),
                Err(error) => println!("CWD={}", format_io_err(&error)),
            }

            #[cfg(unix)]
            unix::print_descriptor_and_limits(args.get(3).expect("missing fd"));
        }
        "tokio-check" => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio current_thread runtime must build inside confinement");

            rt.block_on(async {
                use tokio::{
                    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
                    sync::mpsc,
                    time::{Duration, sleep},
                };

                let (tx, mut rx) = mpsc::channel::<u32>(4);
                tx.send(7).await.expect("mpsc send");
                let received = rx.recv().await.expect("mpsc recv");
                assert_eq!(received, 7);

                sleep(Duration::from_millis(10)).await;

                // Also verify OS thread creation (clone3 -> ENOSYS fallback to clone(CLONE_THREAD))
                let computed = tokio::task::spawn_blocking(|| 21u32 * 2)
                    .await
                    .expect("spawn_blocking must work under seccomp");
                assert_eq!(computed, 42);

                let mut reader = BufReader::new(tokio::io::stdin());
                let mut line = String::new();
                reader.read_line(&mut line).await.expect("read stdin line");
                let trimmed = line.trim_end_matches(['\r', '\n']);

                let mut out = tokio::io::stdout();
                out.write_all(format!("TOKIO_OK:{computed}:{trimmed}\n").as_bytes())
                    .await
                    .expect("write stdout");
                out.flush().await.expect("flush stdout");
            });
        }
        "sleep-forever" => {
            println!("READY:{}:{}", process::id(), process_group());
            let _ = io::stdout().flush();
            let mut buf = [0u8; 16];
            if io::stdin().read(&mut buf).unwrap_or(0) == 0 {
                // Keep sleeping if stdin is /dev/null (used by spawn-orphan-grandchild).
                std::thread::sleep(std::time::Duration::from_secs(60));
            }
        }
        #[cfg(target_os = "linux")]
        name if linux::run(name, &args) => {}
        #[cfg(target_os = "macos")]
        name if macos::run(name, &args) => {}
        #[cfg(unix)]
        name if unix::run(name, &args) => {}
        #[cfg(windows)]
        name if windows::run(name, &args) => {}
        other => {
            eprintln!("unknown subcommand: {other}");
            process::exit(2);
        }
    }
}
