use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

const OUTPUT_DRAIN_GRACE: Duration = Duration::from_millis(200);
const OUTPUT_DRAIN_POLL: Duration = Duration::from_millis(10);

#[derive(Debug, Clone)]
pub(crate) struct TimedCommandOutput {
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub output_complete: bool,
    pub diagnostics: Vec<String>,
    pub wait_error: Option<String>,
}

enum OutputEvent {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    StdoutDone,
    StderrDone,
    StdoutError(String),
    StderrError(String),
}

#[derive(Default)]
struct OutputState {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_done: bool,
    stderr_done: bool,
    read_error: bool,
    diagnostics: Vec<String>,
}

impl OutputState {
    fn complete(&self) -> bool {
        self.stdout_done && self.stderr_done
    }

    fn finish(
        self,
        status: Option<i32>,
        timed_out: bool,
        wait_error: Option<String>,
    ) -> TimedCommandOutput {
        TimedCommandOutput {
            status,
            stdout: String::from_utf8_lossy(&self.stdout).trim().to_string(),
            stderr: String::from_utf8_lossy(&self.stderr).trim().to_string(),
            timed_out,
            output_complete: self.complete() && !self.read_error,
            diagnostics: self.diagnostics,
            wait_error,
        }
    }
}

pub(crate) fn run_command_with_timeout(
    program: &str,
    args: &[&str],
    cwd: Option<&Path>,
    timeout: Duration,
    poll_interval: Duration,
    env_remove: &[&str],
) -> Result<TimedCommandOutput, String> {
    run_command_with_timeout_and_env(program, args, cwd, timeout, poll_interval, env_remove, &[])
}

pub(crate) fn run_command_with_timeout_and_env(
    program: &str,
    args: &[&str],
    cwd: Option<&Path>,
    timeout: Duration,
    poll_interval: Duration,
    env_remove: &[&str],
    env_set: &[(&str, &str)],
) -> Result<TimedCommandOutput, String> {
    let mut command = Command::new(program);
    command.args(args);
    for key in env_remove {
        command.env_remove(key);
    }
    for (key, value) in env_set {
        command.env(key, value);
    }
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }

    run_prepared_command_with_timeout(command, timeout, poll_interval)
}

/// Run an already configured command, preserving its arguments, environment,
/// and platform-specific executable wrapper while bounding the child wait.
pub(crate) fn run_prepared_command_with_timeout(
    mut command: Command,
    timeout: Duration,
    poll_interval: Duration,
) -> Result<TimedCommandOutput, String> {
    // No timed command reads input; a child in its own process group must never
    // read the terminal either (it would stop on SIGTTIN until the timeout).
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Lead a new process group so a timeout also stops the descendants a
    // shell wrapper starts without `exec` (an editor CLI's Electron child).
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let mut child = command
        .spawn()
        .map_err(|e| format!("failed to execute: {}", e))?;

    let (tx, rx) = mpsc::channel();
    let mut output = OutputState::default();
    match child.stdout.take() {
        Some(stdout) => spawn_output_reader(stdout, tx.clone(), true),
        None => output.stdout_done = true,
    }
    match child.stderr.take() {
        Some(stderr) => spawn_output_reader(stderr, tx.clone(), false),
        None => output.stderr_done = true,
    }
    drop(tx);

    let start = Instant::now();
    loop {
        drain_output_events(&rx, &mut output);
        match child.try_wait() {
            Ok(Some(status)) => {
                collect_output_until(
                    &rx,
                    &mut output,
                    Instant::now() + OUTPUT_DRAIN_GRACE,
                    OUTPUT_DRAIN_POLL,
                );
                if !output.complete() {
                    output.diagnostics.push(
                        "output collection did not finish after the child exited; descendant processes may still be holding stdout/stderr open".to_string(),
                    );
                }
                return Ok(output.finish(status.code(), false, None));
            }
            Ok(None) if start.elapsed() >= timeout => {
                let kill_result = kill_process_tree(&mut child);
                match &kill_result {
                    Ok(()) => output
                        .diagnostics
                        .push("sent kill to child process".to_string()),
                    Err(e) => output
                        .diagnostics
                        .push(format!("failed to kill child process: {}", e)),
                }

                let wait_result = child.wait();
                let status = match wait_result {
                    Ok(status) => {
                        output.diagnostics.push(format!(
                            "child process exited after timeout with status {}",
                            status
                                .code()
                                .map(|code| code.to_string())
                                .unwrap_or_else(|| "signal".to_string())
                        ));
                        status.code()
                    }
                    Err(e) => {
                        output
                            .diagnostics
                            .push(format!("failed to wait for child after timeout: {}", e));
                        None
                    }
                };

                collect_output_until(
                    &rx,
                    &mut output,
                    Instant::now() + OUTPUT_DRAIN_GRACE,
                    OUTPUT_DRAIN_POLL,
                );
                if !output.complete() {
                    output.diagnostics.push(
                        "output collection incomplete after timeout; descendant processes may still be holding stdout/stderr open".to_string(),
                    );
                }
                return Ok(output.finish(status, true, None));
            }
            Ok(None) => {
                std::thread::sleep(poll_interval);
            }
            Err(e) => {
                let _ = kill_process_tree(&mut child);
                let _ = child.wait();
                collect_output_until(
                    &rx,
                    &mut output,
                    Instant::now() + OUTPUT_DRAIN_GRACE,
                    OUTPUT_DRAIN_POLL,
                );
                return Ok(output.finish(None, false, Some(e.to_string())));
            }
        }
    }
}

/// Kill the child's whole process group (Unix) or the child itself (Windows).
fn kill_process_tree(child: &mut std::process::Child) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let group = libc::pid_t::try_from(child.id())
            .map_err(|_| std::io::Error::other("child pid out of range"))?;
        // SAFETY: kill(2) with a negative pid only signals the group this
        // child leads (process_group(0) above); it touches no memory.
        if unsafe { libc::kill(-group, libc::SIGKILL) } == 0 {
            return Ok(());
        }
    }
    child.kill()
}

fn spawn_output_reader<R>(mut reader: R, tx: Sender<OutputEvent>, stdout: bool)
where
    R: Read + Send + 'static,
{
    std::thread::spawn(move || {
        let mut buf = [0_u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let event = if stdout {
                        OutputEvent::Stdout(buf[..n].to_vec())
                    } else {
                        OutputEvent::Stderr(buf[..n].to_vec())
                    };
                    if tx.send(event).is_err() {
                        return;
                    }
                }
                Err(e) => {
                    let event = if stdout {
                        OutputEvent::StdoutError(e.to_string())
                    } else {
                        OutputEvent::StderrError(e.to_string())
                    };
                    let _ = tx.send(event);
                    return;
                }
            }
        }

        let event = if stdout {
            OutputEvent::StdoutDone
        } else {
            OutputEvent::StderrDone
        };
        let _ = tx.send(event);
    });
}

fn collect_output_until(
    rx: &Receiver<OutputEvent>,
    output: &mut OutputState,
    deadline: Instant,
    poll_interval: Duration,
) {
    while !output.complete() && Instant::now() < deadline {
        drain_output_events(rx, output);
        if output.complete() {
            break;
        }
        std::thread::sleep(poll_interval);
    }
    drain_output_events(rx, output);
}

fn drain_output_events(rx: &Receiver<OutputEvent>, output: &mut OutputState) {
    while let Ok(event) = rx.try_recv() {
        match event {
            OutputEvent::Stdout(bytes) => output.stdout.extend(bytes),
            OutputEvent::Stderr(bytes) => output.stderr.extend(bytes),
            OutputEvent::StdoutDone => output.stdout_done = true,
            OutputEvent::StderrDone => output.stderr_done = true,
            OutputEvent::StdoutError(err) => {
                output
                    .diagnostics
                    .push(format!("failed to read stdout: {}", err));
                output.stdout_done = true;
                output.read_error = true;
            }
            OutputEvent::StderrError(err) => {
                output
                    .diagnostics
                    .push(format!("failed to read stderr: {}", err));
                output.stderr_done = true;
                output.read_error = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_error_is_never_complete_output_even_when_both_readers_end() {
        let (tx, rx) = mpsc::channel();
        tx.send(OutputEvent::Stdout(b"partial".to_vec())).unwrap();
        tx.send(OutputEvent::StdoutError("synthetic error".to_string()))
            .unwrap();
        tx.send(OutputEvent::StderrDone).unwrap();
        let mut state = OutputState::default();
        drain_output_events(&rx, &mut state);

        assert!(state.complete());
        let output = state.finish(Some(0), false, None);
        assert_eq!(output.stdout, "partial");
        assert!(!output.output_complete);
    }

    #[cfg(unix)]
    #[test]
    fn timeout_stops_a_wrapper_child_that_was_not_execed() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let pid_file = temp.path().join("electron.pid");
        let wrapper = temp.path().join("cursor");
        // Like an editor's shell wrapper: it starts the real app in the
        // background, without exec, and both keep stdout open.
        std::fs::write(
            &wrapper,
            format!(
                "#!/bin/sh\nsleep 30 &\necho $! > '{}'\nwait\n",
                pid_file.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o700)).unwrap();

        let started = Instant::now();
        let output = run_prepared_command_with_timeout(
            Command::new(&wrapper),
            Duration::from_secs(3),
            Duration::from_millis(10),
        )
        .unwrap();
        assert!(output.timed_out, "{output:?}");
        assert!(started.elapsed() < Duration::from_secs(10));
        let pid: libc::pid_t = std::fs::read_to_string(&pid_file)
            .unwrap_or_else(|e| panic!("{e}: {output:?}"))
            .trim()
            .parse()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        // SAFETY: signal 0 only probes whether the process exists.
        while unsafe { libc::kill(pid, 0) } == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_ne!(
            unsafe { libc::kill(pid, 0) },
            0,
            "the background child must not survive the timeout"
        );
        assert!(output.output_complete, "no descendant keeps the pipes open");
    }
}
