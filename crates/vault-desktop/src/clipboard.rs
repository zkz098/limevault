//! Safe cross-platform clipboard helper (zero `unsafe`) for copying secrets with timed auto-clear.

use std::io::Write;
use std::process::{Command, Stdio};

fn no_window(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd
}

fn pipe_to_cmd(program: &str, args: &[&str], data: &[u8]) -> Result<(), String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    no_window(&mut cmd);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("{program} unavailable: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(data);
    }
    let status = child
        .wait()
        .map_err(|e| format!("{program} wait failed: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{program} exited with {status}"))
    }
}

/// Copy `text` into the OS clipboard using native OS clipboard utilities.
pub fn copy_text(text: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        pipe_to_cmd(
            "powershell",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::InputEncoding = [Text.Encoding]::UTF8; Set-Clipboard -Value ([Console]::In.ReadToEnd())",
            ],
            text.as_bytes(),
        )
    }
    #[cfg(target_os = "macos")]
    {
        pipe_to_cmd("pbcopy", &[], text.as_bytes())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        pipe_to_cmd("wl-copy", &[], text.as_bytes())
            .or_else(|_| pipe_to_cmd("xclip", &["-selection", "clipboard"], text.as_bytes()))
            .or_else(|_| pipe_to_cmd("xsel", &["--clipboard", "--input"], text.as_bytes()))
    }
}

/// Clear the OS clipboard contents.
pub fn clear_clipboard() -> Result<(), String> {
    #[cfg(windows)]
    {
        pipe_to_cmd(
            "powershell",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Set-Clipboard -Value $null",
            ],
            b"",
        )
    }
    #[cfg(target_os = "macos")]
    {
        pipe_to_cmd("pbcopy", &[], b"")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        pipe_to_cmd("wl-copy", &["--clear"], b"")
            .or_else(|_| pipe_to_cmd("xclip", &["-selection", "clipboard"], b""))
            .or_else(|_| pipe_to_cmd("xsel", &["--clipboard", "--clear"], b""))
    }
}
