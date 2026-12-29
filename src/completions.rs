//! Pure-Rust shell tab-completion script generation and auto-installation
//! for Bash, Zsh, Fish, PowerShell (Windows & Linux), and Elvish.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use clap::Command;
use clap_complete::{generate, Shell};

const RC_MARKER: &str = "# rcore-completions";

/// Auto-detect the active shell from `$SHELL` (or default to PowerShell on Windows).
pub fn detect_shell() -> Option<Shell> {
    if let Some(shell_env) = std::env::var_os("SHELL") {
        if let Some(name) = Path::new(&shell_env).file_name() {
            match name.to_string_lossy().to_ascii_lowercase().as_str() {
                "bash" => return Some(Shell::Bash),
                "zsh" => return Some(Shell::Zsh),
                "fish" => return Some(Shell::Fish),
                "elvish" => return Some(Shell::Elvish),
                "pwsh" | "powershell" | "pwsh.exe" | "powershell.exe" => {
                    return Some(Shell::PowerShell);
                }
                _ => {}
            }
        }
    }
    #[cfg(windows)]
    {
        Some(Shell::PowerShell)
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Generate the completion script bytes for `shell`.
pub fn generate_script(shell: Shell, cmd: &mut Command) -> Vec<u8> {
    let mut buf = Vec::new();
    generate(shell, cmd, "rcore", &mut buf);
    buf
}

fn home_dir() -> Result<PathBuf> {
    #[cfg(windows)]
    let dir = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"));
    #[cfg(not(windows))]
    let dir = std::env::var_os("HOME");
    dir.map(PathBuf::from)
        .ok_or_else(|| anyhow!("could not determine user home directory"))
}

fn write_script(path: &Path, script: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating directory '{}'", parent.display()))?;
    }
    fs::write(path, script)
        .with_context(|| format!("writing completion script to '{}'", path.display()))?;
    Ok(())
}

fn append_line_if_missing(file: &Path, marker: &str, line: &str) -> Result<bool> {
    let existing = if file.exists() {
        fs::read_to_string(file)
            .with_context(|| format!("reading '{}'", file.display()))?
    } else {
        String::new()
    };
    if existing.contains(marker) {
        return Ok(false);
    }
    if let Some(parent) = file.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating directory '{}'", parent.display()))?;
    }
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(file)
        .with_context(|| format!("opening '{}' for append", file.display()))?;
    if !existing.is_empty() && !existing.ends_with('\n') {
        writeln!(f)?;
    }
    writeln!(f, "{line}")?;
    Ok(true)
}

fn powershell_dirs(home: &Path) -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        vec![
            home.join("Documents").join("PowerShell"),
            home.join("Documents").join("WindowsPowerShell"),
        ]
    }
    #[cfg(not(windows))]
    {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"));
        vec![base.join("powershell")]
    }
}

/// Install shell completion script into the standard user location and wire up rc/profile if needed.
pub fn install(shell: Shell, cmd: &mut Command) -> Result<()> {
    let script = generate_script(shell, cmd);
    let home = home_dir()?;

    match shell {
        Shell::Bash => {
            let base = std::env::var_os("XDG_DATA_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".local/share"));
            let target = base.join("bash-completion/completions/rcore");
            write_script(&target, &script)?;
            let rc = home.join(".bashrc");
            let line = format!(
                "[ -f \"{}\" ] && source \"{}\" {RC_MARKER}",
                target.display(),
                target.display()
            );
            let added = append_line_if_missing(&rc, RC_MARKER, &line)?;
            println!("Installed Bash completions to: {}", target.display());
            if added {
                println!("Added source line to: {}", rc.display());
            }
            println!(
                "Activate now with: source \"{}\" (or open a new terminal)",
                target.display()
            );
        }
        Shell::Zsh => {
            let target = home.join(".zfunc/_rcore");
            write_script(&target, &script)?;
            let rc = home.join(".zshrc");
            let line = format!(
                "fpath=(\"$HOME/.zfunc\" $fpath); autoload -Uz compinit && compinit {RC_MARKER}"
            );
            let added = append_line_if_missing(&rc, RC_MARKER, &line)?;
            println!("Installed Zsh completions to: {}", target.display());
            if added {
                println!("Added fpath/compinit line to: {}", rc.display());
            }
            println!("Activate now with: source ~/.zshrc (or open a new terminal)");
        }
        Shell::Fish => {
            let base = std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".config"));
            let target = base.join("fish/completions/rcore.fish");
            write_script(&target, &script)?;
            println!("Installed Fish completions to: {}", target.display());
            println!("Fish loads this automatically — open a new terminal or run: source \"{}\"", target.display());
        }
        Shell::PowerShell => {
            for dir in powershell_dirs(&home) {
                let target = dir.join("rcore-completions.ps1");
                write_script(&target, &script)?;
                let profile = dir.join("Microsoft.PowerShell_profile.ps1");
                let line = format!(
                    "if (Test-Path '{}') {{ . '{}' }} {RC_MARKER}",
                    target.display(),
                    target.display()
                );
                let added = append_line_if_missing(&profile, RC_MARKER, &line)?;
                println!("Installed PowerShell completions to: {}", target.display());
                if added {
                    println!("Added loader line to: {}", profile.display());
                }
            }
            println!("Activate now with: . $PROFILE (or open a new PowerShell window)");
        }
        Shell::Elvish => {
            let base = std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".config"));
            let target = base.join("elvish/lib/rcore.elv");
            write_script(&target, &script)?;
            println!("Installed Elvish completions to: {}", target.display());
            println!("Add `use rcore` to ~/.config/elvish/rc.elv to activate.");
        }
        other => bail!("unsupported shell '{other}'"),
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_line_if_missing_is_idempotent() {
        let dir = std::env::temp_dir().join(format!("rcore-comp-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let rc = dir.join(".bashrc");

        assert!(append_line_if_missing(&rc, RC_MARKER, "source foo # rcore-completions").unwrap());
        assert!(!append_line_if_missing(&rc, RC_MARKER, "source foo # rcore-completions").unwrap());

        let text = fs::read_to_string(&rc).unwrap();
        assert_eq!(text.lines().count(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
