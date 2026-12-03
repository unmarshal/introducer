use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};

use anyhow::{Context, Result};

static NEXT_TEMP_DIR: AtomicU64 = AtomicU64::new(0);

/// RAII temporary directory cleaned up when the trace check exits.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(prefix: &str) -> Result<Self> {
        let id = NEXT_TEMP_DIR.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Explicit outcome of running TLC against a concrete execution trace (avoids boolean blindness).
pub enum TlcOutcome {
    Passed,
    Rejected { stdout: String, stderr: String },
}

/// Specification files and concrete trace module for a single TLC trace-validation run.
pub struct TlcTraceJob<'a> {
    pub base_spec: &'a str,
    pub trace_spec: &'a str,
    pub trace_cfg: &'a str,
    pub data_module_file: &'a str,
    pub data_module_content: String,
}

fn specs_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../specs")
}

fn copy_spec_file(specs: &Path, target_dir: &Path, file_name: &str) -> Result<()> {
    fs::copy(specs.join(file_name), target_dir.join(file_name))
        .with_context(|| format!("copying {file_name} into TLC workspace"))?;
    Ok(())
}

pub fn run_tlc_trace(job: &TlcTraceJob<'_>) -> Result<TlcOutcome> {
    let dir = TempDir::new("proxeny-tlc-trace")?;
    let specs = specs_dir();
    copy_spec_file(&specs, &dir.0, job.base_spec)?;
    copy_spec_file(&specs, &dir.0, job.trace_spec)?;
    copy_spec_file(&specs, &dir.0, job.trace_cfg)?;
    fs::write(dir.0.join(job.data_module_file), &job.data_module_content)
        .with_context(|| format!("writing {}", job.data_module_file))?;

    let meta = dir.0.join("meta");
    fs::create_dir_all(&meta)?;
    let output = Command::new("tlc")
        .args(["-workers", "1", "-metadir"])
        .arg(&meta)
        .arg(job.trace_spec)
        .current_dir(&dir.0)
        .output()
        .with_context(|| format!("running tlc on {}", job.trace_spec))?;

    if output.status.success() {
        Ok(TlcOutcome::Passed)
    } else {
        Ok(TlcOutcome::Rejected {
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

pub fn assert_tlc_accepts(job: &TlcTraceJob<'_>, label: &str) -> Result<()> {
    match run_tlc_trace(job)? {
        TlcOutcome::Passed => Ok(()),
        TlcOutcome::Rejected { stdout, stderr } => {
            panic!("{label} failed TLC trace validation:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}");
        }
    }
}

pub fn assert_tlc_rejects(job: &TlcTraceJob<'_>, label: &str) -> Result<()> {
    match run_tlc_trace(job)? {
        TlcOutcome::Rejected { .. } => Ok(()),
        TlcOutcome::Passed => {
            panic!("{label} unexpectedly passed TLC trace validation (spec would be vacuous)");
        }
    }
}
