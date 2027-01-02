#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::io::Read;
use std::thread;
use std::time::{Duration, Instant};

use crate::shield51_r1::RiskLevel;

use crate::immune_memory_r2::{
    ImmuneMemory, MemoryState, MemoryError,
};

pub struct WindowsImmuneMemory {
    powershell: PathBuf,
    worker: PathBuf,
    store: String,
    context: String,
}

impl WindowsImmuneMemory {
    pub fn new(
        powershell: PathBuf,
        worker: PathBuf,
        store: String,
        context: String,
    ) -> Result<Self, MemoryError> {
        if !powershell.is_absolute()
            || !worker.is_absolute()
            || !powershell.is_file()
            || !worker.is_file()
            || context.len() != 64
            || !context.bytes().all(|b| b.is_ascii_hexdigit())
            || !store.starts_with(
                r"HKCU:\Software\NOVBIT_LAB\IMMUNE_MEMORY_"
            )
        {
            return Err(MemoryError::InvalidState);
        }

        Ok(Self {
            powershell,
            worker,
            store,
            context,
        })
    }

    fn risk_number(risk: RiskLevel) -> u8 {
        match risk {
            RiskLevel::Normal => 0,
            RiskLevel::Watch => 1,
            RiskLevel::Elevated => 2,
            RiskLevel::Severe => 3,
            RiskLevel::Critical => 4,
        }
    }

    fn execute(
        &self,
        operation: &str,
        generation: u64,
        risk: RiskLevel,
    ) -> Result<MemoryState, MemoryError> {

        let mut child = Command::new(&self.powershell)
            .arg("-NoProfile")
            .arg("-NonInteractive")
            .arg("-File")
            .arg(&self.worker)
            .arg("-Operation")
            .arg(operation)
            .arg("-Store")
            .arg(&self.store)
            .arg("-Context")
            .arg(&self.context)
            .arg("-Generation")
            .arg(generation.to_string())
            .arg("-Risk")
            .arg(Self::risk_number(risk).to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| MemoryError::Unavailable)?;

        let mut stdout = match child.stdout.take() {
            Some(stream) => stream,
            None => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(MemoryError::Unavailable);
            }
        };

        // Bounded output collection, independent of process polling.
        let (sender, receiver) = std::sync::mpsc::channel();

        thread::spawn(move || {
            let mut bytes = Vec::new();
            let result = stdout.by_ref()
                .take(129)
                .read_to_end(&mut bytes)
                .map(|_| bytes);
            let _ = sender.send(result);
        });

        let start = Instant::now();
        let limit = Duration::from_secs(10);

        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {}
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(MemoryError::Unavailable);
                }
            }

            if start.elapsed() >= limit {
                let _ = child.kill();
                let _ = child.wait();
                return Err(MemoryError::Unavailable);
            }

            thread::sleep(Duration::from_millis(10));
        };

        if !status.success() {
            return Err(MemoryError::Unavailable);
        }

        let remaining = limit.saturating_sub(start.elapsed());

        let bytes = receiver.recv_timeout(remaining)
            .map_err(|_| MemoryError::Unavailable)?
            .map_err(|_| MemoryError::Unavailable)?;

        if bytes.len() > 128 {
            return Err(MemoryError::InvalidState);
        }

        let text = std::str::from_utf8(&bytes)
            .map_err(|_| MemoryError::InvalidState)?;

        let fields: Vec<&str> =
            text.trim().split(':').collect();

        if fields.len() != 3 || fields[0] != "NOVBIT_MEMORY_R2" {
            return Err(MemoryError::InvalidState);
        }

        let generation = fields[1].parse::<u64>()
            .map_err(|_| MemoryError::InvalidState)?;

        if generation == 0 {
            return Err(MemoryError::InvalidState);
        }

        let risk = match fields[2] {
            "0" => RiskLevel::Normal,
            "1" => RiskLevel::Watch,
            "2" => RiskLevel::Elevated,
            "3" => RiskLevel::Severe,
            "4" => RiskLevel::Critical,
            _ => return Err(MemoryError::InvalidState),
        };

        Ok(MemoryState { generation, risk })
    }
}

impl ImmuneMemory for WindowsImmuneMemory {
    fn load(&self) -> Result<MemoryState, MemoryError> {
        self.execute("read", 0, RiskLevel::Normal)
    }

    fn raise(
        &mut self,
        expected: MemoryState,
        risk: RiskLevel,
    ) -> Result<MemoryState, MemoryError> {
        if risk <= expected.risk {
            return Err(MemoryError::InvalidState);
        }

        self.execute("raise", expected.generation, risk)
    }
}