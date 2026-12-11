use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileHashes {
    pub sha256: String,
    pub sha1: String,
    pub md5: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashOutcome {
    pub hashes: FileHashes,
    pub bytes_processed: u64,
}

pub struct HashJob {
    cancelled: Arc<AtomicBool>,
    receiver: Receiver<io::Result<Option<HashOutcome>>>,
}

impl HashJob {
    /// Valida el archivo y lanza el cálculo de hashes en un hilo aparte.
    pub fn spawn(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "la ruta no es un archivo regular",
            ));
        }

        let cancelled = Arc::new(AtomicBool::new(false));
        let worker_cancelled = Arc::clone(&cancelled);
        let (sender, receiver) = mpsc::channel();

        thread::spawn(move || {
            let _ = sender.send(compute_hashes_reader(file, &worker_cancelled));
        });

        Ok(Self {
            cancelled,
            receiver,
        })
    }

    /// Señala al hilo de hashing que se detenga cooperativamente.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    /// Consulta si el trabajo terminó sin bloquear.
    /// Devuelve `None` mientras siga pendiente o haya sido cancelado.
    pub fn poll(&self) -> Option<io::Result<HashOutcome>> {
        match self.receiver.try_recv() {
            Ok(Ok(Some(outcome))) => Some(Ok(outcome)),
            Ok(Ok(None)) => None,
            Ok(Err(error)) => Some(Err(error)),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => {
                if self.cancelled.load(Ordering::Acquire) {
                    None
                } else {
                    Some(Err(io::Error::other(
                        "el hilo de hashing terminó sin resultado",
                    )))
                }
            }
        }
    }
}

impl Drop for HashJob {
    fn drop(&mut self) {
        self.cancel();
    }
}

fn compute_hashes_reader<R: Read>(
    mut reader: R,
    cancelled: &AtomicBool,
) -> io::Result<Option<HashOutcome>> {
    let (mut sha256, mut sha1, mut md5) = (Sha256::new(), Sha1::new(), Md5::new());
    let mut buffer = [0u8; 64 * 1024];
    let mut bytes_processed = 0u64;

    loop {
        if cancelled.load(Ordering::Acquire) {
            return Ok(None);
        }

        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }

        bytes_processed = bytes_processed.saturating_add(read as u64);
        let chunk = &buffer[..read];
        sha256.update(chunk);
        sha1.update(chunk);
        md5.update(chunk);
    }

    if cancelled.load(Ordering::Acquire) {
        return Ok(None);
    }

    Ok(Some(HashOutcome {
        hashes: FileHashes {
            sha256: to_hex(&sha256.finalize()),
            sha1: to_hex(&sha1.finalize()),
            md5: to_hex(&md5.finalize()),
        },
        bytes_processed,
    }))
}

fn to_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct CancellingReader<'a> {
        chunks_left: usize,
        cancelled: &'a AtomicBool,
    }

    impl Read for CancellingReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.chunks_left == 0 {
                return Ok(0);
            }
            self.chunks_left -= 1;
            if self.chunks_left == 1 {
                // Simula cancelación externa luego de leer el primer chunk.
                self.cancelled.store(true, Ordering::Release);
            }
            let len = buf.len().min(1024);
            buf[..len].fill(b'a');
            Ok(len)
        }
    }

    #[test]
    fn hashes_known_content_and_counts_bytes() {
        let path = std::env::temp_dir().join(format!("watchbin-hash-{}.tmp", std::process::id()));
        std::fs::write(&path, b"abc").unwrap();

        let job = HashJob::spawn(&path).unwrap();
        let outcome = job.receiver.recv().unwrap().unwrap().unwrap();
        let _ = std::fs::remove_file(&path);

        assert_eq!(outcome.bytes_processed, 3);
        assert_eq!(outcome.hashes.md5, "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            outcome.hashes.sha1,
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            outcome.hashes.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn missing_and_directory_fail_on_spawn() {
        let missing = PathBuf::from("/tmp/watchbin-definitely-missing-file.bin");
        assert_eq!(
            HashJob::spawn(&missing).err().unwrap().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(
            HashJob::spawn(&std::env::temp_dir()).err().unwrap().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn cooperative_cancellation_stops_before_eof() {
        let cancelled = AtomicBool::new(false);
        let mut reader = CancellingReader {
            chunks_left: 5,
            cancelled: &cancelled,
        };

        let result = compute_hashes_reader(&mut reader, &cancelled).unwrap();

        assert!(result.is_none());
        assert_eq!(reader.chunks_left, 1);
    }

    #[test]
    fn drop_marks_job_cancelled() {
        let path = std::env::temp_dir().join(format!("watchbin-drop-{}.tmp", std::process::id()));
        std::fs::write(&path, b"abc").unwrap();

        let job = HashJob::spawn(&path).unwrap();
        let flag = Arc::clone(&job.cancelled);
        assert!(!flag.load(Ordering::Acquire));

        drop(job);
        assert!(flag.load(Ordering::Acquire));
        let _ = std::fs::remove_file(&path);
    }
}
