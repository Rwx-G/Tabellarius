//! Measurement helpers: anonymous resident memory, percentiles, page-cache
//! eviction and residency, directory sizes. Linux only, `std` plus a few
//! libc symbols declared here.

use std::ffi::{c_int, c_void};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::json::Json;

unsafe extern "C" {
    fn posix_fadvise(fd: c_int, offset: i64, len: i64, advice: c_int) -> c_int;
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        off: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> c_int;
    fn mincore(addr: *mut c_void, len: usize, vec: *mut u8) -> c_int;
}

const POSIX_FADV_DONTNEED: c_int = 4;
const PROT_READ: c_int = 1;
const MAP_SHARED: c_int = 1;
const PAGE: usize = 4096;

/// A field of `/proc/self/status`, in KiB.
pub fn status_kib(field: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))
        .and_then(|rest| rest.trim().trim_end_matches("kB").trim().parse().ok())
        .unwrap_or(0)
}

/// Anonymous resident memory of this process (page cache excluded), KiB.
pub fn rss_anon_kib() -> u64 {
    status_kib("RssAnon")
}

/// Samples `RssAnon` every `interval` on a thread until stopped.
pub struct Sampler {
    stop: Arc<AtomicBool>,
    handle: JoinHandle<Vec<(f64, u64)>>,
}

impl Sampler {
    pub fn start(interval: Duration) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let handle = std::thread::spawn(move || {
            let start = Instant::now();
            let mut samples = Vec::new();
            while !flag.load(Ordering::Relaxed) {
                samples.push((start.elapsed().as_secs_f64(), rss_anon_kib()));
                let deadline = Instant::now() + interval;
                while Instant::now() < deadline && !flag.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(20).min(interval));
                }
            }
            samples.push((start.elapsed().as_secs_f64(), rss_anon_kib()));
            samples
        });
        Self { stop, handle }
    }

    pub fn stop(self) -> Vec<(f64, u64)> {
        self.stop.store(true, Ordering::Relaxed);
        self.handle.join().expect("sampler thread")
    }
}

/// Max, mean and last of RssAnon samples, in MiB, plus a thinned series.
pub fn memory_summary(samples: &[(f64, u64)]) -> Json {
    let mib = |kib: u64| kib as f64 / 1024.0;
    let max = samples.iter().map(|s| s.1).max().unwrap_or(0);
    let mean = samples.iter().map(|s| s.1 as f64).sum::<f64>() / samples.len().max(1) as f64;
    let step = (samples.len() / 120).max(1);
    let series: Vec<Json> = samples
        .iter()
        .step_by(step)
        .map(|(t, kib)| Json::Arr(vec![Json::from(*t), Json::from(mib(*kib))]))
        .collect();
    Json::obj()
        .with("samples", samples.len())
        .with("max_mib", mib(max))
        .with("mean_mib", mean / 1024.0)
        .with("last_mib", mib(samples.last().map_or(0, |s| s.1)))
        .with("series_seconds_mib", Json::Arr(series))
}

pub fn percentile(sorted: &[f64], percent: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let rank = (percent / 100.0 * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

/// Latency summary in milliseconds.
pub fn latency_summary(values_ms: &[f64]) -> Json {
    let mut sorted = values_ms.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    Json::obj()
        .with("count", sorted.len())
        .with("p50_ms", percentile(&sorted, 50.0))
        .with("p95_ms", percentile(&sorted, 95.0))
        .with("p99_ms", percentile(&sorted, 99.0))
        .with("max_ms", sorted.last().copied().unwrap_or(f64::NAN))
        .with(
            "mean_ms",
            sorted.iter().sum::<f64>() / sorted.len().max(1) as f64,
        )
}

pub fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

fn files_under(path: &Path, out: &mut Vec<std::path::PathBuf>) {
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                files_under(&path, out);
            } else {
                out.push(path);
            }
        }
    }
}

pub fn files(path: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    files_under(path, &mut out);
    out.sort();
    out
}

pub fn tree_size(path: &Path) -> u64 {
    files(path)
        .iter()
        .filter_map(|file| std::fs::metadata(file).ok())
        .map(|meta| meta.len())
        .sum()
}

/// Drops every file under `path` from the page cache: fsync, then
/// `posix_fadvise(POSIX_FADV_DONTNEED)` over the whole file.
pub fn evict(path: &Path) {
    for file in files(path) {
        if let Ok(handle) = File::open(&file) {
            let _ = handle.sync_all();
            // SAFETY: the descriptor is open for the call; posix_fadvise only
            // advises the kernel.
            unsafe { posix_fadvise(handle.as_raw_fd(), 0, 0, POSIX_FADV_DONTNEED) };
        }
    }
}

/// (resident pages, total pages) of the files under `path`, by `mincore`.
pub fn residency(path: &Path) -> (u64, u64) {
    let mut resident = 0;
    let mut total = 0;
    for file in files(path) {
        let Ok(handle) = File::open(&file) else {
            continue;
        };
        let len = handle.metadata().map_or(0, |meta| meta.len()) as usize;
        if len == 0 {
            continue;
        }
        let pages = len.div_ceil(PAGE);
        // SAFETY: a read-only shared mapping of an open file, unmapped below;
        // mincore writes one byte per page into a vector of that size.
        unsafe {
            let address = mmap(
                std::ptr::null_mut(),
                len,
                PROT_READ,
                MAP_SHARED,
                handle.as_raw_fd(),
                0,
            );
            if address as isize == -1 {
                continue;
            }
            let mut vector = vec![0u8; pages];
            if mincore(address, len, vector.as_mut_ptr()) == 0 {
                resident += vector.iter().filter(|&&byte| byte & 1 != 0).count() as u64;
                total += pages as u64;
            }
            munmap(address, len);
        }
    }
    (resident, total)
}
