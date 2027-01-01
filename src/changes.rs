//! Notices when PHP files change.
//!
//! The snapshot holds compiled PHP files. PHP could check them itself, but each look at a file
//! is a trip out of the box, and 30 times slower than a look from here.
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// What a file looked like. The ctime is set by the kernel, so unlike the mtime it also moves
/// if someone sets the mtime back, as touch() and rsync do.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Stamp {
    inode: u64,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl Stamp {
    fn of(path: &str) -> Option<Self> {
        let m = std::fs::metadata(path).ok()?;
        Some(Self {
            inode: m.ino(),
            size: m.size(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        })
    }

    fn is_older_than(&self, time: SystemTime) -> bool {
        let time = time.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
        self.ctime < (time.as_secs() as i64, time.subsec_nanos().into())
    }
}

/// The PHP files in a snapshot, as they were when PHP compiled them.
#[derive(Clone, Default)]
pub struct Scripts(Vec<(String, Option<Stamp>)>);

/// The kernel's clock for files can be this much behind.
const CLOCK: Duration = Duration::from_millis(20);

impl Scripts {
    /// Note the files that PHP has compiled by now, all of them since `start`.
    ///
    /// If a file was written after that, PHP may have read it before or after. Such a file
    /// gets no stamp, and counts as changed until it is compiled again.
    ///
    /// The paths come out of the box, so phox only looks at files that PHP may read.
    pub fn note(&mut self, paths: Vec<String>, start: SystemTime, dirs: &[(PathBuf, bool)]) {
        let known: HashMap<_, _> = std::mem::take(&mut self.0).into_iter().collect();
        let readable = |p: &str| {
            Path::new(p).canonicalize().is_ok_and(|real| dirs.iter().any(|(dir, _)| real.starts_with(dir)))
        };
        self.0 = paths
            .into_iter()
            .map(|path| {
                let stamp = known.get(&path).copied().flatten().or_else(|| {
                    Stamp::of(&path).filter(|s| s.is_older_than(start - CLOCK) && readable(&path))
                });
                (path, stamp)
            })
            .collect();
    }

    pub fn without_stamp(&self) -> Vec<String> {
        self.0.iter().filter(|(_, stamp)| stamp.is_none()).map(|(path, _)| path.clone()).collect()
    }

    /// The files that are not what PHP compiled, or are gone.
    pub fn changed(&self) -> Vec<String> {
        let differs = |(path, stamp): &&(String, Option<Stamp>)| stamp.is_none() || Stamp::of(path) != *stamp;
        self.0.iter().filter(differs).map(|(path, _)| path.clone()).collect()
    }

    /// The changed files again, as they are now.
    pub fn changes(&self) -> Vec<(String, Option<Stamp>)> {
        self.changed().into_iter().map(|path| (path.clone(), Stamp::of(&path))).collect()
    }
}

/// Decides when a new snapshot is worth it.
///
/// It is never urgent, as changed files are compiled for each request until then. So wait
/// until they stay the same for a while, as a deploy takes some time. But do not wait forever,
/// as some file may change all the time.
pub struct Patience {
    quiet: Duration,
    /// The changes seen last, when the first came, and when the last came.
    seen: Vec<(String, Option<Stamp>)>,
    first: Instant,
    last: Instant,
    not_before: Instant,
}

/// Without a quiet moment, wait this many times as long.
const LIMIT: u32 = 10;
/// Snapshots may take one part in this many of the time.
const SHARE: u32 = 100;

impl Patience {
    pub fn new(quiet: Duration, now: Instant) -> Self {
        Self { quiet, seen: vec![], first: now, last: now, not_before: now }
    }

    /// Tell it what differs from the snapshot now. True if it is time for a new one.
    pub fn is_over(&mut self, changes: Vec<(String, Option<Stamp>)>, now: Instant) -> bool {
        if changes.is_empty() {
            self.seen = changes;
            return false;
        }
        if self.seen.is_empty() {
            self.first = now;
        }
        if self.seen != changes {
            self.last = now;
            self.seen = changes;
        }
        now >= self.not_before && (now - self.last >= self.quiet || now - self.first >= self.quiet * LIMIT)
    }

    /// Start over after an attempt, whether it worked or not.
    pub fn renew(&mut self, now: Instant, took: Duration) {
        self.seen.clear();
        self.not_before = now + took * SHARE;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(start: Instant, seconds: u64) -> Instant {
        start + Duration::from_secs(seconds)
    }
    /// A file whose content is a number.
    fn file(n: u64) -> Vec<(String, Option<Stamp>)> {
        vec![("a.php".into(), Some(Stamp { inode: 1, size: n, mtime: (0, 0), ctime: (0, 0) }))]
    }

    #[test]
    fn a_quiet_minute_is_enough() {
        let t = Instant::now();
        let mut p = Patience::new(Duration::from_secs(60), t);
        assert!(!p.is_over(vec![], at(t, 1000)));
        assert!(!p.is_over(file(1), at(t, 1001)));
        assert!(!p.is_over(file(1), at(t, 1060)));
        assert!(!p.is_over(file(2), at(t, 1061))); // still going on
        assert!(!p.is_over(file(2), at(t, 1120)));
        assert!(p.is_over(file(2), at(t, 1121)));
    }

    #[test]
    fn changes_that_are_undone_do_not_count() {
        let t = Instant::now();
        let mut p = Patience::new(Duration::from_secs(60), t);
        assert!(!p.is_over(file(1), at(t, 0)));
        assert!(!p.is_over(vec![], at(t, 30)));
        assert!(!p.is_over(file(1), at(t, 70)));
        assert!(p.is_over(file(1), at(t, 130)));
    }

    #[test]
    fn constant_changes_cannot_prevent_it_or_cause_it_all_the_time() {
        let t = Instant::now();
        let mut p = Patience::new(Duration::from_secs(60), t);
        let times: Vec<u64> = (0..3600)
            .filter(|&s| {
                let now = at(t, s);
                let over = p.is_over(file(s), now);
                if over {
                    p.renew(now, Duration::from_secs(20)); // a slow one
                }
                over
            })
            .collect();
        // The first after the limit, and the next when the share allows it.
        assert_eq!(times, [600, 2600]);
    }

    #[test]
    fn a_file_counts_as_changed_unless_it_is_surely_what_was_compiled() {
        let dir = std::env::temp_dir().canonicalize().unwrap().join(format!("phox-changes-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("a.php").to_str().unwrap().to_owned();
        let note = |scripts: &mut Scripts, start| scripts.note(vec![path.clone()], start, &[(dir.clone(), false)]);
        let later = || SystemTime::now() + Duration::from_secs(1);

        std::fs::write(&path, "1").unwrap();
        let mut s = Scripts::default();
        note(&mut s, SystemTime::now()); // written just now, so perhaps after it was compiled
        assert_eq!(s.changed(), [path.as_str()]);
        note(&mut s, later());
        assert!(s.changed().is_empty());

        // The same size, and the mtime set back.
        let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        std::thread::sleep(CLOCK);
        std::fs::write(&path, "2").unwrap();
        std::fs::File::open(&path).unwrap().set_modified(mtime).unwrap();
        assert_eq!(s.changed(), [path.as_str()]);
        note(&mut s, later()); // not compiled again, so this must not hide it
        assert_eq!(s.changed(), [path.as_str()]);

        let mut s = Scripts::default();
        note(&mut s, later());
        assert!(s.changed().is_empty());
        std::fs::remove_file(&path).unwrap();
        assert_eq!(s.changed(), [path.as_str()]);

        // phox does not look at files outside on behalf of PHP.
        let mut s = Scripts::default();
        s.note(vec!["/etc/passwd".into(), format!("{}/../../etc/passwd", dir.display())], later(), &[(dir.clone(), false)]);
        assert_eq!(s.without_stamp().len(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
