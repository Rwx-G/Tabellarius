//! How a child confines itself, right after it started and before it reads a
//! byte from anybody (AD-19).
//!
//! It does so itself: what is set between the fork and the exec would need
//! `unsafe`. Until then the child runs only the code of this binary, on
//! nothing that comes from outside.

use std::os::fd::BorrowedFd;
use std::path::Path;

use rustix::fs::{FileType, fstat, makedev};
use rustix::mm::{MapFlags, ProtFlags};
use rustix::process::{
    DumpableBehavior, Resource, Rlimit, Signal, set_dumpable_behavior,
    set_parent_process_death_signal, setrlimit,
};
use seccompiler::{BpfProgram, TargetArch};
use tabellarius_types::limits::{SANDBOX_CHILD_ANON_BYTES, SANDBOX_CHILD_CPU_SECONDS_MAX};

/// The standard descriptors, the only ones a child has.
const STANDARD_DESCRIPTORS: u32 = 3;

/// The calls a child may make once it is confined, by their names, with what
/// their arguments have to be. Whatever is not here kills the child: an error
/// it could handle would let it try the next one.
///
/// They are those the decoders were seen to make, on what the allocator of
/// glibc does under them (`docs/testing.md`, "Sandbox"). None opens anything.
const CALLS: &[(&str, &[Condition])] = &[
    // The pictures and the replies. The other two descriptors are `/dev/null`.
    ("read", &[Condition::Is(0, 0)]),
    ("write", &[Condition::Is(0, 0)]),
    // The allocator.
    ("brk", &[]),
    (
        "mmap",
        &[
            Condition::Among(2, ProtFlags::EXEC.bits(), 0),
            Condition::Among(3, MAP_TYPE | MAP_ANONYMOUS, ANONYMOUS),
        ],
    ),
    ("mremap", &[]),
    ("munmap", &[]),
    // The end.
    ("exit_group", &[]),
];

/// A mapping of no file, that nobody else sees.
const ANONYMOUS: u32 = MapFlags::PRIVATE.bits() | MAP_ANONYMOUS;

/// `MAP_ANONYMOUS` (`mmap(2)`), the same on every architecture the filter is
/// built for. `rustix` has another function for it and so no name.
const MAP_ANONYMOUS: u32 = 0x20;

/// `MAP_TYPE` (`linux/mman.h`): the bits that say who sees a mapping.
const MAP_TYPE: u32 = 0x0f;

/// What an argument of a call has to be.
#[derive(Clone, Copy)]
enum Condition {
    /// The argument of that index has this value.
    Is(u8, u32),
    /// Those of its bits that the mask has are these.
    Among(u8, u32, u32),
}

/// The step a child stopped at. Its exit status tells the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Step {
    #[error("its standard input is no socket")]
    Socket,
    #[error("its output is not `/dev/null`")]
    Output,
    #[error("it cannot read `/proc`, which this host does not have or hides")]
    Proc,
    #[error("it does not have a single thread")]
    Threads,
    #[error("it inherited a descriptor")]
    Descriptors,
    #[error("it cannot be made to end with the server")]
    DeathSignal,
    #[error("it cannot be made the first to end when the host has no memory left")]
    OutOfMemory,
    #[error("it cannot give up new privileges")]
    Privileges,
    #[error("its memory can be dumped")]
    Dumps,
    #[error("the time of its processor cannot be limited")]
    Processor,
    #[error("its memory cannot be limited")]
    Memory,
    #[error("its system calls cannot be filtered")]
    Filter,
}

impl Step {
    const ALL: [Self; 12] = [
        Self::Socket,
        Self::Output,
        Self::Proc,
        Self::Threads,
        Self::Descriptors,
        Self::DeathSignal,
        Self::OutOfMemory,
        Self::Privileges,
        Self::Dumps,
        Self::Processor,
        Self::Memory,
        Self::Filter,
    ];

    /// Below it are the statuses of the program and of a panic.
    const FIRST_STATUS: u8 = 110;

    /// The exit status of a child that stopped here.
    pub(crate) const fn status(self) -> u8 {
        Self::FIRST_STATUS + self as u8
    }

    /// The step a child that ended with `status` stopped at.
    pub(crate) fn of_status(status: i32) -> Option<Self> {
        let steps = Self::ALL.into_iter();
        steps
            .into_iter()
            .find(|step| i32::from(step.status()) == status)
    }
}

/// Confines the process, for good.
pub(crate) fn confine() -> Result<(), Step> {
    let filter = filter(std::env::consts::ARCH).ok_or(Step::Filter)?;
    let input = fstat(rustix::stdio::stdin()).map_err(|_| Step::Socket)?;
    if FileType::from_raw_mode(input.st_mode) != FileType::Socket {
        return Err(Step::Socket);
    }
    if !(is_dev_null(rustix::stdio::stdout()) && is_dev_null(rustix::stdio::stderr())) {
        return Err(Step::Output);
    }
    // The filter holds the thread that installs it, and a second one would
    // take address space for an arena of its own.
    if numbers_in("/proc/self/task")?.len() != 1 {
        return Err(Step::Threads);
    }
    if inherits_a_descriptor("/proc/self/fd")? {
        return Err(Step::Descriptors);
    }
    // A server that died before this line closed its end of the socket, so the
    // first read tells what the signal could not.
    set_parent_process_death_signal(Some(Signal::KILL)).map_err(|_| Step::DeathSignal)?;
    // A host without memory ends the child first, and not the server.
    std::fs::write("/proc/self/oom_score_adj", OOM_SCORE_MAX).map_err(|_| Step::OutOfMemory)?;
    rustix::thread::set_no_new_privs(true).map_err(|_| Step::Privileges)?;
    limit(Resource::Cpu, SANDBOX_CHILD_CPU_SECONDS_MAX).map_err(|_| Step::Processor)?;
    let mapped = Mapped::read("/proc/self/statm")?;
    limit(Resource::As, mapped.all + SANDBOX_CHILD_ANON_BYTES).map_err(|_| Step::Memory)?;
    // A child that unmapped the program would have its place too, which is
    // larger than all it may take.
    limit(Resource::Data, mapped.data + SANDBOX_CHILD_ANON_BYTES).map_err(|_| Step::Memory)?;
    // Its files in `/proc` are root's from here on.
    set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(|_| Step::Dumps)?;
    seccompiler::apply_filter(&filter).map_err(|_| Step::Filter)
}

/// The first of all processes to end (`proc_pid_oom_score_adj(5)`).
const OOM_SCORE_MAX: &str = "1000";

fn is_dev_null(descriptor: BorrowedFd<'_>) -> bool {
    fstat(descriptor).is_ok_and(|file| {
        FileType::from_raw_mode(file.st_mode) == FileType::CharacterDevice
            && file.st_rdev == makedev(1, 3)
    })
}

/// Sets both limits of `resource`: the child cannot raise it again.
fn limit(resource: Resource, most: u64) -> rustix::io::Result<()> {
    let limits = Rlimit {
        current: Some(most),
        maximum: Some(most),
    };
    setrlimit(resource, limits)
}

/// The bytes a process maps.
struct Mapped {
    /// Most of them files: the binary, with the data in it, and its libraries.
    all: u64,
    /// Those it can write, its stack among them.
    data: u64,
}

impl Mapped {
    /// Reads the file `path` (`proc_pid_statm(5)`).
    fn read(path: &str) -> Result<Self, Step> {
        let sizes = std::fs::read_to_string(path).map_err(|_| Step::Proc)?;
        let mut sizes = sizes.split_whitespace();
        let page = u64::try_from(rustix::param::page_size()).map_err(|_| Step::Memory)?;
        let mut size = |index| {
            let pages: u64 = sizes.nth(index)?.parse().ok()?;
            pages.checked_mul(page)
        };
        Ok(Self {
            all: size(0).ok_or(Step::Proc)?,
            // The sixth, which is the fifth after the first.
            data: size(4).ok_or(Step::Proc)?,
        })
    }
}

/// The names in the directory at `path`, which are numbers.
fn numbers_in(path: &str) -> Result<Vec<u32>, Step> {
    let names = std::fs::read_dir(path).map_err(|_| Step::Proc)?;
    names
        .map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .collect::<Option<_>>()
        .ok_or(Step::Proc)
}

/// Whether a descriptor beside the standard ones is among those the directory
/// `open` lists. The server opens each of its own to be closed at an exec; one
/// that is not would be a file or a connection in the hands of whoever takes a
/// decoder over.
fn inherits_a_descriptor(open: &str) -> Result<bool, Step> {
    let mut others = numbers_in(open)?
        .into_iter()
        .filter(|&descriptor| descriptor >= STANDARD_DESCRIPTORS);
    // The one the directory was read through is closed by now.
    Ok(others.any(|descriptor| {
        let link = Path::new(open).join(descriptor.to_string());
        link.symlink_metadata().is_ok()
    }))
}

/// The filter of [`CALLS`] for the architecture `arch`.
fn filter(arch: &str) -> Option<BpfProgram> {
    const NAME: &str = "child";
    let rules: Vec<String> = CALLS
        .iter()
        .map(|(call, conditions)| {
            let conditions: Vec<String> = conditions
                .iter()
                .map(|condition| condition.to_json())
                .collect();
            let conditions = if conditions.is_empty() {
                String::new()
            } else {
                format!(r#","args":[{}]"#, conditions.join(","))
            };
            format!(r#"{{"syscall":"{call}"{conditions}}}"#)
        })
        .collect();
    let filter = format!(
        r#"{{"{NAME}":{{"mismatch_action":"kill_process","match_action":"allow","filter":[{}]}}}}"#,
        rules.join(",")
    );
    let arch = TargetArch::try_from(arch).ok()?;
    seccompiler::compile_from_json(filter.as_bytes(), arch)
        .ok()?
        .remove(NAME)
}

impl Condition {
    fn to_json(self) -> String {
        let (index, operator, value) = match self {
            Self::Is(index, value) => (index, r#""eq""#.to_owned(), value),
            Self::Among(index, mask, value) => (index, format!(r#"{{"masked_eq":{mask}}}"#), value),
        };
        format!(r#"{{"index":{index},"type":"dword","op":{operator},"val":{value}}}"#)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_status_tells_the_step_and_no_other() {
        for step in Step::ALL {
            assert_eq!(Step::of_status(i32::from(step.status())), Some(step));
        }
        for status in [0, 1, 101, i32::from(Step::FIRST_STATUS) - 1, 255] {
            assert_eq!(Step::of_status(status), None, "{status}");
        }
    }

    /// No `/proc`, or one that says something else, is no reason to go on.
    #[test]
    fn what_cannot_be_read_stops_the_child() {
        let directory = env!("CARGO_MANIFEST_DIR");
        for path in ["/nowhere", directory] {
            assert_eq!(inherits_a_descriptor(path), Err(Step::Proc));
            assert_eq!(numbers_in(path), Err(Step::Proc));
            assert_eq!(Mapped::read(path).err(), Some(Step::Proc));
        }
    }

    /// The number of each call, by its name.
    type Numbers = [(&'static str, u32); CALLS.len()];

    /// `AUDIT_ARCH_X86_64` and `AUDIT_ARCH_AARCH64` (`linux/audit.h`), and what
    /// the calls of [`CALLS`] are there.
    const PLATFORMS: [(&str, u32, Numbers); 2] = [
        (
            "x86_64",
            0xc000_003e,
            [
                ("read", 0),
                ("write", 1),
                ("brk", 12),
                ("mmap", 9),
                ("mremap", 25),
                ("munmap", 11),
                ("exit_group", 231),
            ],
        ),
        (
            "aarch64",
            0xc000_00b7,
            [
                ("read", 63),
                ("write", 64),
                ("brk", 214),
                ("mmap", 222),
                ("mremap", 216),
                ("munmap", 215),
                ("exit_group", 94),
            ],
        ),
    ];

    /// What the kernel does with a call: `SECCOMP_RET_ALLOW` and
    /// `SECCOMP_RET_KILL_PROCESS` (`linux/seccomp.h`).
    const ALLOW: u32 = 0x7fff_0000;
    const KILL: u32 = 0x8000_0000;

    /// The verdict of `filter`, run as the kernel runs it (`linux/filter.h`), on
    /// the call `number` of the architecture `arch`.
    fn verdict(filter: &BpfProgram, arch: u32, number: u32, arguments: [u64; 6]) -> u32 {
        // `struct seccomp_data`, in words.
        let mut data = vec![number, arch, 0, 0];
        for argument in arguments {
            let bytes = argument.to_le_bytes();
            let (words, _) = bytes.as_chunks::<4>();
            data.extend(words.iter().map(|word| u32::from_le_bytes(*word)));
        }
        let (mut at, mut value) = (0, 0_u32);
        loop {
            let step = &filter[at];
            at += 1;
            let mut jump = |met: bool| at += usize::from(if met { step.jt } else { step.jf });
            match step.code {
                // LD | W | ABS
                0x20 => value = data[step.k as usize / 4],
                // ALU | AND | K
                0x54 => value &= step.k,
                // JMP, with JA, JEQ, JGT, JGE and JSET
                0x05 => at += step.k as usize,
                0x15 => jump(value == step.k),
                0x25 => jump(value > step.k),
                0x35 => jump(value >= step.k),
                0x45 => jump(value & step.k != 0),
                // RET | K
                0x06 => return step.k,
                code => panic!("an instruction nobody reads here: {code:#x}"),
            }
        }
    }

    const ON_THE_SOCKET: [u64; 6] = [0; 6];

    /// `mmap` with the protection and the flags given.
    fn map(protection: u32, flags: u32) -> [u64; 6] {
        [0, 4096, protection.into(), flags.into(), u64::MAX, 0]
    }

    /// The calls of `x86_64` were measured, and it is the only platform there is
    /// (NFR-30). Those of the next one are here so that their numbers are.
    #[test]
    fn no_call_is_allowed_but_those_that_were_measured() {
        const WRITABLE: u32 = 3;
        // More than either has, and the calls of the x32 ABI.
        const NUMBERS: u32 = 1 << 12;
        const X32: u32 = 0x4000_0000;
        for (name, arch, calls) in PLATFORMS {
            let filter = filter(name).expect("a filter");
            let mut named: Vec<_> = calls.iter().map(|(call, _)| *call).collect();
            let mut listed: Vec<_> = CALLS.iter().map(|(call, _)| *call).collect();
            named.sort_unstable();
            listed.sort_unstable();
            assert_eq!(named, listed);
            for number in 0..NUMBERS {
                let ways = [ON_THE_SOCKET, map(WRITABLE, ANONYMOUS), [u64::MAX; 6]];
                let found = ways.map(|way| verdict(&filter, arch, number, way));
                let measured = calls.iter().any(|(_, call)| *call == number);
                assert_eq!(found.contains(&ALLOW), measured, "{name} {number}");
                for (way, found) in ways.into_iter().zip(found) {
                    assert!(
                        [ALLOW, KILL].contains(&found),
                        "{name} {number}: {found:#x}"
                    );
                    assert_eq!(verdict(&filter, arch, number | X32, way), KILL);
                    for (_, other, _) in PLATFORMS.iter().filter(|(_, other, _)| *other != arch) {
                        assert_eq!(verdict(&filter, *other, number, way), KILL);
                    }
                    // `AUDIT_ARCH_I386`, by which `int 0x80` comes.
                    assert_eq!(verdict(&filter, 0x4000_0003, number, way), KILL);
                }
            }
            assert_eq!(verdict(&filter, arch, u32::MAX, ON_THE_SOCKET), KILL);
        }
        assert!(filter("another").is_none());
    }

    #[test]
    fn a_call_is_allowed_with_the_arguments_a_decoder_has_for_it_alone() {
        const SHARED: u32 = 1;
        const SHARED_VALIDATE: u32 = 3;
        for (name, arch, calls) in PLATFORMS {
            let filter = filter(name).expect("a filter");
            let on = |call: &str, arguments| {
                let (_, number) = calls
                    .iter()
                    .find(|(name, _)| *name == call)
                    .expect("listed");
                verdict(&filter, arch, *number, arguments)
            };
            for call in ["read", "write"] {
                assert_eq!(on(call, [0, u64::MAX, u64::MAX, 0, 0, 0]), ALLOW);
                for descriptor in [1, 2, 3, u64::from(u32::MAX)] {
                    let arguments = [descriptor, 0, 0, 0, 0, 0];
                    assert_eq!(on(call, arguments), KILL, "{call} {descriptor}");
                }
            }
            for protection in 0..8 {
                let runs = protection & ProtFlags::EXEC.bits() != 0;
                let expected = if runs { KILL } else { ALLOW };
                assert_eq!(on("mmap", map(protection, ANONYMOUS)), expected);
                for flags in [
                    0,
                    MapFlags::PRIVATE.bits(),
                    MAP_ANONYMOUS,
                    SHARED,
                    SHARED | MAP_ANONYMOUS,
                    SHARED_VALIDATE | MAP_ANONYMOUS,
                ] {
                    assert_eq!(on("mmap", map(protection, flags)), KILL, "{flags:#x}");
                }
            }
        }
    }
}
