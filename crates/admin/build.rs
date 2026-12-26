//! Builds the pages of `frontend/admin` and writes the table of their files, which
//! `src/pages.rs` includes. Everything is done in `OUT_DIR`: the sources are copied
//! there, so that the work tree gets no file of a build.
#![forbid(unsafe_code)]

use std::error::Error;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs, io};

/// Builds without the pages when it is set to something: the binary then says that
/// it has none.
const SKIP: &str = "SKIP_FRONTEND_BUILD";
/// The package of the pages.
const PACKAGE: &str = "@tabellarius/admin";
/// What the packages of others are installed in.
const INSTALLED: &str = "node_modules";

fn main() -> Result<(), Box<dyn Error>> {
    let sources = Path::new(&env::var("CARGO_MANIFEST_DIR")?).join("../../frontend");
    let out = PathBuf::from(env::var("OUT_DIR")?);
    println!("cargo::rerun-if-env-changed={SKIP}");
    let table = if env::var_os(SKIP).is_some_and(|skip| !skip.is_empty()) {
        "None".to_owned()
    } else {
        let workspace = out.join("frontend");
        // The packages too: nothing would tell that a file of theirs was altered
        // since, and they come back from the store of pnpm, which is checked.
        if workspace.exists() {
            fs::remove_dir_all(&workspace)?;
        }
        copy(&sources, &workspace)?;
        let package = format!("{PACKAGE}...");
        pnpm(
            &workspace,
            &["install", "--frozen-lockfile", "--filter", &package],
        )?;
        pnpm(&workspace, &["--filter", PACKAGE, "run", "build"])?;
        table(&workspace.join("admin/dist"))?
    };
    fs::write(out.join("pages.rs"), table)?;
    Ok(())
}

/// Copies the sources, and has cargo build again when one of them changes.
fn copy(from: &Path, to: &Path) -> io::Result<()> {
    println!("cargo::rerun-if-changed={}", from.display());
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == INSTALLED || name == "dist" {
            continue;
        }
        if entry.file_type()?.is_dir() {
            copy(&entry.path(), &to.join(name))?;
        } else {
            println!("cargo::rerun-if-changed={}", entry.path().display());
            fs::write(to.join(name), fs::read(entry.path())?)?;
        }
    }
    Ok(())
}

fn pnpm(workspace: &Path, arguments: &[&str]) -> Result<(), Box<dyn Error>> {
    let mut command = Command::new("pnpm");
    // `CI` has it ask nothing.
    command
        .args(arguments)
        .current_dir(workspace)
        .env("CI", "true");
    let output = command.output().map_err(|error| {
        format!(
            "the web interface is built with pnpm, which does not run: {error}. Build in the CI \
             image (docker/ci.Dockerfile), which has it with Node, or set {SKIP}=1 to build \
             without the web interface"
        )
    })?;
    if output.status.success() {
        return Ok(());
    }
    let said = [&output.stdout[..], &output.stderr].concat();
    let said = String::from_utf8_lossy(&said);
    Err(format!("`pnpm {}` failed:\n{said}", arguments.join(" ")).into())
}

/// The expression of the pages in `dist`.
fn table(dist: &Path) -> Result<String, Box<dyn Error>> {
    let assets = dist.join("assets");
    let names = fs::read_dir(&assets)?.map(|entry| Ok(entry?.file_name()));
    let names = names.collect::<io::Result<Vec<_>>>()?;
    let mut names: Vec<&str> = names.iter().filter_map(|name| name.to_str()).collect();
    names.sort_unstable();
    let shell = dist.join("index.html");
    let mut table =
        format!("Some(&tabellarius_http::Pages {{ shell: include_str!({shell:?}), files: &[");
    for name in names {
        let extension = Path::new(name).extension().and_then(|text| text.to_str());
        let media_type = match extension {
            // The other forms of the files.
            Some("br" | "gz") => continue,
            Some("css") => "text/css; charset=utf-8",
            Some("js") => "text/javascript; charset=utf-8",
            Some("svg") => "image/svg+xml",
            _ => return Err(format!("the media type of `{name}` is not known").into()),
        };
        let file = |ending: &str| assets.join(format!("{name}{ending}"));
        write!(
            table,
            "tabellarius_http::PageFile {{ name: {name:?}, media_type: {media_type:?}, plain: include_bytes!({:?}), \
             gzip: include_bytes!({:?}), brotli: include_bytes!({:?}) }},",
            file(""),
            file(".gz"),
            file(".br"),
        )?;
    }
    table.push_str("] })");
    Ok(table)
}
