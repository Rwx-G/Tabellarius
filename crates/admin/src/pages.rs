//! The pages of `frontend/admin`, as `build.rs` built them.

use tabellarius_http::Pages;

/// The pages in which the sample of the Shadow mode is labeled: none in a build
/// that was told to do without the web interface.
pub const LABELING_PAGES: Option<&Pages> = include!(concat!(env!("OUT_DIR"), "/pages.rs"));

#[cfg(test)]
mod tests {
    use tabellarius_http::NONCE_PLACE;

    use super::*;

    /// All the files together, as they are.
    const PLAIN_BYTES_MAX: usize = 200 * 1024;
    /// The scripts, as a browser gets them.
    const SCRIPT_BYTES_MAX: usize = 60 * 1024;

    #[test]
    fn the_pages_are_small_and_each_file_is_named_by_the_shell_or_a_script() {
        let Some(pages) = LABELING_PAGES else {
            assert!(option_env!("SKIP_FRONTEND_BUILD").is_some_and(|skip| !skip.is_empty()));
            return;
        };
        let plain: usize = pages.files.iter().map(|file| file.plain.len()).sum();
        let plain = plain + pages.shell.len();
        assert!(plain <= PLAIN_BYTES_MAX, "{plain} bytes");
        let scripts = pages.files.iter().filter(|file| file.name.ends_with(".js"));
        let scripts: usize = scripts.map(|file| file.brotli.len()).sum();
        assert!(scripts <= SCRIPT_BYTES_MAX, "{scripts} bytes");
        for file in pages.files {
            assert!(pages.shell.contains(&format!("/assets/{}\"", file.name)));
            assert_eq!(file.gzip.get(..2), Some(&[0x1f, 0x8b][..]), "{}", file.name);
            assert!(file.brotli.len() < file.plain.len(), "{}", file.name);
        }
    }

    /// Every script, and nothing in the shell that the policy would refuse.
    #[test]
    fn the_shell_has_the_place_of_the_nonce_and_nothing_inline() {
        let Some(pages) = LABELING_PAGES else {
            assert!(option_env!("SKIP_FRONTEND_BUILD").is_some_and(|skip| !skip.is_empty()));
            return;
        };
        let scripts: Vec<&str> = pages.shell.split("<script ").skip(1).collect();
        assert!(!scripts.is_empty());
        for script in scripts {
            let (tag, rest) = script.split_once('>').expect("a tag");
            assert!(tag.contains(&format!("nonce=\"{NONCE_PLACE}\"")), "{tag}");
            assert!(tag.contains("src=\"/assets/"), "{tag}");
            assert!(rest.starts_with("</script>"), "{rest}");
        }
        assert!(!pages.shell.contains("<style"));
        assert!(!pages.shell.contains(" style="));
    }
}
