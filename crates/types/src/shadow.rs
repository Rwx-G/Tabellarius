//! The mark of the copies the Shadow mode judges (FR-35).

/// What the live server adds to the domain of a recipient when it sends a copy.
/// No real address ends so: `.invalid` is reserved (RFC 2606, section 2).
pub const COPY_SUFFIX: &str = ".shadow.invalid";

/// The domain of the recipient a copy is of, when `domain` has the mark; none
/// for the domain of real mail.
///
/// ```
/// use tabellarius_types::shadow::unmarked;
///
/// assert_eq!(unmarked("example.org.shadow.invalid"), Some("example.org"));
/// assert_eq!(unmarked("example.org.Shadow.INVALID"), Some("example.org"));
/// for real in ["example.org", "shadow.invalid", ".shadow.invalid", "shadow.invalid.example.org"] {
///     assert_eq!(unmarked(real), None);
/// }
/// ```
pub fn unmarked(domain: &str) -> Option<&str> {
    let end = domain.len().checked_sub(COPY_SUFFIX.len())?;
    let (domain, suffix) = domain.split_at_checked(end)?;
    let is_marked = suffix.eq_ignore_ascii_case(COPY_SUFFIX) && !domain.is_empty();
    is_marked.then_some(domain)
}
