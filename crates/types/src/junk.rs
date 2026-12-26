//! What mail clients call the Mailbox for spam, when they make one of their own.

/// The names, in lower case. Clients take the word of the language of their user. One
/// that is not here is taken for a Mailbox like any other.
const NAMES: &[&str] = &[
    "bulk",
    "bulk mail",
    "correo no deseado",
    "courrier indésirable",
    "indésirables",
    "junk",
    "junk e-mail",
    "junk email",
    "junk mail",
    "ongewenste e-mail",
    "posta indesiderata",
    "pourriel",
    "pourriels",
    "spam",
    "spams",
    "spamverdacht",
    "unerwünscht",
];

/// Whether a Mailbox called `name` is for spam by its name, or is below one that is:
/// what is there was not kept, whoever put it there.
///
/// ```
/// use tabellarius_types::junk::is_junk_name;
///
/// assert!(is_junk_name("Junk E-mail") && is_junk_name("Old/SPAM/2026"));
/// assert!(!is_junk_name("Recipes") && !is_junk_name("Anti-spam project"));
/// ```
pub fn is_junk_name(name: &str) -> bool {
    let is_listed = |level: &str| NAMES.contains(&level.trim().to_lowercase().as_str());
    name.split('/').any(is_listed)
}
