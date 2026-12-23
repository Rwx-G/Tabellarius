//! What the server says it can do.

/// How far a session is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// Nothing protects the connection: nobody can sign in.
    Plaintext,
    /// Over TLS, and nobody signed in.
    Encrypted,
    /// An account signed in.
    SignedIn,
}

impl Stage {
    /// Every one of them.
    pub const ALL: [Self; 3] = [Self::Plaintext, Self::Encrypted, Self::SignedIn];
}

/// Declares [`Capability`] with the list of its values, which cannot miss one.
macro_rules! capabilities {
    ($($(#[$about:meta])* $capability:ident = $name:literal,)*) => {
        /// A capability this server has at some stage.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Capability {
            $($(#[$about])* $capability,)*
        }

        impl Capability {
            /// Every one of them, in the order they are listed in.
            pub const ALL: &[Self] = &[$(Self::$capability,)*];

            /// As a client reads it.
            pub fn name(self) -> &'static str {
                match self {
                    $(Self::$capability => $name,)*
                }
            }
        }
    };
}

capabilities! {
    /// RFC 3501.
    Imap4Rev1 = "IMAP4rev1",
    /// Literals the client does not wait to send (RFC 7888).
    LiteralPlus = "LITERAL+",
    /// RFC 2971.
    Id = "ID",
    /// The connection can be protected.
    StartTls = "STARTTLS",
    /// Nobody can sign in before it is.
    LoginDisabled = "LOGINDISABLED",
    /// `AUTHENTICATE` takes an initial response (RFC 4959).
    SaslIr = "SASL-IR",
    /// `AUTHENTICATE PLAIN` (RFC 4616).
    AuthPlain = "AUTH=PLAIN",
    /// RFC 5161.
    Enable = "ENABLE",
    /// RFC 2342.
    Namespace = "NAMESPACE",
}

impl Capability {
    /// Whether it is served at `stage`: the one place that says it.
    pub fn is_served_at(self, stage: Stage) -> bool {
        match self {
            Self::Imap4Rev1 | Self::LiteralPlus | Self::Id => true,
            Self::StartTls | Self::LoginDisabled => stage == Stage::Plaintext,
            Self::SaslIr | Self::AuthPlain => stage == Stage::Encrypted,
            Self::Enable | Self::Namespace => stage == Stage::SignedIn,
        }
    }
}

/// `CAPABILITY` and what is served at `stage`, as a client reads it.
pub(crate) fn listed_at(stage: Stage) -> String {
    let served = Capability::ALL.iter().filter(|one| one.is_served_at(stage));
    served.fold("CAPABILITY".to_owned(), |mut list, one| {
        list.push(' ');
        list.push_str(one.name());
        list
    })
}
