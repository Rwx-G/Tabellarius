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
    /// RFC 9051, for a client that enabled it: the others are answered as
    /// RFC 3501 has it (RFC 9051, appendix A).
    Imap4Rev2 = "IMAP4rev2",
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
    /// A client waits for what changes (RFC 2177).
    Idle = "IDLE",
    /// The MODSEQs of the messages, and conditions on them (RFC 7162).
    CondStore = "CONDSTORE",
    /// What a client missed is told when it comes back (RFC 7162).
    QResync = "QRESYNC",
    /// RFC 2342.
    Namespace = "NAMESPACE",
    /// RFC 3691.
    Unselect = "UNSELECT",
    /// `EXPUNGE` by UIDs, and the UIDs of what is added or copied (RFC 4315).
    UidPlus = "UIDPLUS",
    /// RFC 6851.
    Move = "MOVE",
    /// `LIST` says which Mailboxes have others below them (RFC 3348).
    Children = "CHILDREN",
    /// The options of `LIST` (RFC 5258).
    ListExtended = "LIST-EXTENDED",
    /// `LIST` gives the items of `STATUS` too (RFC 5819).
    ListStatus = "LIST-STATUS",
    /// `LIST` says what a Mailbox is for (RFC 6154).
    SpecialUse = "SPECIAL-USE",
    /// `STATUS` gives the size of a Mailbox (RFC 8438).
    StatusSize = "STATUS=SIZE",
    /// `SEARCH` tells what of its result is asked for (RFC 4731).
    Esearch = "ESEARCH",
    /// The result of a `SEARCH` can be saved, and named by `$` (RFC 5182).
    SearchRes = "SEARCHRES",
    /// `SORT` (RFC 5256).
    Sort = "SORT",
    /// `THREAD`, by the stored Conversations (RFC 5256).
    ThreadReferences = "THREAD=REFERENCES",
    /// `FETCH` gives the parts decoded (RFC 3516).
    Binary = "BINARY",
    /// The usage and the limit of an account (RFC 9208).
    Quota = "QUOTA",
    /// They are those of the bytes stored.
    QuotaStorage = "QUOTA=RES-STORAGE",
    /// Names in UTF-8, once enabled (RFC 6855).
    Utf8Accept = "UTF8=ACCEPT",
}

impl Capability {
    /// Whether it is served at `stage`: the one place that says it.
    pub fn is_served_at(self, stage: Stage) -> bool {
        match self {
            Self::Imap4Rev1 | Self::Imap4Rev2 | Self::LiteralPlus | Self::Id => true,
            Self::StartTls | Self::LoginDisabled => stage == Stage::Plaintext,
            Self::SaslIr | Self::AuthPlain => stage == Stage::Encrypted,
            Self::Enable
            | Self::Idle
            | Self::CondStore
            | Self::QResync
            | Self::Namespace
            | Self::Unselect
            | Self::UidPlus
            | Self::Move
            | Self::Children
            | Self::ListExtended
            | Self::ListStatus
            | Self::SpecialUse
            | Self::StatusSize
            | Self::Esearch
            | Self::SearchRes
            | Self::Sort
            | Self::ThreadReferences
            | Self::Binary
            | Self::Quota
            | Self::QuotaStorage
            | Self::Utf8Accept => stage == Stage::SignedIn,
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
