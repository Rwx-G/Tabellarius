//! The registry's refusals and the golden checks (matrix rows Registry of
//! story 1.11 and Storage effect of story 1.12): the test families against
//! their committed id list and fixtures, each way a registry or a fixture
//! can go wrong, and the storage effect of variants and batches.

use std::fs;
use std::path::PathBuf;

use tabellarius_types::actor::{Actor, Origin, Principal};
use tabellarius_types::family::FamilyId;
use tabellarius_types::id::AllocatedId;

use crate::database::DatabaseName;
use crate::envelope::Envelope;
use crate::error::StoreError;
use crate::ops::{OpFamily, StorageEffect};
use crate::registry::{GoldenProblem, Registry, RegistryError, from_hex, to_hex};
use crate::test_families::{
    Alpha, AlphaOp, Beta, BetaOp, CreateWidget, DeleteWidget, Gamma, Note, WidgetId, Zeta,
};
use crate::test_support::{
    BETA_EMITTING_VERSION_2, BETA_TAKING_ALPHA_TABLE, DERIVED_BUILDER_VERSION_0,
    DERIVED_NAMED_LIKE_AN_OP_LOGGED_TABLE, DERIVED_NOT_AN_IDENTIFIER, DERIVED_RESERVED,
    DERIVED_WITHOUT_BUILDER, DUPLICATE_NAME, DUPLICATE_NUMBER, Deriving,
    KEYED_EXPIRY_NOT_AN_IDENTIFIER, KEYED_HASH_COLUMN_NOT_AN_IDENTIFIER, KEYED_HASH_IN_AN_ACCOUNT,
    LENGTHS, NOT_PASCAL_CASE, NOTE_ECHOES, NOTE_LENGTHS, NOTES, RESERVED_IN_ANOTHER_CASE,
    RESERVED_TABLE, Shaped, TABLE_LISTED_TWICE, VARIANT_CHANGING_AN_UNREGISTERED_TABLE,
    ZERO_VERSION, test_families_registry,
};
use crate::writer::Batch;

/// The committed id list and fixtures of the test families.
fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/test-ops")
}

fn committed_ids() -> String {
    fs::read_to_string(fixtures().join("registered-ids.txt")).expect("committed id list")
}

fn committed_fixture(path: &str) -> Option<String> {
    fs::read_to_string(fixtures().join(path)).ok()
}

fn listed(problems: &[GoldenProblem]) -> String {
    problems
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

fn build_error(builder: crate::registry::RegistryBuilder) -> RegistryError {
    match builder.build() {
        Ok(_) => panic!("the registry was built"),
        Err(error) => error,
    }
}

#[test]
fn the_test_families_match_their_committed_ids_and_fixtures() {
    let registry = test_families_registry();
    let ids = registry.check_id_list(&committed_ids());
    assert!(ids.is_empty(), "{}", listed(&ids));
    let fixtures = registry.check_fixtures(committed_fixture);
    assert!(fixtures.is_empty(), "{}", listed(&fixtures));
}

#[test]
fn the_id_list_names_every_variant_once_in_order() {
    let list = test_families_registry().id_list();
    let lines: Vec<&str> = list.lines().collect();
    let variants =
        Alpha::VARIANTS.len() + Beta::VARIANTS.len() + Gamma::VARIANTS.len() + Zeta::VARIANTS.len();
    assert_eq!(lines.len(), variants, "{list}");
    let mut sorted = lines.clone();
    sorted.sort_by_key(|line| {
        let mut fields = line.split_whitespace();
        let code: u16 = fields
            .next()
            .and_then(|code| code.parse().ok())
            .expect("code");
        let number: u16 = fields
            .nth(1)
            .and_then(|number| number.parse().ok())
            .expect("number");
        (code, number)
    });
    assert_eq!(lines, sorted);
}

#[test]
fn a_duplicate_family_is_refused() {
    let error = build_error(Registry::builder().family::<Alpha>().family::<Alpha>());
    assert_eq!(
        error,
        RegistryError::DuplicateFamily {
            family: FamilyId::TEST_ALPHA
        }
    );
    assert!(error.to_string().contains("test-alpha"), "{error}");
}

#[test]
fn a_duplicate_family_and_variant_pair_is_refused_naming_it() {
    let error = build_error(Registry::builder().family::<Shaped<DUPLICATE_NUMBER>>());
    assert_eq!(
        error,
        RegistryError::DuplicateVariant {
            family: FamilyId::TEST_BETA,
            number: 1
        }
    );
    let message = error.to_string();
    assert!(
        message.contains("test-beta") && message.contains('1'),
        "{message}"
    );
}

#[test]
fn every_other_registry_rule_is_enforced() {
    assert!(matches!(
        build_error(Registry::builder().family::<Shaped<DUPLICATE_NAME>>()),
        RegistryError::DuplicateVariantName {
            name: "AddNote",
            ..
        }
    ));
    assert!(matches!(
        build_error(Registry::builder().family::<Shaped<NOT_PASCAL_CASE>>()),
        RegistryError::VariantName { name: "Notes", .. }
    ));
    assert!(matches!(
        build_error(Registry::builder().family::<Shaped<ZERO_VERSION>>()),
        RegistryError::ZeroVariant { version: 0, .. }
    ));
    // Keyed hashes are under the server DEK, which account databases do
    // not hold; and the columns go into the retirement guard's SQL.
    for refused in [
        build_error(Registry::builder().family::<Shaped<KEYED_HASH_IN_AN_ACCOUNT>>()),
        build_error(Registry::builder().family::<Shaped<KEYED_HASH_COLUMN_NOT_AN_IDENTIFIER>>()),
        build_error(Registry::builder().family::<Shaped<KEYED_EXPIRY_NOT_AN_IDENTIFIER>>()),
    ] {
        assert!(
            matches!(refused, RegistryError::KeyedHashColumns { table: "beta_notes", family }
                if family == FamilyId::TEST_BETA),
            "{refused}"
        );
    }
    assert!(matches!(
        build_error(Registry::builder().family::<Shaped<RESERVED_TABLE>>()),
        RegistryError::ReservedTable { table: "oplog", .. }
    ));
    assert!(matches!(
        build_error(Registry::builder().family::<Shaped<RESERVED_IN_ANOTHER_CASE>>()),
        RegistryError::ReservedTable { table: "OpLog", .. }
    ));
    assert!(matches!(
        build_error(Registry::builder().family::<Shaped<TABLE_LISTED_TWICE>>()),
        RegistryError::TableOwnedTwice { table: "beta_notes", first, second, .. }
            if first == FamilyId::TEST_BETA && second == FamilyId::TEST_BETA
    ));
    assert!(matches!(
        build_error(
            Registry::builder()
                .family::<Alpha>()
                .family::<Shaped<BETA_TAKING_ALPHA_TABLE>>()
        ),
        RegistryError::TableOwnedTwice { first, second, .. }
            if first == FamilyId::TEST_ALPHA && second == FamilyId::TEST_BETA
    ));
}

/// The committed list with the line of `name` rewritten by `edit`.
fn edited_ids(name: &str, edit: impl Fn(&str) -> Option<String>) -> String {
    committed_ids()
        .lines()
        .filter_map(|line| {
            if line.split_whitespace().nth(3) == Some(name) {
                edit(line)
            } else {
                Some(line.to_owned())
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn with_number(line: &str, number: u16) -> String {
    let mut fields: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
    fields[2] = number.to_string();
    fields.join(" ")
}

#[test]
fn a_renumbered_variant_fails_against_the_committed_list() {
    let committed = edited_ids("DeleteWidget", |line| Some(with_number(line, 9)));
    let problems = test_families_registry().check_id_list(&committed);
    assert_eq!(
        problems,
        vec![GoldenProblem::Renumbered {
            family: FamilyId::TEST_ALPHA,
            name: "DeleteWidget",
            committed: 9,
            registered: 2,
        }],
        "{}",
        listed(&problems)
    );
    let message = problems[0].to_string();
    assert!(
        message.contains("DeleteWidget") && message.contains("test-alpha"),
        "{message}"
    );
}

#[test]
fn a_variant_added_removed_or_given_a_used_number_fails_against_the_committed_list() {
    let registry = test_families_registry();
    let without_add_note = edited_ids("AddNote", |_| None);
    assert_eq!(
        registry.check_id_list(&without_add_note),
        vec![GoldenProblem::NotCommitted {
            family: FamilyId::TEST_BETA,
            name: "AddNote",
            number: 1,
        }]
    );
    let beta = FamilyId::TEST_BETA;
    let with_a_removed_variant = format!(
        "{}\n{} {beta} 9 DropNote grows\n",
        committed_ids(),
        beta.code()
    );
    assert_eq!(
        registry.check_id_list(&with_a_removed_variant),
        vec![GoldenProblem::Unregistered {
            code: FamilyId::TEST_BETA.code(),
            name: "DropNote".to_owned(),
            number: 9,
        }]
    );
    let renamed = edited_ids("QueueNote", |line| {
        Some(line.replace("QueueNote", "PostNote"))
    });
    let problems = registry.check_id_list(&renamed);
    assert!(
        problems.contains(&GoldenProblem::NumberReused {
            family: FamilyId::TEST_BETA,
            number: 2,
            committed: "PostNote".to_owned(),
            registered: "QueueNote",
        }),
        "{}",
        listed(&problems)
    );
    assert!(
        problems.contains(&GoldenProblem::Unregistered {
            code: FamilyId::TEST_BETA.code(),
            name: "PostNote".to_owned(),
            number: 2,
        }),
        "{}",
        listed(&problems)
    );
    assert!(
        registry
            .check_id_list("not a line")
            .contains(&GoldenProblem::MalformedLine { line: 1 })
    );
}

#[test]
fn a_registered_variant_without_a_fixture_fails_naming_it() {
    let missing = Registry::fixture_path(FamilyId::TEST_ALPHA, &Alpha::VARIANTS[1]);
    let problems = test_families_registry().check_fixtures(|path| {
        if path == missing {
            None
        } else {
            committed_fixture(path)
        }
    });
    assert_eq!(problems.len(), 1, "{}", listed(&problems));
    assert!(
        matches!(&problems[0], GoldenProblem::MissingFixture { path, encoded }
            if *path == missing && !encoded.is_empty()),
        "{}",
        listed(&problems)
    );
    assert!(problems[0].to_string().contains(&missing));
}

#[test]
fn a_fixture_whose_bytes_drift_fails_naming_it() {
    let drifting = Registry::fixture_path(FamilyId::TEST_BETA, &Beta::VARIANTS[0]);
    let problems = test_families_registry().check_fixtures(|path| {
        let committed = committed_fixture(path)?;
        if path != drifting {
            return Some(committed);
        }
        // The last byte of the payload, one bit off.
        let mut bytes = committed.trim().to_owned();
        let last = bytes.pop().expect("a hex digit");
        bytes.push(if last == '0' { '1' } else { '0' });
        Some(bytes)
    });
    assert_eq!(problems.len(), 1, "{}", listed(&problems));
    assert!(
        matches!(&problems[0], GoldenProblem::FixtureDrift { path, committed, encoded }
            if *path == drifting && committed != encoded),
        "{}",
        listed(&problems)
    );
    let malformed = test_families_registry().check_fixtures(|path| {
        if path == drifting {
            Some("not hex".to_owned())
        } else {
            committed_fixture(path)
        }
    });
    assert_eq!(
        malformed,
        vec![GoldenProblem::MalformedFixture { path: drifting }]
    );
}

#[test]
fn a_variant_without_a_golden_sample_fails_naming_it() {
    // A family whose samples miss a variant: the committed list does not
    // matter here, only the samples.
    struct AlphaMissingASample;
    impl OpFamily for AlphaMissingASample {
        const ID: FamilyId = Alpha::ID;
        const VARIANTS: &'static [crate::ops::Variant] = Alpha::VARIANTS;
        const TABLES: &'static [crate::ops::Table] = Alpha::TABLES;
        type Op = <Alpha as OpFamily>::Op;
        type Error = <Alpha as OpFamily>::Error;
        fn variant(op: &Self::Op) -> u16 {
            Alpha::variant(op)
        }
        fn encode(op: &Self::Op) -> Result<Vec<u8>, crate::ops::CodecError> {
            Alpha::encode(op)
        }
        fn decode(
            variant: u16,
            version: u16,
            payload: &[u8],
        ) -> Result<Self::Op, crate::ops::CodecError> {
            Alpha::decode(variant, version, payload)
        }
        fn apply(op: &Self::Op, tx: &crate::tx::Tx<'_>) -> Result<(), Self::Error> {
            Alpha::apply(op, tx)
        }
        fn golden_samples() -> Vec<Self::Op> {
            Alpha::golden_samples().into_iter().skip(1).collect()
        }
    }
    let registry = Registry::builder()
        .family::<AlphaMissingASample>()
        .build()
        .expect("registry");
    let problems = registry.check_fixtures(committed_fixture);
    assert_eq!(
        problems,
        vec![GoldenProblem::MissingSample {
            family: FamilyId::TEST_ALPHA,
            name: Alpha::VARIANTS[0].name,
        }]
    );
}

#[test]
fn a_committed_id_list_repeating_a_name_or_a_number_fails() {
    let committed = committed_ids();
    let line = committed
        .lines()
        .find(|line| line.split_whitespace().nth(3) == Some("DeleteWidget"))
        .expect("a DeleteWidget line")
        .to_owned();
    let renamed = line.replace("DeleteWidget", "DropWidget");
    // The same line again; the name under another number; another name
    // under its number.
    for repeated in [line.clone(), with_number(&line, 99), renamed] {
        let list = format!("{}\n{repeated}\n", committed.trim_end());
        let problems = test_families_registry().check_id_list(&list);
        assert!(
            problems.contains(&GoldenProblem::DuplicateLine {
                line: list.lines().count()
            }),
            "{repeated}: {}",
            listed(&problems)
        );
    }
}

#[test]
fn a_committed_fixture_of_an_earlier_version_must_still_decode() {
    let registry = Registry::builder()
        .family::<Shaped<BETA_EMITTING_VERSION_2>>()
        .build()
        .expect("registry");
    let current = match registry.check_fixtures(|_| None).as_slice() {
        [GoldenProblem::MissingFixture { encoded, .. }] => encoded.clone(),
        other => panic!("{other:?}"),
    };
    let earlier = |payload: Option<Vec<u8>>| {
        let mut envelope =
            Envelope::decode(&from_hex(&current).expect("hex")).expect("an envelope");
        envelope.version = 1;
        if let Some(payload) = payload {
            envelope.payload = payload;
        }
        to_hex(&envelope.encode().expect("encoded"))
    };
    let v1 = "test-beta/AddNote.v1.hex";
    let v2 = "test-beta/AddNote.v2.hex";
    let readable = earlier(None);
    assert_eq!(
        registry.check_fixtures(|path| match path {
            path if path == v2 => Some(current.clone()),
            path if path == v1 => Some(readable.clone()),
            _ => None,
        }),
        []
    );
    let unreadable = earlier(Some(vec![0xff, 0xff, 0xff]));
    let problems = registry.check_fixtures(|path| match path {
        path if path == v2 => Some(current.clone()),
        path if path == v1 => Some(unreadable.clone()),
        _ => None,
    });
    assert!(
        matches!(problems.as_slice(), [GoldenProblem::Codec { path, .. }] if path == v1),
        "{}",
        listed(&problems)
    );
}

/// Checks that `registry` gives every variant of `F` its declared effect.
fn declared_effects<F: OpFamily>(registry: &Registry) {
    for variant in F::VARIANTS {
        assert_eq!(
            registry.storage_effect::<F>(variant.number),
            Some(variant.storage),
            "{} {}",
            F::ID,
            variant.name
        );
    }
}

#[test]
fn every_variant_declares_its_storage_effect_and_a_batch_grows_when_any_op_does() {
    let registry = test_families_registry();
    declared_effects::<Alpha>(&registry);
    declared_effects::<Beta>(&registry);
    declared_effects::<Gamma>(&registry);
    assert_eq!(registry.storage_effect::<Alpha>(99), None);
    // Another type claiming a registered family's id has no effect.
    assert_eq!(registry.storage_effect::<Deriving<LENGTHS>>(1), None);

    let new_batch = || Batch::new(Actor::new(Principal::System), Origin::System, 0);
    let delete = AlphaOp::DeleteWidget(DeleteWidget {
        id: WidgetId::from_allocated(std::num::NonZeroU64::MIN),
    });
    let mut shrinking = new_batch();
    shrinking.push::<Alpha>(delete.clone());
    let effect = |batch: &Batch| {
        registry
            .batch_storage_effect(DatabaseName::Global, batch)
            .expect("registered")
    };
    assert_eq!(effect(&shrinking), StorageEffect::DoesNotGrow);
    let mut mixed = new_batch();
    mixed
        .push::<Alpha>(delete)
        .push::<Beta>(BetaOp::AddNote(Note {
            text: "grows".to_owned(),
        }))
        .push::<Alpha>(AlphaOp::CreateWidget(CreateWidget {
            id: None,
            label: "grows".to_owned(),
        }));
    assert_eq!(effect(&mixed), StorageEffect::Grows);
    // What the writer would refuse is refused: an empty batch, an op of a
    // type the registry does not hold, an op of another kind of database.
    assert!(matches!(
        registry.batch_storage_effect(DatabaseName::Global, &new_batch()),
        Err(StoreError::EmptyBatch)
    ));
    let mut unregistered = new_batch();
    unregistered.push::<Deriving<LENGTHS>>("a note".to_owned());
    assert!(matches!(
        registry.batch_storage_effect(DatabaseName::Global, &unregistered),
        Err(StoreError::OpNotRegistered { family, variant: 1 }) if family == FamilyId::TEST_BETA
    ));
    assert!(matches!(
        registry.batch_storage_effect(DatabaseName::Queue, &mixed),
        Err(StoreError::WrongDatabase { family, variant: "DeleteWidget", database: DatabaseName::Queue })
            if family == FamilyId::TEST_ALPHA
    ));
}

#[test]
fn a_storage_effect_differing_from_the_committed_list_fails_naming_the_variant() {
    let registry = test_families_registry();
    let regrown = edited_ids("DeleteWidget", |line| {
        Some(line.replace("does-not-grow", "grows"))
    });
    let problems = registry.check_id_list(&regrown);
    assert_eq!(
        problems,
        vec![GoldenProblem::StorageEffectChanged {
            family: FamilyId::TEST_ALPHA,
            name: "DeleteWidget",
            committed: StorageEffect::Grows,
            registered: StorageEffect::DoesNotGrow,
        }],
        "{}",
        listed(&problems)
    );
    let message = problems[0].to_string();
    assert!(
        message.contains("DeleteWidget") && message.contains("test-alpha"),
        "{message}"
    );
    // A line without its effect, or with an effect that does not exist,
    // is malformed.
    let edits: [fn(&str) -> String; 2] = [
        |line| line.replace(" does-not-grow", ""),
        |line| line.replace("does-not-grow", "shrinks"),
    ];
    for edit in edits {
        let committed = edited_ids("DeleteWidget", |line| Some(edit(line)));
        let line = committed
            .lines()
            .position(|line| line.contains("DeleteWidget"))
            .expect("the edited line")
            + 1;
        assert!(
            registry
                .check_id_list(&committed)
                .contains(&GoldenProblem::MalformedLine { line }),
            "{committed}"
        );
    }
    for effect in [StorageEffect::Grows, StorageEffect::DoesNotGrow] {
        assert_eq!(StorageEffect::from_text(effect.as_str()), Some(effect));
    }
}

#[test]
fn malformed_derived_tables_are_refused() {
    let refused = |error: RegistryError| match error {
        RegistryError::DerivedTable { family, table, .. } => (family, table),
        other => panic!("not a derived-table refusal: {other}"),
    };
    assert_eq!(
        refused(build_error(
            Registry::builder().family::<Deriving<DERIVED_NOT_AN_IDENTIFIER>>()
        )),
        (FamilyId::TEST_BETA, "Beta_Lengths")
    );
    for error in [
        build_error(Registry::builder().family::<Deriving<DERIVED_WITHOUT_BUILDER>>()),
        build_error(Registry::builder().family::<Deriving<DERIVED_BUILDER_VERSION_0>>()),
    ] {
        assert_eq!(refused(error), (FamilyId::TEST_BETA, NOTE_LENGTHS));
    }
    assert!(matches!(
        build_error(Registry::builder().family::<Deriving<DERIVED_RESERVED>>()),
        RegistryError::ReservedTable {
            table: "store_lengths",
            ..
        }
    ));
    assert!(matches!(
        build_error(Registry::builder().family::<Deriving<DERIVED_NAMED_LIKE_AN_OP_LOGGED_TABLE>>()),
        RegistryError::TableOwnedTwice { table, first, second, .. }
            if table == NOTES && first == FamilyId::TEST_BETA && second == FamilyId::TEST_BETA
    ));
    assert_eq!(
        build_error(
            Registry::builder().family::<Deriving<VARIANT_CHANGING_AN_UNREGISTERED_TABLE>>()
        ),
        RegistryError::VariantDerivedTable {
            family: FamilyId::TEST_BETA,
            variant: "AddNote",
            table: NOTE_ECHOES,
        }
    );
}
