//! What `tabellarius admin shadow` prints.

use std::collections::BTreeMap;
use std::fmt;

use tabellarius_admin::{ShadowEnd, ShadowFound, ShadowSample, ShadowStatus};
use tabellarius_spam::shadow::Counted;
use tabellarius_types::utc::Utc;

use crate::admin_client::OneLine;

/// How the mode stands, then what those that ended found.
pub(crate) struct Status<'a>(pub(crate) &'a ShadowStatus);

impl fmt::Display for Status<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status = self.0;
        match status.source {
            Some(source) => writeln!(formatter, "Shadow mode is on, for the copies of {source}")?,
            None => writeln!(formatter, "Shadow mode is off")?,
        }
        for problem in &status.problems {
            writeln!(formatter, "problem: {}", OneLine(problem))?;
        }
        match &status.sample {
            ShadowSample::None => writeln!(formatter, "there is no sample")?,
            ShadowSample::Unreadable => {
                writeln!(
                    formatter,
                    "there is a sample, which cannot be read: \
                     `tabellarius admin shadow end --lost` destroys it"
                )?;
            }
            ShadowSample::There {
                ends_at_unix_ms,
                found,
            } => {
                match ends_at_unix_ms {
                    Some(at) => writeln!(
                        formatter,
                        "there is a sample, destroyed on {} with its labels",
                        Utc(*at)
                    )?,
                    None => writeln!(formatter, "there is a sample, and it is empty")?,
                }
                write_found(formatter, found)?;
            }
        }
        for ended in &status.ended {
            let at = Utc(ended.ended_at_unix_ms);
            writeln!(formatter, "a Shadow mode ended on {at}")?;
            match &ended.found {
                Some(found) => write_found(formatter, found)?,
                None => writeln!(formatter, "    this version cannot read its report")?,
            }
        }
        Ok(())
    }
}

/// What the end of the mode did.
pub(crate) struct Ended<'a>(pub(crate) &'a ShadowEnd);

impl fmt::Display for Ended<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            formatter,
            "Shadow mode is off and its sample is destroyed, with its labels"
        )?;
        if self.0.files_left {
            writeln!(
                formatter,
                "files of it are left, which no key opens: the next start removes them"
            )?;
        }
        write_found(formatter, &self.0.found)
    }
}

fn write_found(formatter: &mut fmt::Formatter<'_>, found: &ShadowFound) -> fmt::Result {
    if found.is_lost {
        return writeln!(
            formatter,
            "    nothing is known: the sample could not be read"
        );
    }
    if let (Some(first), Some(last)) = (found.first_at_unix_ms, found.last_at_unix_ms) {
        writeln!(
            formatter,
            "    copies         from {} to {}",
            Utc(first),
            Utc(last)
        )?;
    }
    let kept: u64 = found.sample.iter().map(|alike| alike.count).sum();
    let labeled = found.labeled;
    writeln!(
        formatter,
        "    in the sample  {kept}, of which {labeled} labeled"
    )?;
    let mut all = BTreeMap::<(usize, &str, &str), u64>::new();
    for count in &found.counts {
        // In the order they are declared in, and what a later build counts last.
        let place = Counted::ALL
            .iter()
            .position(|what| what.name() == count.what)
            .unwrap_or(Counted::ALL.len());
        *all.entry((place, &count.what, &count.name)).or_default() += count.count;
    }
    for ((_, what, name), count) in all {
        let (what, name) = (OneLine(what), OneLine(name));
        let counted = format!("{what} {name}");
        writeln!(formatter, "    {count:>12}   {}", counted.trim_end())?;
    }
    Ok(())
}

/// What is asked before the end.
pub(crate) fn question(status: &ShadowStatus) -> String {
    let labeled = match &status.sample {
        ShadowSample::There { found, .. } => found.labeled.to_string(),
        ShadowSample::None => "no".to_owned(),
        ShadowSample::Unreadable => "an unknown number of".to_owned(),
    };
    format!(
        "This destroys the sample of Shadow mode with {labeled} labels, and nothing brings it back. \
         Its report is kept. Type `yes` to go on"
    )
}

#[cfg(test)]
#[path = "shadow_tests.rs"]
mod tests;
