//! What `tabellarius admin shadow` prints.

use std::collections::BTreeMap;
use std::fmt::{self, Display, Formatter};

use tabellarius_admin::{LabelingLinkMade, ShadowEnd, ShadowFound, ShadowSample, ShadowStatus};
use tabellarius_spam::shadow::{Condition, Count, Counted, Shown, Waits, WeekLabels};
use tabellarius_types::limits::{
    SHADOW_PROOF_DAYS, SHADOW_PROOF_LABELS, SHADOW_PROOF_MISSED_PER_WEEK, SHADOW_PROOF_SPAM,
};
use tabellarius_types::utc::Utc;

use crate::admin_client::OneLine;

/// How the mode stands, then what those that ended found.
pub(crate) struct Status<'a>(pub(crate) &'a ShadowStatus);

impl Display for Status<'_> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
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
                writeln!(
                    formatter,
                    "    What the filter decided is not told here: `tabellarius admin shadow report` \
                     tells it of each week that is over and labelled."
                )?;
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

impl Display for Ended<'_> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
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

fn write_found(formatter: &mut Formatter<'_>, found: &ShadowFound) -> fmt::Result {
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
    let kept: u64 = found.sample.iter().map(|week| week.messages).sum();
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

/// The link that opens the sample, on a line of its own, as is the command that
/// leads to it.
pub(crate) struct Link<'a>(pub(crate) &'a LabelingLinkMade);

impl Display for Link<'_> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        for warning in &self.0.warnings {
            writeln!(formatter, "warning: {}", OneLine(warning))?;
        }
        if let Some(tunnel) = &self.0.tunnel {
            let (here, port) = (tunnel.local_port, tunnel.port);
            let host = OneLine(&tunnel.mail_host);
            writeln!(
                formatter,
                "To open it on another computer, run this there first, and leave it running:"
            )?;
            writeln!(
                formatter,
                "ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -L 127.0.0.1:{here}:127.0.0.1:{port} \
                 <user>@{host}"
            )?;
        }
        let until = Utc(self.0.expires_at_unix_ms);
        writeln!(
            formatter,
            "Link to label the sample, shown this once, which works once until {until}:"
        )?;
        let tunnel = self.0.tunnel.as_ref();
        let Some(tunnel) = tunnel.filter(|tunnel| tunnel.url != self.0.url) else {
            return writeln!(formatter, "{}", self.0.url.expose());
        };
        writeln!(formatter, "{}", tunnel.url.expose())?;
        writeln!(
            formatter,
            "Never open that one in a browser of this host, where anybody may have port {}. \
             There it is:",
            tunnel.local_port
        )?;
        writeln!(formatter, "{}", self.0.url.expose())
    }
}

/// What the labels say of the filter: those of the mode that is on, or else those
/// of the last one that ended.
pub(crate) struct Findings<'a>(pub(crate) &'a ShadowStatus);

impl Display for Findings<'_> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let found = match (&self.0.sample, self.0.ended.first()) {
            (ShadowSample::There { found, .. }, _) => found.as_ref(),
            (ShadowSample::Unreadable, _) => {
                return writeln!(formatter, "there is a sample, which cannot be read");
            }
            (ShadowSample::None, None) => {
                return writeln!(formatter, "there is no sample, and no Shadow mode ended");
            }
            (ShadowSample::None, Some(ended)) => {
                let at = Utc(ended.ended_at_unix_ms);
                writeln!(formatter, "This is of the Shadow mode that ended on {at}.")?;
                match &ended.found {
                    Some(found) => found,
                    None => {
                        return writeln!(formatter, "This version cannot read its report.");
                    }
                }
            }
        };
        if found.is_lost {
            return writeln!(formatter, "Nothing is known: the sample could not be read.");
        }
        write_proof(formatter, found)?;
        let weeks = found.weeks.iter().map(|week| (week.week_unix_ms, Ok(week)));
        let withheld = found.withheld.iter();
        let withheld = withheld.map(|week| (week.week_unix_ms, Err(week.waits)));
        let weeks: BTreeMap<i64, Result<&WeekLabels, Waits>> = weeks.chain(withheld).collect();
        for (at, week) in weeks {
            write_title(formatter, found, at)?;
            match week {
                Ok(week) => write_week(formatter, found, week)?,
                Err(waits) => writeln!(formatter, "    {}", why(waits))?,
            }
        }
        writeln!(formatter)?;
        let sum = |of: fn(&WeekLabels) -> u64| found.weeks.iter().map(of).sum::<u64>();
        writeln!(
            formatter,
            "This is about mail the live server let in. What it refused during SMTP is not here."
        )?;
        writeln!(
            formatter,
            "{} given from the list, by sender, subject and first words.",
            Counting(sum(|week| week.from_list), "label was", "labels were")
        )?;
        writeln!(
            formatter,
            "{} changed after the filter's decision was seen.",
            Counting(sum(|week| week.revised), "label was", "labels were")
        )
    }
}

/// A number with what it counts.
struct Counting(u64, &'static str, &'static str);

impl Display for Counting {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let Self(count, one, more) = *self;
        write!(formatter, "{count} {}", if count == 1 { one } else { more })
    }
}

/// A number with its verb, or `none was`.
struct SomeWere(u64);

impl Display for SomeWere {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self.0 {
            0 => formatter.write_str("none was"),
            count => Counting(count, "was", "were").fmt(formatter),
        }
    }
}

const fn shown(shown: Shown) -> &'static str {
    match shown {
        Shown::Shown => "shown",
        Shown::NotYet => "not shown yet",
        Shown::NotMet => "not met",
    }
}

fn write_proof(formatter: &mut Formatter<'_>, found: &ShadowFound) -> fmt::Result {
    writeln!(
        formatter,
        "That the filter may be depended on: {}",
        shown(found.proof.shown)
    )?;
    for (condition, stands) in &found.proof.conditions {
        write!(formatter, "    {:<15}", shown(*stands))?;
        match condition {
            Condition::Days => writeln!(formatter, "copies came for {SHADOW_PROOF_DAYS} days"),
            Condition::Labels => writeln!(
                formatter,
                "{} of {SHADOW_PROOF_LABELS} labels are there",
                found.labeled
            ),
            Condition::Spam => writeln!(
                formatter,
                "{} of {SHADOW_PROOF_SPAM} labels say spam",
                found.labeled_spam
            ),
            Condition::Missed => writeln!(
                formatter,
                "at most {SHADOW_PROOF_MISSED_PER_WEEK} spam message was missed in every week that is over"
            ),
            Condition::CaughtLabeled => {
                writeln!(
                    formatter,
                    "every message that was caught in these weeks is labelled"
                )
            }
            Condition::KnownCorrespondents => writeln!(
                formatter,
                "no message that was caught in them is from a Known correspondent and wanted"
            ),
        }?;
    }
    let known = found
        .counts
        .iter()
        .any(|count| count.what == Counted::KnownCorrespondent.name());
    if !known {
        writeln!(
            formatter,
            "No message came from a Known correspondent: no account knows anybody before mail \
             and contacts are imported. That none was caught proves nothing."
        )?;
    }
    Ok(())
}

/// The counts of `what` in the week that began `at`.
fn of_week(found: &ShadowFound, at: i64, what: Counted) -> impl Iterator<Item = &Count> {
    let counts = found.counts.iter();
    counts.filter(move |count| count.week_unix_ms == at && count.what == what.name())
}

fn write_title(formatter: &mut Formatter<'_>, found: &ShadowFound, at: i64) -> fmt::Result {
    let copies = of_week(found, at, Counted::Message);
    let copies: u64 = copies.map(|count| count.count).sum();
    let kept = found.sample.iter().filter(|week| week.week_unix_ms == at);
    let kept: u64 = kept.map(|week| week.messages).sum();
    let day = Utc(at).to_string();
    let day = day.split(' ').next().unwrap_or_default();
    writeln!(formatter)?;
    writeln!(
        formatter,
        "The week of {day}: {}, {kept} in the sample",
        Counting(copies, "copy", "copies")
    )?;
    let missed: Vec<_> = of_week(found, at, Counted::Missed).collect();
    if missed.is_empty() {
        return Ok(());
    }
    let causes = missed
        .iter()
        .map(|count| format!("{} {}", OneLine(&count.name.replace('-', " ")), count.count));
    writeln!(
        formatter,
        "    {} in none of these numbers: {}",
        Counting(
            missed.iter().map(|count| count.count).sum(),
            "more copy is",
            "more copies are"
        ),
        causes.collect::<Vec<_>>().join(", ")
    )
}

/// What is said of a week that waits.
const fn why(waits: Waits) -> &'static str {
    match waits {
        Waits::UnderWay => {
            "This week is not over: copies still come for it. Its numbers come soon after its end."
        }
        Waits::Queue => {
            "Messages of this week are in the queue without a label. The numbers of the week come \
             once each has one: they would tell what the filter decided."
        }
    }
}

fn write_week(
    formatter: &mut Formatter<'_>,
    found: &ShadowFound,
    week: &WeekLabels,
) -> fmt::Result {
    writeln!(formatter, "    {}", Missed(week))?;
    if week.undecided > 0 {
        writeln!(
            formatter,
            "    {} opened and not labelled, and counted as spam.",
            Counting(week.undecided, "was", "were")
        )?;
    }
    if week.caught == 0 {
        writeln!(formatter, "    None was caught.")?;
    } else {
        writeln!(
            formatter,
            "    {} of {} that were caught are labelled. {} wanted, {} of them from a Known correspondent.",
            week.caught_labeled,
            week.caught,
            Capital(SomeWere(week.false_positives)),
            week.known_false_positives
        )?;
    }
    if week.not_drawn > 0 {
        writeln!(
            formatter,
            "    Nothing is said of {}, too large for the sample or not written to it: what would \
             have reached the Inbox counts as spam that may have been missed.",
            Counting(week.not_drawn, "copy", "copies")
        )?;
    }
    let mut layers = BTreeMap::<&str, (u64, Vec<(&str, u64)>)>::new();
    for count in of_week(found, week.week_unix_ms, Counted::Evaluated) {
        layers.entry(&count.name).or_default().0 += count.count;
    }
    for count in of_week(found, week.week_unix_ms, Counted::NotEvaluated) {
        let (layer, cause) = count.name.split_once(' ').unwrap_or((&count.name, ""));
        let (all, causes) = layers.entry(layer).or_default();
        *all += count.count;
        causes.push((cause, count.count));
    }
    for (layer, (all, causes)) in layers {
        if causes.is_empty() {
            continue;
        }
        let missing: u64 = causes.iter().map(|(_, count)| count).sum();
        let causes = causes
            .iter()
            .map(|(cause, count)| format!("{} {count}", OneLine(cause)));
        writeln!(
            formatter,
            "    The layer {} was not evaluated {missing} of {all} times: {}",
            OneLine(layer),
            causes.collect::<Vec<_>>().join(", ")
        )?;
    }
    Ok(())
}

/// What begins a sentence.
struct Capital<T>(T);

impl<T: Display> Display for Capital<T> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let text = self.0.to_string();
        let mut letters = text.chars();
        if let Some(first) = letters.next() {
            write!(formatter, "{}{}", first.to_uppercase(), letters.as_str())?;
        }
        Ok(())
    }
}

/// The spam of a week that the filter let through: what is known, and what may be.
struct Missed<'a>(&'a WeekLabels);

impl Display for Missed<'_> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let WeekLabels {
            inbox,
            inbox_labeled: labeled,
            missed,
            missed_at_most: most,
            to_label,
            ..
        } = *self.0;
        if inbox == 0 {
            return formatter.write_str("None would have reached the Inbox.");
        }
        if labeled == inbox {
            if inbox == 1 {
                formatter.write_str("The one message that would have reached the Inbox is")?;
            } else {
                write!(
                    formatter,
                    "All {inbox} messages that would have reached the Inbox are"
                )?;
            }
            return write!(formatter, " labelled. {} spam.", Capital(SomeWere(missed)));
        }
        write!(
            formatter,
            "{labeled} of {inbox} are labelled, and {} spam. Up to {most} may have been missed \
             (95 percent confidence).",
            SomeWere(missed)
        )?;
        let allowed = SHADOW_PROOF_MISSED_PER_WEEK;
        match to_label {
            _ if missed > allowed => Ok(()),
            Some(0) => write!(formatter, " That shows that it is {allowed} at most."),
            Some(more) => write!(
                formatter,
                " Label {more} more to show that it is {allowed} at most."
            ),
            None => write!(
                formatter,
                " What the sample has is not enough to show that it is {allowed} at most."
            ),
        }
    }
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
