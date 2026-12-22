use std::collections::{HashMap, HashSet};

use chrono::{
    DateTime, Datelike as _, Duration, FixedOffset, NaiveDate, NaiveDateTime, NaiveTime,
    Timelike as _, Utc,
};
use serde::{Deserialize, Serialize};

use crate::hg::enrich::user_display_name;
use crate::models::{PWLocation, PWSlot, User};

/// Spreadsheet header columns in the order the sheet expects.
pub const COLUMNS: [&str; 6] = [
    "local",
    "data",
    "inicio",
    "fim",
    "publicador1",
    "publicador2",
];
/// Date layout used in spreadsheet cells and messages.
const DATE_LAYOUT_BR: &str = "%d/%m/%Y";

/// One schedule line parsed from the spreadsheet.
#[derive(Debug, Clone)]
pub struct Row {
    /// 1-based source line used in problem reports.
    pub line: i64,
    /// Location name as written in the sheet.
    pub location: String,
    /// Date of the shift.
    pub date: NaiveDate,
    /// Start time normalized to `HH:MM`.
    pub start: String,
    /// End time normalized to `HH:MM`.
    pub end: String,
    /// First publisher name, possibly empty.
    pub publisher1: String,
    /// Second publisher name, possibly empty.
    pub publisher2: String,
}

/// One slot to create, in the API's JSON shape.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    /// 1-based source line, or 0 for generated entries.
    pub line: i64,
    /// Hourglass location id.
    #[serde(rename = "LocationID")]
    pub location_id: i64,
    /// Location display name.
    #[serde(rename = "LocationName")]
    pub location_name: String,
    /// Slot start instant in UTC.
    #[serde(rename = "Datetime", with = "crate::time_util::go_time")]
    pub datetime: DateTime<Utc>,
    /// Slot length in fractional hours.
    #[serde(rename = "DurationHours")]
    pub duration_hours: f64,
    /// Publisher user id, or 0 when unassigned.
    #[serde(rename = "PublisherID")]
    pub publisher_id: i64,
    /// Publisher display name, empty when unassigned.
    #[serde(rename = "PublisherName")]
    pub publisher_name: String,
}

/// A blocking validation or schedule issue.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Problem {
    /// Source line, or 0 when the issue is not tied to a row.
    #[serde(rename = "Line")]
    pub line: i64,
    /// Human-readable description of the issue.
    #[serde(rename = "Message")]
    pub message: String,
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.line == 0 {
            f.write_str(&self.message)
        } else {
            write!(f, "line {}: {}", self.line, self.message)
        }
    }
}

/// Result of building or copying a schedule: entries to create and blockers.
#[derive(Debug, Clone, Default)]
pub struct Plan {
    /// Slots proposed for creation.
    pub entries: Vec<Entry>,
    /// Blocking problems found while building the plan.
    pub problems: Vec<Problem>,
}

impl Plan {
    /// True when the plan has entries and no blocking problems.
    #[must_use]
    pub const fn ok(&self) -> bool {
        self.problems.is_empty() && !self.entries.is_empty()
    }
}

/// One row of the exported schedule spreadsheet.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ExportRow {
    /// Location name.
    #[serde(rename = "Location")]
    pub location: String,
    /// Date formatted as `dd/mm/yyyy`.
    #[serde(rename = "Date")]
    pub date: String,
    /// Start time formatted as `HH:MM`.
    #[serde(rename = "Start")]
    pub start: String,
    /// End time formatted as `HH:MM`.
    #[serde(rename = "End")]
    pub end: String,
    /// First publisher name, or empty.
    #[serde(rename = "Publisher1")]
    pub publisher1: String,
    /// Second publisher name, or empty.
    #[serde(rename = "Publisher2")]
    pub publisher2: String,
}

/// Difference between desired entries and live slots for one month.
#[derive(Debug, Clone, Default)]
pub struct MonthDiff {
    /// Entries that must be created.
    pub create: Vec<Entry>,
    /// Live slots that must be removed.
    pub delete: Vec<PWSlot>,
}

impl MonthDiff {
    /// True when no creation or deletion is needed.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.create.is_empty() && self.delete.is_empty()
    }
}

/// Parses the spreadsheet, validating structure and formats.
pub fn parse(source: &str) -> std::result::Result<Vec<Row>, String> {
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(source.as_bytes());
    // An in-memory `&str` reader with flexible records cannot fail, so any
    // iterator error is unreachable and skipped rather than surfaced.
    let records: Vec<Vec<String>> = reader
        .records()
        .flatten()
        .map(|record| record.iter().map(ToString::to_string).collect())
        .collect();
    if records.is_empty() {
        return Err("empty spreadsheet".into());
    }
    check_header(&records[0])?;
    let mut rows = Vec::new();
    let mut problems = Vec::new();
    for (index, record) in records[1..].iter().enumerate() {
        let line = i64::try_from(index + 2).unwrap_or(i64::MAX);
        if blank(record) {
            continue;
        }
        match parse_row(line, record) {
            Ok(row) => rows.push(row),
            Err(err) => problems.push(format!("line {line}: {err}")),
        }
    }
    if !problems.is_empty() {
        return Err(problems.join("\n"));
    }
    if rows.is_empty() {
        return Err("spreadsheet has no schedule rows".into());
    }
    Ok(rows)
}

/// Validates the header row, tolerating a UTF-8 BOM and surrounding spaces.
fn check_header(record: &[String]) -> std::result::Result<(), String> {
    if record.len() < COLUMNS.len() {
        return Err(format!("header must be: {}", COLUMNS.join(",")));
    }
    for (index, column) in COLUMNS.iter().enumerate() {
        let got = record[index]
            .trim_start_matches('\u{feff}')
            .trim()
            .to_lowercase();
        if got != *column {
            return Err(format!(
                "column {} must be {column:?}, found {:?}",
                index + 1,
                record[index]
            ));
        }
    }
    Ok(())
}

/// Parses one data row, padding missing trailing columns.
fn parse_row(line: i64, record: &[String]) -> std::result::Result<Row, String> {
    let mut padded: Vec<String> = record.to_vec();
    while padded.len() < COLUMNS.len() {
        padded.push(String::new());
    }
    let values: Vec<String> = padded
        .iter()
        .take(COLUMNS.len())
        .map(|value| value.trim().to_string())
        .collect();
    for (index, name) in COLUMNS.iter().take(4).enumerate() {
        if values[index].is_empty() {
            return Err(format!("field {name:?} is empty"));
        }
    }
    let date = parse_date(&values[1])?;
    let start = parse_clock(&values[2]).map_err(|err| format!("start: {err}"))?;
    let end = parse_clock(&values[3]).map_err(|err| format!("end: {err}"))?;
    if end <= start {
        return Err("end must be after start".into());
    }
    Ok(Row {
        line,
        location: values[0].clone(),
        date,
        start: start.format("%H:%M").to_string(),
        end: end.format("%H:%M").to_string(),
        publisher1: values[4].clone(),
        publisher2: values[5].clone(),
    })
}

/// Accepts either `dd/mm/yyyy` or ISO `yyyy-mm-dd` dates.
fn parse_date(value: &str) -> std::result::Result<NaiveDate, String> {
    for format in [DATE_LAYOUT_BR, "%Y-%m-%d"] {
        if let Ok(parsed) = NaiveDate::parse_from_str(value, format) {
            return Ok(parsed);
        }
    }
    Err(format!("invalid date {value:?}, use dd/mm/yyyy"))
}

/// Accepts `HH:MM`, `HH:MM:SS` and `8h30` clock forms.
fn parse_clock(value: &str) -> std::result::Result<NaiveTime, String> {
    if let Ok(parsed) = NaiveTime::parse_from_str(value, "%H:%M") {
        return Ok(parsed);
    }
    if let Ok(parsed) = NaiveTime::parse_from_str(value, "%H:%M:%S") {
        return Ok(parsed);
    }
    if let Some((hours, minutes)) = value.split_once('h')
        && let (Ok(hours), Ok(minutes)) = (hours.parse::<u32>(), minutes.parse::<u32>())
        && let Some(parsed) = NaiveTime::from_hms_opt(hours, minutes, 0)
    {
        return Ok(parsed);
    }
    Err(format!("invalid time {value:?}, use hh:mm"))
}

/// True when every field in the record is whitespace.
fn blank(record: &[String]) -> bool {
    record.iter().all(|value| value.trim().is_empty())
}

/// Formats a date as ISO `yyyy-mm-dd`.
fn date_only(date: NaiveDate) -> String {
    date.format("%Y-%m-%d").to_string()
}

/// Formats a date as Brazilian `dd/mm/yyyy`.
fn date_br(date: NaiveDate) -> String {
    date.format(DATE_LAYOUT_BR).to_string()
}

/// Parses `HH:MM` into a time, defaulting to midnight on failure.
fn clock_time(value: &str) -> NaiveTime {
    NaiveTime::parse_from_str(value, "%H:%M").unwrap_or(NaiveTime::MIN)
}

/// Identifies a slot by location and instant, independent of publisher.
fn slot_key(location_id: i64, datetime: &str) -> String {
    format!("{location_id}|{datetime}")
}

/// Converts a slot's clock range into fractional hours.
#[expect(
    clippy::float_arithmetic,
    reason = "slot duration in hours is a fractional value"
)]
fn clock_hours(start: NaiveTime, end: NaiveTime) -> f64 {
    let seconds = i32::try_from((end - start).num_seconds()).unwrap_or(0);
    f64::from(seconds) / 3600.0
}

/// Describes the row's publishers for conflict messages.
fn row_publishers(row: &Row) -> String {
    let names: Vec<&str> = [row.publisher1.as_str(), row.publisher2.as_str()]
        .into_iter()
        .filter(|name| !name.is_empty())
        .collect();
    if names.is_empty() {
        "no publisher".into()
    } else {
        names.join(", ")
    }
}

/// Compares trimmed names case-insensitively.
fn eq_ignore_case(left: &str, right: &str) -> bool {
    left.trim().to_lowercase() == right.trim().to_lowercase()
}

/// Joins a user's first and last names.
fn full_name(user: &User) -> String {
    format!("{} {}", user.firstname.trim(), user.lastname.trim())
}

/// Returns the display name, falling back to the full name when blank.
fn publisher_name(user: &User) -> String {
    let name = user_display_name(user);
    let trimmed = name.trim();
    if trimmed.is_empty() {
        full_name(user)
    } else {
        trimmed.to_string()
    }
}

/// Resolves a row's location name, rejecting missing, disabled or ambiguous matches.
fn resolve_location(
    row: &Row,
    locations: &[PWLocation],
) -> std::result::Result<PWLocation, Problem> {
    let matches: Vec<&PWLocation> = locations
        .iter()
        .filter(|location| eq_ignore_case(&location.name, &row.location))
        .collect();
    match matches.len() {
        0 => Err(Problem {
            line: row.line,
            message: format!("location {:?} not found in Hourglass", row.location),
        }),
        1 => {
            if matches[0].disabled {
                Err(Problem {
                    line: row.line,
                    message: format!("location {:?} is disabled", row.location),
                })
            } else {
                Ok(matches[0].clone())
            }
        }
        count => Err(Problem {
            line: row.line,
            message: format!("location {:?} is ambiguous: {count} records", row.location),
        }),
    }
}

/// Resolves a publisher by display or full name, rejecting unknown or ambiguous matches.
fn resolve_publisher(line: i64, name: &str, users: &[User]) -> std::result::Result<User, Problem> {
    let matches: Vec<&User> = users
        .iter()
        .filter(|user| {
            eq_ignore_case(&publisher_name(user), name) || eq_ignore_case(&full_name(user), name)
        })
        .collect();
    match matches.len() {
        0 => Err(Problem {
            line,
            message: format!("publisher {name:?} not found"),
        }),
        1 => Ok(matches[0].clone()),
        count => Err(Problem {
            line,
            message: format!("publisher {name:?} is ambiguous: {count} records"),
        }),
    }
}

/// One resolved row span positioned on the day it covers.
struct RowSpan<'row> {
    /// Source row that produced the span.
    row: &'row Row,
    /// Location the row resolves to.
    location: PWLocation,
    /// Parsed start time.
    start: NaiveTime,
    /// Parsed end time.
    end: NaiveTime,
}

/// Reports overlapping shifts on the same location and day.
fn overlap_problems(rows: &[Row], locations: &[PWLocation]) -> Vec<Problem> {
    let mut problems = Vec::new();
    for spans in collect_spans(rows, locations) {
        problems.extend(span_conflicts(&spans));
    }
    problems.sort_by_key(|problem| problem.line);
    problems
}

/// Groups resolved row spans by location and day, preserving first-seen order.
fn collect_spans<'row>(
    rows: &'row [Row],
    locations: &'row [PWLocation],
) -> Vec<Vec<RowSpan<'row>>> {
    let mut groups: HashMap<(i64, String), Vec<RowSpan<'row>>> = HashMap::new();
    let mut order: Vec<(i64, String)> = Vec::new();
    for row in rows {
        let Some(span) = row_span(row, locations) else {
            continue;
        };
        let key = (span.location.id, date_only(row.date));
        if !groups.contains_key(&key) {
            order.push(key.clone());
        }
        groups.entry(key).or_default().push(span);
    }
    order
        .into_iter()
        .filter_map(|key| groups.remove(&key))
        .collect()
}

/// Resolves one row into a span, dropping rows with unresolved locations.
fn row_span<'row>(row: &'row Row, locations: &[PWLocation]) -> Option<RowSpan<'row>> {
    let location = resolve_location(row, locations).ok()?;
    Some(RowSpan {
        row,
        location,
        start: clock_time(&row.start),
        end: clock_time(&row.end),
    })
}

/// Returns every overlapping pair inside one location/day group.
fn span_conflicts(spans: &[RowSpan<'_>]) -> Vec<Problem> {
    let mut problems = Vec::new();
    for (index, earlier) in spans.iter().enumerate() {
        for later in &spans[index + 1..] {
            if earlier.start < later.end && later.start < earlier.end {
                problems.push(conflict_problem(earlier, later));
            }
        }
    }
    problems
}

/// Builds the problem message for a conflicting pair of spans.
fn conflict_problem(earlier: &RowSpan<'_>, later: &RowSpan<'_>) -> Problem {
    Problem {
        line: later.row.line,
        message: format!(
            "time conflict at {} on {}: {}-{} ({}) overlaps {}-{} ({}, line {})",
            later.location.name,
            date_br(later.row.date),
            later.row.start,
            later.row.end,
            row_publishers(later.row),
            earlier.row.start,
            earlier.row.end,
            row_publishers(earlier.row),
            earlier.row.line
        ),
    }
}

/// Resolves names against Hourglass and reports every blocking problem.
#[must_use]
pub fn build(rows: &[Row], locations: &[PWLocation], users: &[User], existing: &[PWSlot]) -> Plan {
    let mut plan = Plan {
        entries: Vec::new(),
        problems: overlap_problems(rows, locations),
    };
    let mut taken: HashSet<String> = HashSet::new();
    for slot in existing {
        taken.insert(slot_key(slot.location_id, &slot.datetime));
    }
    let mut seen: HashMap<String, i64> = HashMap::new();
    let mut busy: HashMap<String, i64> = HashMap::new();
    for row in rows {
        add_row(
            &mut plan, row, locations, users, &taken, &mut seen, &mut busy,
        );
    }
    plan.entries.sort_by(|left, right| {
        left.datetime
            .cmp(&right.datetime)
            .then_with(|| left.location_name.cmp(&right.location_name))
    });
    plan
}

/// Adds one spreadsheet row's publishers to the plan, or records why it failed.
fn add_row(
    plan: &mut Plan,
    row: &Row,
    locations: &[PWLocation],
    users: &[User],
    taken: &HashSet<String>,
    seen: &mut HashMap<String, i64>,
    busy: &mut HashMap<String, i64>,
) {
    let location = match resolve_location(row, locations) {
        Ok(location) => location,
        Err(problem) => {
            plan.problems.push(problem);
            return;
        }
    };
    let start = clock_time(&row.start);
    let end = clock_time(&row.end);
    let datetime = date_at(row.date, start);
    let duration = clock_hours(start, end);
    let mut assigned = false;
    for name in [&row.publisher1, &row.publisher2] {
        if name.is_empty() {
            continue;
        }
        assigned = true;
        add_publisher(
            plan,
            &PublisherSlot {
                row,
                location: &location,
                datetime,
                duration,
                name,
            },
            users,
            taken,
            seen,
            busy,
        );
    }
    if !assigned {
        plan.entries.push(Entry {
            line: row.line,
            location_id: location.id,
            location_name: location.name,
            datetime,
            duration_hours: duration,
            publisher_id: 0,
            publisher_name: String::new(),
        });
    }
}

/// One publisher assignment within a row, ready to be validated.
struct PublisherSlot<'data> {
    /// Source row being processed.
    row: &'data Row,
    /// Resolved location for the row.
    location: &'data PWLocation,
    /// Slot start instant.
    datetime: DateTime<Utc>,
    /// Slot length in fractional hours.
    duration: f64,
    /// Publisher name as written in the sheet.
    name: &'data str,
}

/// Validates and adds one publisher assignment to the plan.
fn add_publisher(
    plan: &mut Plan,
    slot: &PublisherSlot<'_>,
    users: &[User],
    taken: &HashSet<String>,
    seen: &mut HashMap<String, i64>,
    busy: &mut HashMap<String, i64>,
) {
    let row = slot.row;
    let location = slot.location;
    let publisher = match resolve_publisher(row.line, slot.name, users) {
        Ok(publisher) => publisher,
        Err(problem) => {
            plan.problems.push(problem);
            return;
        }
    };
    let entry_key = format!(
        "{}|{}|{}|{}",
        location.id,
        date_only(row.date),
        row.start,
        publisher.id
    );
    if let Some(problem) = claim_seen(seen, entry_key, row, location, &publisher) {
        plan.problems.push(problem);
        return;
    }
    if let Some(problem) = taken_problem(taken, location, slot.datetime, row) {
        plan.problems.push(problem);
    }
    let busy_key = format!("{}|{}|{}", publisher.id, date_only(row.date), row.start);
    if let Some(problem) = claim_busy(busy, busy_key, row, &publisher) {
        plan.problems.push(problem);
        return;
    }
    plan.entries.push(Entry {
        line: row.line,
        location_id: location.id,
        location_name: location.name.clone(),
        datetime: slot.datetime,
        duration_hours: slot.duration,
        publisher_id: publisher.id,
        publisher_name: publisher_name(&publisher),
    });
}

/// Records a duplicate publisher/date/start combination, if it was seen before.
fn claim_seen(
    seen: &mut HashMap<String, i64>,
    entry_key: String,
    row: &Row,
    location: &PWLocation,
    publisher: &User,
) -> Option<Problem> {
    if let Some(first) = seen.get(&entry_key) {
        return Some(Problem {
            line: row.line,
            message: format!(
                "duplicate: {} already has {} on {} {} (line {})",
                location.name,
                publisher_name(publisher),
                date_br(row.date),
                row.start,
                first
            ),
        });
    }
    seen.insert(entry_key, row.line);
    None
}

/// Reports when a slot already exists at the same location and instant.
fn taken_problem(
    taken: &HashSet<String>,
    location: &PWLocation,
    datetime: DateTime<Utc>,
    row: &Row,
) -> Option<Problem> {
    taken
        .contains(&slot_key(location.id, &rfc3339_seconds(datetime)))
        .then(|| Problem {
            line: row.line,
            message: format!(
                "a schedule already exists at {} for {} {}",
                location.name,
                date_br(row.date),
                row.start
            ),
        })
}

/// Records that a publisher is busy at an instant, rejecting a second booking.
fn claim_busy(
    busy: &mut HashMap<String, i64>,
    busy_key: String,
    row: &Row,
    publisher: &User,
) -> Option<Problem> {
    if let Some(first) = busy.get(&busy_key) {
        return Some(Problem {
            line: row.line,
            message: format!(
                "{} is already scheduled in the same time slot (line {})",
                publisher_name(publisher),
                first
            ),
        });
    }
    busy.insert(busy_key, row.line);
    None
}

/// Combines a date and clock time into a UTC instant.
const fn date_at(date: NaiveDate, time: NaiveTime) -> DateTime<Utc> {
    let naive = NaiveDateTime::new(date, time);
    DateTime::from_naive_utc_and_offset(naive, Utc)
}

/// Formats an instant as RFC 3339 with second precision and `Z`.
fn rfc3339_seconds(value: DateTime<Utc>) -> String {
    value.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// Formats an instant as RFC 3339, omitting the offset when it is UTC.
fn rfc3339_with_offset(value: DateTime<FixedOffset>) -> String {
    if value.offset().local_minus_utc() == 0 {
        value.format("%Y-%m-%dT%H:%M:%SZ").to_string()
    } else {
        value.format("%Y-%m-%dT%H:%M:%S%:z").to_string()
    }
}

/// Parses the numeric hour prefix of a duration string.
fn duration_hours(raw: &str) -> f64 {
    let trimmed = raw.trim();
    let mut end = 0;
    for (index, ch) in trimmed.char_indices() {
        if ch.is_ascii_digit() || ch == '.' || (index == 0 && (ch == '-' || ch == '+')) {
            end = index + ch.len_utf8();
        } else {
            break;
        }
    }
    if end == 0 {
        return 0.0;
    }
    trimmed[..end].parse::<f64>().unwrap_or(0.0)
}

/// Normalizes an RFC 3339 instant to UTC seconds, leaving invalid input alone.
fn normalize(datetime: &str) -> String {
    DateTime::parse_from_rfc3339(datetime).map_or_else(
        |_err| datetime.to_string(),
        |parsed| rfc3339_seconds(parsed.with_timezone(&Utc)),
    )
}

/// Returns a slot's assignee id, using 0 for unassigned slots.
fn assignee(slot: &PWSlot) -> i64 {
    slot.assignee_id.unwrap_or(0)
}

/// One recurring slot copied from the latest representative week.
#[derive(Clone)]
struct SlotTemplate {
    /// Hour of day in UTC.
    hour: u32,
    /// Minute of hour.
    minute: u32,
    /// Hourglass location id.
    location: i64,
    /// Duration string as returned by the API.
    duration: String,
    /// Publisher id, or 0 when unassigned.
    publisher: i64,
}

/// Bookkeeping for one-month expansion: deduplication and conflict checks.
struct EmitState {
    /// Slot keys already emitted in this run.
    seen: HashSet<String>,
    /// Publisher instants already assigned.
    busy: HashSet<String>,
    /// Slot keys that already exist live and must be skipped.
    taken: HashSet<String>,
}

impl EmitState {
    /// Emits one template on `date`, skipping duplicates and existing slots.
    fn emit(&mut self, plan: &mut Plan, date: NaiveDate, template: &SlotTemplate) {
        let time =
            NaiveTime::from_hms_opt(template.hour, template.minute, 0).unwrap_or(NaiveTime::MIN);
        let datetime = date_at(date, time);
        let when = rfc3339_seconds(datetime);
        let key = format!(
            "{}|{}",
            slot_key(template.location, &when),
            template.publisher
        );
        if !self.seen.insert(key.clone()) {
            return;
        }
        if template.publisher != 0 {
            let publisher_key = format!("{}|{}", template.publisher, when);
            if self.busy.contains(&publisher_key) {
                plan.problems.push(Problem {
                    line: 0,
                    message: format!(
                        "publisher {} would be at two locations at {}",
                        template.publisher,
                        datetime.format("%d/%m/%Y %H:%M")
                    ),
                });
                return;
            }
            self.busy.insert(publisher_key);
        }
        if self.taken.contains(&key) {
            return;
        }
        plan.entries.push(Entry {
            line: 0,
            location_id: template.location,
            location_name: String::new(),
            datetime,
            duration_hours: duration_hours(&template.duration),
            publisher_id: template.publisher,
            publisher_name: String::new(),
        });
    }
}

/// Repeats one representative week of the source month across the target month.
#[must_use]
pub fn copy_month(source: &[PWSlot], target: NaiveDate, existing: &[PWSlot]) -> Plan {
    let mut plan = Plan::default();
    let week = latest_week(source, &mut plan);
    let mut taken = HashSet::new();
    for slot in existing {
        taken.insert(format!(
            "{}|{}",
            slot_key(slot.location_id, &normalize(&slot.datetime)),
            assignee(slot)
        ));
    }
    let first = NaiveDate::from_ymd_opt(target.year(), target.month(), 1).unwrap_or(target);
    let days = days_in_month(first);
    let mut state = EmitState {
        seen: HashSet::new(),
        busy: HashSet::new(),
        taken,
    };
    for day in 0..days {
        let date = first + Duration::days(i64::from(day));
        let key = usize::try_from(date.weekday().num_days_from_monday()).unwrap_or(0);
        for template in &week[key] {
            state.emit(&mut plan, date, template);
        }
    }
    plan.entries.sort_by(|left, right| {
        left.datetime
            .cmp(&right.datetime)
            .then_with(|| left.location_id.cmp(&right.location_id))
    });
    plan
}

/// Picks the latest date per weekday and collects that week's slot templates.
fn latest_week(source: &[PWSlot], plan: &mut Plan) -> [Vec<SlotTemplate>; 7] {
    let mut latest: [Option<NaiveDate>; 7] = [None; 7];
    let mut week: [Vec<SlotTemplate>; 7] = std::array::from_fn(|_| Vec::new());
    for slot in source {
        let Ok(at) = DateTime::parse_from_rfc3339(&slot.datetime) else {
            plan.problems.push(Problem {
                line: 0,
                message: format!("invalid time in source: {:?}", slot.datetime),
            });
            continue;
        };
        let day = at.date_naive();
        let weekday = usize::try_from(at.weekday().num_days_from_monday()).unwrap_or(0);
        if latest[weekday].is_none_or(|current| day > current) {
            latest[weekday] = Some(day);
            week[weekday].clear();
        }
        if latest[weekday] != Some(day) {
            continue;
        }
        week[weekday].push(SlotTemplate {
            hour: at.time().hour(),
            minute: at.time().minute(),
            location: slot.location_id,
            duration: slot.duration.clone(),
            publisher: assignee(slot),
        });
    }
    week
}

/// Number of days in the month containing `first`.
fn days_in_month(first: NaiveDate) -> u32 {
    let next_month = first
        .checked_add_months(chrono::Months::new(1))
        .unwrap_or(first);
    (next_month - Duration::days(1)).day()
}

/// Slots sharing a location, start instant and duration, before row formatting.
struct SlotGroup {
    /// Hourglass location id.
    location: i64,
    /// Start instant with its original offset.
    at: DateTime<FixedOffset>,
    /// End instant derived from the duration.
    end: DateTime<FixedOffset>,
    /// Display names of assigned publishers, sorted before export.
    people: Vec<String>,
}

/// Maps user ids to display names.
fn user_names(users: &[User]) -> HashMap<i64, String> {
    users
        .iter()
        .map(|user| (user.id, publisher_name(user)))
        .collect()
}

/// Maps location ids to names.
fn location_names(locations: &[PWLocation]) -> HashMap<i64, String> {
    locations
        .iter()
        .map(|location| (location.id, location.name.clone()))
        .collect()
}

/// Builds spreadsheet rows from live slots, grouping publishers by location and hour.
#[must_use]
pub fn to_sheet(
    slots: &[PWSlot],
    locations: &[PWLocation],
    users: &[User],
) -> (Vec<ExportRow>, Vec<Problem>) {
    let names = user_names(users);
    let places = location_names(locations);
    let mut problems = Vec::new();
    let grouped = group_slots(slots, &names, &mut problems);
    let rows = grouped
        .into_iter()
        .map(|mut group| {
            group.people.sort();
            export_row(&group, &places)
        })
        .collect();
    (sort_rows(rows), problems)
}

/// Groups valid slots by location, start instant and duration.
fn group_slots(
    slots: &[PWSlot],
    names: &HashMap<i64, String>,
    problems: &mut Vec<Problem>,
) -> Vec<SlotGroup> {
    let mut grouped: Vec<SlotGroup> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for slot in slots {
        let Ok(at) = DateTime::parse_from_rfc3339(&slot.datetime) else {
            problems.push(Problem {
                line: 0,
                message: format!("invalid time: {:?}", slot.datetime),
            });
            continue;
        };
        let key = slot_group_key(slot, at);
        let position = match index.entry(key) {
            std::collections::hash_map::Entry::Occupied(entry) => *entry.get(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                let position = grouped.len();
                grouped.push(SlotGroup {
                    location: slot.location_id,
                    at,
                    end: group_end(at, &slot.duration),
                    people: Vec::new(),
                });
                entry.insert(position);
                position
            }
        };
        if let Some(assignee) = slot.assignee_id {
            grouped[position]
                .people
                .push(names.get(&assignee).cloned().unwrap_or_default());
        }
    }
    grouped
}

/// Grouping key for slots that collapse into one spreadsheet row.
fn slot_group_key(slot: &PWSlot, at: DateTime<FixedOffset>) -> String {
    format!(
        "{}|{}|{}",
        slot.location_id,
        rfc3339_with_offset(at),
        slot.duration
    )
}

/// Computes the group end instant from a duration string.
#[expect(
    clippy::float_arithmetic,
    reason = "slot duration in hours is a fractional value"
)]
fn group_end(at: DateTime<FixedOffset>, duration: &str) -> DateTime<FixedOffset> {
    let hours = duration_hours(duration);
    std::time::Duration::try_from_secs_f64(hours * 3600.0)
        .ok()
        .and_then(|duration| Duration::from_std(duration).ok())
        .map_or(at, |duration| at + duration)
}

/// Formats a resolved group as one spreadsheet row.
fn export_row(group: &SlotGroup, places: &HashMap<i64, String>) -> ExportRow {
    let mut row = ExportRow {
        location: places.get(&group.location).cloned().unwrap_or_default(),
        date: group.at.format(DATE_LAYOUT_BR).to_string(),
        start: group.at.format("%H:%M").to_string(),
        end: group.end.format("%H:%M").to_string(),
        publisher1: String::new(),
        publisher2: String::new(),
    };
    if let Some(first) = group.people.first() {
        row.publisher1.clone_from(first);
    }
    if let Some(second) = group.people.get(1) {
        row.publisher2.clone_from(second);
    }
    row
}

/// Sorts rows by date and start time, tolerating malformed date text.
fn sort_rows(mut rows: Vec<ExportRow>) -> Vec<ExportRow> {
    rows.sort_by(|left, right| {
        if left.date == right.date {
            return left.start.cmp(&right.start);
        }
        match (
            NaiveDate::parse_from_str(&left.date, DATE_LAYOUT_BR),
            NaiveDate::parse_from_str(&right.date, DATE_LAYOUT_BR),
        ) {
            (Ok(first), Ok(second)) => first.cmp(&second),
            _ => left.date.cmp(&right.date),
        }
    });
    rows
}

/// Turns spreadsheet rows into the slots the sheet asks for.
#[must_use]
pub fn desired(
    rows: &[Row],
    locations: &[PWLocation],
    users: &[User],
) -> (Vec<Entry>, Vec<Problem>) {
    let mut entries = Vec::new();
    let mut problems = overlap_problems(rows, locations);
    for row in rows {
        let (mut row_entries, mut row_problems) = desired_row(row, locations, users);
        entries.append(&mut row_entries);
        problems.append(&mut row_problems);
    }
    (entries, problems)
}

/// Builds the desired entries for one row, or explains why it cannot resolve.
fn desired_row(row: &Row, locations: &[PWLocation], users: &[User]) -> (Vec<Entry>, Vec<Problem>) {
    let location = match resolve_location(row, locations) {
        Ok(location) => location,
        Err(problem) => return (Vec::new(), vec![problem]),
    };
    let (start, end) = match row_times(row) {
        Ok(times) => times,
        Err(problem) => return (Vec::new(), vec![problem]),
    };
    let datetime = date_at(row.date, start);
    let duration = clock_hours(start, end);
    let (mut entries, problems) = publisher_entries(row, &location, datetime, duration, users);
    if entries.is_empty() && problems.is_empty() {
        entries.push(unassigned_entry(row, &location, datetime, duration));
    }
    (entries, problems)
}

/// Parses a row's start and end clock strings, tagging failures with the field.
fn row_times(row: &Row) -> std::result::Result<(NaiveTime, NaiveTime), Problem> {
    let start = parse_clock(&row.start).map_err(|err| Problem {
        line: row.line,
        message: format!("start: {err}"),
    })?;
    let end = parse_clock(&row.end).map_err(|err| Problem {
        line: row.line,
        message: format!("end: {err}"),
    })?;
    Ok((start, end))
}

/// Resolves each publisher name in a row into desired entries or problems.
fn publisher_entries(
    row: &Row,
    location: &PWLocation,
    datetime: DateTime<Utc>,
    duration: f64,
    users: &[User],
) -> (Vec<Entry>, Vec<Problem>) {
    let mut entries = Vec::new();
    let mut problems = Vec::new();
    for name in [&row.publisher1, &row.publisher2] {
        if name.is_empty() {
            continue;
        }
        match resolve_publisher(row.line, name, users) {
            Ok(publisher) => entries.push(publisher_entry(
                row, location, datetime, duration, &publisher,
            )),
            Err(problem) => problems.push(problem),
        }
    }
    (entries, problems)
}

/// Builds an entry for one resolved publisher.
fn publisher_entry(
    row: &Row,
    location: &PWLocation,
    datetime: DateTime<Utc>,
    duration: f64,
    publisher: &User,
) -> Entry {
    Entry {
        line: row.line,
        location_id: location.id,
        location_name: location.name.clone(),
        datetime,
        duration_hours: duration,
        publisher_id: publisher.id,
        publisher_name: publisher_name(publisher),
    }
}

/// Builds an unassigned entry for a row with no publisher names.
fn unassigned_entry(
    row: &Row,
    location: &PWLocation,
    datetime: DateTime<Utc>,
    duration: f64,
) -> Entry {
    Entry {
        line: row.line,
        location_id: location.id,
        location_name: location.name.clone(),
        datetime,
        duration_hours: duration,
        publisher_id: 0,
        publisher_name: String::new(),
    }
}

/// Compares desired entries with live slots by location, instant and publisher.
#[must_use]
pub fn compare(desired: &[Entry], live: &[PWSlot]) -> MonthDiff {
    let mut want: HashMap<String, Entry> = desired
        .iter()
        .map(|entry| {
            (
                slot_identity(
                    entry.location_id,
                    entry.datetime,
                    entry.duration_hours,
                    entry.publisher_id,
                ),
                entry.clone(),
            )
        })
        .collect();
    let mut diff = MonthDiff::default();
    for slot in live {
        let Ok(at) = DateTime::parse_from_rfc3339(&slot.datetime) else {
            continue;
        };
        let duration = duration_hours(&slot.duration);
        let key = slot_identity(
            slot.location_id,
            at.with_timezone(&Utc),
            duration,
            assignee(slot),
        );
        if want.remove(&key).is_some() {
            continue;
        }
        diff.delete.push(slot.clone());
    }
    diff.create = want.into_values().collect();
    diff.create.sort_by_key(|entry| entry.datetime);
    diff
}

/// Identity used to match desired entries with live slots across representations.
fn slot_identity(location_id: i64, at: DateTime<Utc>, duration: f64, publisher: i64) -> String {
    format!(
        "{}|{}|{:.2}|{}",
        location_id,
        at.with_timezone(&Utc).format("%Y-%m-%dT%H:%M:%SZ"),
        duration,
        publisher
    )
}

/// First and last day of the months the sheet touches.
#[must_use]
pub fn sheet_months(rows: &[Row]) -> Option<(NaiveDate, NaiveDate)> {
    let first = rows.first()?.date;
    let mut start = first;
    let mut end = first;
    for row in rows {
        if row.date < start {
            start = row.date;
        }
        if row.date > end {
            end = row.date;
        }
    }
    let start = start - Duration::days(i64::from(start.day0()));
    let end_first = end - Duration::days(i64::from(end.day0()));
    let end = end_first.checked_add_months(chrono::Months::new(1))? - Duration::days(1);
    Some((start, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date(year: i32, month: u32, day: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(year, month, day).expect("valid date")
    }

    fn at(day: NaiveDate, hour: u32) -> DateTime<Utc> {
        let time = day.and_hms_opt(hour, 0, 0).expect("valid time");
        DateTime::from_naive_utc_and_offset(time, Utc)
    }

    fn row(
        line: i64,
        location: &str,
        day: NaiveDate,
        start: &str,
        end: &str,
        first: &str,
        second: &str,
    ) -> Row {
        Row {
            line,
            location: location.into(),
            date: day,
            start: start.into(),
            end: end.into(),
            publisher1: first.into(),
            publisher2: second.into(),
        }
    }

    fn location(id: i64, name: &str) -> PWLocation {
        PWLocation {
            id,
            name: name.into(),
            disabled: false,
            notes: String::new(),
        }
    }

    fn user(id: i64, first: &str, last: &str, descriptor: &str) -> User {
        User {
            id,
            firstname: first.into(),
            lastname: last.into(),
            descriptor: descriptor.into(),
            ..User::default()
        }
    }

    fn slot(location_id: i64, datetime: &str, duration: &str, assignee: Option<i64>) -> PWSlot {
        PWSlot {
            id: 1,
            location_id,
            datetime: datetime.into(),
            duration: duration.into(),
            assignee_id: assignee,
            ..PWSlot::default()
        }
    }

    fn entry(location_id: i64, datetime: DateTime<Utc>, duration: f64, publisher: i64) -> Entry {
        Entry {
            line: 1,
            location_id,
            location_name: String::new(),
            datetime,
            duration_hours: duration,
            publisher_id: publisher,
            publisher_name: String::new(),
        }
    }

    #[expect(
        clippy::float_arithmetic,
        reason = "test tolerance compares fractional durations"
    )]
    fn close(left: f64, right: f64) -> bool {
        (left - right).abs() < f64::EPSILON
    }

    #[test]
    fn problem_display_and_plan_state() {
        let global = Problem {
            line: 0,
            message: "bad".into(),
        };
        assert_eq!(global.to_string(), "bad");
        let lined = Problem {
            line: 4,
            message: "bad".into(),
        };
        assert_eq!(lined.to_string(), "line 4: bad");

        let item = entry(1, at(date(2026, 2, 1), 8), 1.0, 0);
        assert!(
            Plan {
                entries: vec![item.clone()],
                problems: Vec::new(),
            }
            .ok()
        );
        assert!(!Plan::default().ok());
        assert!(
            !Plan {
                entries: vec![item.clone()],
                problems: vec![Problem {
                    line: 0,
                    message: "x".into(),
                }],
            }
            .ok()
        );

        let mut diff = MonthDiff::default();
        assert!(diff.is_empty());
        diff.create.push(item);
        assert!(!diff.is_empty());
        let mut delete_only = MonthDiff::default();
        delete_only
            .delete
            .push(slot(1, "2026-02-01T08:00:00Z", "1", None));
        assert!(!delete_only.is_empty());
    }

    #[test]
    fn parse_rejects_empty_headers_and_empty_sheets() {
        assert_eq!(parse("").unwrap_err(), "empty spreadsheet");
        let short = parse("local,data\n").unwrap_err();
        assert!(short.contains("header must be"), "{short}");
        let bad = parse("local,data,inicio,fim,publicador1,errado\n").unwrap_err();
        assert!(bad.contains("column 6"), "{bad}");
        let empty = parse("local,data,inicio,fim,publicador1,publicador2\n").unwrap_err();
        assert!(empty.contains("no schedule rows"), "{empty}");
    }

    #[test]
    fn parse_skips_blank_rows_and_normalizes_header() {
        let source = "\u{feff} Local , DATA , Inicio , fim , publicador1 , publicador2 \n\
                      ,,,,,\n\
                      Local,01/02/2026,08:00,10:00,Ana,Beatriz\n";
        let rows = parse(source).expect("rows");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].line, 3);
        assert_eq!(rows[0].start, "08:00");
        assert_eq!(rows[0].publisher2, "Beatriz");
    }

    #[test]
    fn parse_accepts_short_rows_and_reports_field_errors() {
        let header = "local,data,inicio,fim,publicador1,publicador2\n";
        let rows = parse(&format!("{header}Local,01/02/2026,08:00,10:00\n")).expect("padded");
        assert_eq!(rows[0].publisher1, "");
        assert_eq!(rows[0].publisher2, "");

        let empty = parse(&format!("{header}Local,01/02/2026,,10:00,A,B\n")).unwrap_err();
        assert!(empty.contains("\"inicio\" is empty"), "{empty}");
        let bad_start = parse(&format!("{header}Local,01/02/2026,xx,10:00,A,B\n")).unwrap_err();
        assert!(bad_start.contains("start:"), "{bad_start}");
        let bad_end = parse(&format!("{header}Local,01/02/2026,08:00,xx,A,B\n")).unwrap_err();
        assert!(bad_end.contains("end:"), "{bad_end}");
        let bad_date = parse(&format!("{header}Local,xx,08:00,10:00,A,B\n")).unwrap_err();
        assert!(bad_date.contains("invalid date"), "{bad_date}");
        let reversed = parse(&format!("{header}Local,01/02/2026,10:00,08:00,A,B\n")).unwrap_err();
        assert!(reversed.contains("end must be after start"), "{reversed}");
    }

    #[test]
    fn parse_clock_and_date_accept_supported_formats() {
        assert_eq!(parse_date("01/02/2026").expect("br"), date(2026, 2, 1));
        assert_eq!(parse_date("2026-02-01").expect("iso"), date(2026, 2, 1));
        parse_date("xx").expect_err("invalid date");
        let eight_thirty = NaiveTime::from_hms_opt(8, 30, 0).expect("time");
        assert_eq!(parse_clock("08:30").expect("hm"), eight_thirty);
        assert_eq!(
            parse_clock("08:30:15").expect("hms"),
            NaiveTime::from_hms_opt(8, 30, 15).expect("time")
        );
        assert_eq!(parse_clock("8h30").expect("h form"), eight_thirty);
        parse_clock("xx").expect_err("invalid clock");
        assert_eq!(clock_time("bad"), NaiveTime::MIN);
    }

    #[test]
    fn formatting_and_name_helpers_preserve_expectations() {
        assert_eq!(date_only(date(2026, 2, 1)), "2026-02-01");
        assert_eq!(date_br(date(2026, 2, 1)), "01/02/2026");
        assert_eq!(slot_key(7, "when"), "7|when");
        assert!(eq_ignore_case(" Ana ", "ana"));
        assert!(!eq_ignore_case("Ana", "Bia"));

        let fallback = user(1, "Ana", "Silva", "   ");
        assert_eq!(publisher_name(&fallback), "Ana Silva");
        let described = user(2, "Ana", "Silva", "ana");
        assert_eq!(publisher_name(&described), "ana");

        let bare = row(1, "L", date(2026, 2, 1), "08:00", "10:00", "", "");
        assert_eq!(row_publishers(&bare), "no publisher");
        let named = row(2, "L", date(2026, 2, 1), "08:00", "10:00", "Ana", "Bia");
        assert_eq!(row_publishers(&named), "Ana, Bia");

        let start = NaiveTime::from_hms_opt(8, 0, 0).expect("time");
        let end = NaiveTime::from_hms_opt(9, 30, 0).expect("time");
        assert!(close(clock_hours(start, end), 1.5));
        assert_eq!(assignee(&slot(1, "x", "1", None)), 0);
        assert_eq!(assignee(&slot(1, "x", "1", Some(9))), 9);
    }

    #[test]
    fn resolve_location_reports_missing_disabled_and_ambiguous() {
        let day = date(2026, 2, 1);
        let mut target = row(3, "L", day, "08:00", "09:00", "A", "");
        let missing = resolve_location(&target, &[location(1, "Other")]).unwrap_err();
        assert!(missing.message.contains("not found"));
        assert_eq!(missing.line, 3);

        let mut disabled = location(1, "L");
        disabled.disabled = true;
        let err = resolve_location(&target, &[disabled]).unwrap_err();
        assert!(err.message.contains("disabled"), "{err}");

        target.location = "L".into();
        let locations = [location(1, "L"), location(2, "L")];
        let err = resolve_location(&target, &locations).unwrap_err();
        assert!(err.message.contains("ambiguous"), "{err}");
    }

    #[test]
    fn resolve_publisher_reports_missing_and_ambiguous() {
        let users = [user(1, "Ana", "Silva", ""), user(2, "Ana", "Silva", "")];
        let missing = resolve_publisher(5, "Nobody", &users).unwrap_err();
        assert!(missing.message.contains("not found"));
        assert_eq!(missing.line, 5);
        let ambiguous = resolve_publisher(5, "Ana Silva", &users).unwrap_err();
        assert!(ambiguous.message.contains("ambiguous"), "{ambiguous}");

        let one = [user(3, "Ana", "Silva", "Ana S")];
        let found = resolve_publisher(5, "Ana Silva", &one).expect("full name");
        assert_eq!(found.id, 3);
    }

    #[test]
    fn overlap_problems_reports_only_conflicting_pairs() {
        let day = date(2026, 2, 1);
        let locations = [location(1, "L")];
        let rows = vec![
            row(1, "L", day, "08:00", "10:00", "", ""),
            row(2, "L", day, "09:00", "11:00", "A", ""),
            row(3, "L", day, "10:00", "12:00", "B", ""),
            row(4, "L", day, "13:00", "14:00", "C", ""),
            row(5, "Unknown", day, "08:00", "09:00", "", ""),
        ];
        let problems = overlap_problems(&rows, &locations);
        assert_eq!(problems.len(), 2);
        assert_eq!(problems[0].line, 2);
        assert!(problems[0].message.contains("no publisher"));
        assert_eq!(problems[1].line, 3);
    }

    #[test]
    fn build_reports_duplicate_taken_and_busy_conflicts() {
        let day = date(2026, 2, 1);
        let locations = [location(1, "L"), location(2, "L2")];
        let users = [
            user(1, "Ana", "Silva", "Ana"),
            user(2, "Bia", "Costa", "Bia"),
        ];
        let existing = [slot(1, "2026-02-01T08:00:00Z", "1", Some(1))];
        let rows = vec![
            row(1, "L", day, "08:00", "09:00", "Ana", "Ana"),
            row(2, "L2", day, "08:00", "09:00", "Ana", ""),
            row(3, "L", day, "13:00", "14:00", "Ana", ""),
            row(4, "L2", day, "13:00", "14:00", "Bia", ""),
        ];
        let plan = build(&rows, &locations, &users, &existing);
        assert_eq!(plan.entries.len(), 3);
        assert!(
            plan.problems
                .iter()
                .any(|p| p.message.contains("duplicate"))
        );
        assert!(
            plan.problems
                .iter()
                .any(|p| p.message.contains("already exists"))
        );
        assert!(
            plan.problems
                .iter()
                .any(|p| p.message.contains("already scheduled"))
        );
    }

    #[test]
    fn build_reports_unresolved_and_unknown_rows() {
        let day = date(2026, 2, 1);
        let locations = [location(1, "L")];
        let users = [user(1, "Ana", "Silva", "")];
        let rows = vec![
            row(1, "Nowhere", day, "08:00", "09:00", "Ana", ""),
            row(2, "L", day, "10:00", "11:00", "Ghost", ""),
            row(3, "L", day, "12:00", "13:00", "", ""),
        ];
        let plan = build(&rows, &locations, &users, &[]);
        assert_eq!(plan.problems.len(), 2);
        assert!(
            plan.problems
                .iter()
                .any(|p| p.message.contains("not found in Hourglass"))
        );
        assert!(
            plan.problems
                .iter()
                .any(|p| p.message.contains("publisher \"Ghost\" not found"))
        );
        assert_eq!(plan.entries.len(), 1);
        assert_eq!(plan.entries[0].publisher_id, 0);
    }

    #[test]
    fn copy_month_copies_latest_week_and_reports_problems() {
        let source = vec![
            slot(1, "2026-02-08T08:00:00Z", "1", Some(1)),
            slot(2, "2026-02-08T08:00:00Z", "1", Some(2)),
            slot(3, "2026-02-08T08:00:00Z", "1", Some(1)),
            slot(1, "2026-02-01T09:00:00Z", "1", Some(1)),
            slot(1, "bad", "1", None),
        ];
        let plan = copy_month(&source, date(2026, 3, 1), &[]);
        assert!(
            plan.problems
                .iter()
                .any(|p| p.message.contains("invalid time in source"))
        );
        assert!(
            plan.problems
                .iter()
                .any(|p| p.message.contains("two locations"))
        );
        assert_eq!(plan.entries.len(), 10);
        assert_eq!(plan.entries[0].location_id, 1);
        assert_eq!(plan.entries[1].location_id, 2);
    }

    #[test]
    fn duration_hours_parses_prefix_and_defaults() {
        assert!(close(duration_hours("1.5"), 1.5));
        assert!(close(duration_hours("2h"), 2.0));
        assert!(close(duration_hours("+1"), 1.0));
        assert!(close(duration_hours("-1"), -1.0));
        assert!(close(duration_hours("abc"), 0.0));
        assert!(close(duration_hours(""), 0.0));
        assert!(close(duration_hours("."), 0.0));
        assert!(close(duration_hours("+"), 0.0));
    }

    #[test]
    fn copy_month_handles_existing_duplicates_and_unassigned() {
        let source = vec![
            slot(1, "2026-02-01T10:00:00Z", "1", Some(1)),
            slot(1, "2026-02-15T11:00:00Z", "1", Some(1)),
            slot(1, "2026-02-15T11:00:00Z", "1", Some(1)),
            slot(2, "2026-02-15T09:00:00Z", "1", None),
            slot(1, "2026-02-01T12:00:00Z", "1", Some(1)),
        ];
        let existing = vec![slot(1, "2026-03-01T11:00:00Z", "1", Some(1))];
        let plan = copy_month(&source, date(2026, 3, 1), &existing);
        assert_eq!(plan.problems.len(), 0);
        assert_eq!(plan.entries.len(), 9);
        assert!(plan.entries.iter().any(|entry| entry.publisher_id == 0));
        assert!(
            plan.entries
                .iter()
                .all(|entry| entry.datetime != at(date(2026, 3, 1), 11))
        );
    }

    #[test]
    fn month_and_duration_helpers_handle_edge_inputs() {
        assert_eq!(days_in_month(date(2026, 2, 1)), 28);
        assert_eq!(days_in_month(NaiveDate::MAX), 30);
        let slots = [slot(1, "2026-02-01T08:00:00Z", "-1", None)];
        let (rows, problems) = to_sheet(&slots, &[location(1, "L")], &[]);
        assert_eq!(problems.len(), 0);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].start, rows[0].end);
    }

    #[test]
    fn rfc3339_and_normalize_handle_offsets_and_invalid_input() {
        let utc = DateTime::parse_from_rfc3339("2026-02-01T08:00:00+00:00").expect("utc");
        assert_eq!(rfc3339_with_offset(utc), "2026-02-01T08:00:00Z");
        let offset = DateTime::parse_from_rfc3339("2026-02-01T08:00:00-03:00").expect("offset");
        assert_eq!(rfc3339_with_offset(offset), "2026-02-01T08:00:00-03:00");
        assert_eq!(
            normalize("2026-02-01T08:00:00-03:00"),
            "2026-02-01T11:00:00Z"
        );
        assert_eq!(normalize("not-a-time"), "not-a-time");
    }

    #[test]
    fn to_sheet_groups_people_and_sorts_rows() {
        let users = vec![user(1, "Ana", "Silva", ""), user(2, "Bia", "Costa", "")];
        let locations = vec![location(1, "L1"), location(2, "L2")];
        let slots = vec![
            slot(1, "2026-02-01T10:00:00Z", "2", Some(2)),
            slot(1, "2026-02-01T10:00:00Z", "2", Some(1)),
            slot(1, "2026-02-01T08:00:00Z", "1", Some(1)),
            slot(2, "2026-02-02T08:00:00-03:00", "1.5", None),
            slot(2, "2026-02-03T08:00:00Z", "1", Some(99)),
            slot(1, "bad", "1", Some(1)),
        ];
        let (rows, problems) = to_sheet(&slots, &locations, &users);
        assert_eq!(rows.len(), 4);
        assert_eq!(problems.len(), 1);
        assert!(problems[0].message.contains("invalid time"));

        assert_eq!(rows[0].date, "01/02/2026");
        assert_eq!(rows[0].start, "08:00");
        assert_eq!(rows[0].publisher1, "Ana Silva");
        assert_eq!(rows[0].publisher2, "");

        assert_eq!(rows[1].start, "10:00");
        assert_eq!(rows[1].publisher1, "Ana Silva");
        assert_eq!(rows[1].publisher2, "Bia Costa");

        let no_people = rows
            .iter()
            .find(|row| row.date == "02/02/2026")
            .expect("second day");
        assert_eq!(no_people.publisher1, "");
        assert_eq!(no_people.end, "09:30");
    }

    #[test]
    fn sort_rows_orders_same_date_and_malformed_dates() {
        let make = |day: &str, start: &str| ExportRow {
            date: day.into(),
            start: start.into(),
            ..ExportRow::default()
        };
        let same_day = sort_rows(vec![
            make("01/02/2026", "10:00"),
            make("01/02/2026", "08:00"),
        ]);
        assert_eq!(same_day[0].start, "08:00");
        let dates = sort_rows(vec![
            make("03/02/2026", "08:00"),
            make("01/02/2026", "08:00"),
        ]);
        assert_eq!(dates[0].date, "01/02/2026");
        let odd = sort_rows(vec![make("zzz", "08:00"), make("aaa", "08:00")]);
        assert_eq!(odd[0].date, "aaa");
    }

    #[test]
    fn desired_reports_row_errors_and_resolves_entries() {
        let locations = [location(1, "L")];
        let users = [user(1, "Ana", "Silva", "Ana")];
        let rows = vec![
            row(1, "L", date(2026, 2, 1), "08:00", "09:00", "Ana", ""),
            row(2, "Nowhere", date(2026, 2, 2), "08:00", "09:00", "Ana", ""),
            row(3, "L", date(2026, 2, 3), "bad", "09:00", "Ana", ""),
            row(4, "L", date(2026, 2, 4), "08:00", "bad", "Ana", ""),
            row(5, "L", date(2026, 2, 5), "10:00", "11:00", "Ghost", ""),
            row(6, "L", date(2026, 2, 6), "12:00", "13:00", "", ""),
        ];
        let (entries, problems) = desired(&rows, &locations, &users);
        assert_eq!(entries.len(), 2);
        assert_eq!(problems.len(), 4);
        assert!(
            problems
                .iter()
                .any(|p| p.message.contains("not found in Hourglass"))
        );
        assert!(problems.iter().any(|p| p.message.starts_with("start:")));
        assert!(problems.iter().any(|p| p.message.starts_with("end:")));
        assert!(problems.iter().any(|p| p.message.contains("Ghost")));
        assert_eq!(entries[0].publisher_id, 1);
        assert_eq!(entries[1].publisher_id, 0);
    }

    #[test]
    fn compare_matches_offsets_and_reports_changes() {
        let day = date(2026, 2, 1);
        let desired = vec![
            entry(1, at(day, 8), 1.0, 0),
            entry(1, at(day, 10), 1.0, 0),
            entry(1, at(day, 9), 1.0, 0),
        ];
        let live = vec![
            slot(1, "2026-02-01T08:00:00+00:00", "1", None),
            slot(1, "2026-02-01T11:00:00Z", "1", Some(2)),
            slot(1, "bad", "1", None),
        ];
        let diff = compare(&desired, &live);
        assert_eq!(diff.create.len(), 2);
        assert_eq!(diff.delete.len(), 1);
        assert_eq!(diff.create[0].datetime, at(day, 9));
        assert_eq!(diff.create[1].datetime, at(day, 10));
    }

    #[test]
    fn sheet_months_handles_empty_unsorted_and_overflow() {
        assert_eq!(sheet_months(&[]), None);
        let rows = vec![
            row(1, "L", date(2026, 3, 15), "08:00", "09:00", "", ""),
            row(2, "L", date(2026, 1, 5), "08:00", "09:00", "", ""),
            row(3, "L", date(2026, 5, 20), "08:00", "09:00", "", ""),
        ];
        assert_eq!(
            sheet_months(&rows),
            Some((date(2026, 1, 1), date(2026, 5, 31)))
        );
        let max = row(4, "L", NaiveDate::MAX, "08:00", "09:00", "", "");
        assert_eq!(sheet_months(&[max]), None);
    }
}
