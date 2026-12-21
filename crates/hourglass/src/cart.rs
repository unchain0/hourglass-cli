use std::collections::{HashMap, HashSet};

use chrono::{
    DateTime, Datelike as _, Duration, FixedOffset, NaiveDate, NaiveDateTime, NaiveTime,
    Timelike as _, Utc,
};
use serde::{Deserialize, Serialize};

use crate::hg::enrich::user_display_name;
use crate::models::{PWLocation, PWSlot, User};

pub const COLUMNS: [&str; 6] = [
    "local",
    "data",
    "inicio",
    "fim",
    "publicador1",
    "publicador2",
];
const DATE_LAYOUT_BR: &str = "%d/%m/%Y";

#[derive(Debug, Clone)]
pub struct Row {
    pub line: i64,
    pub location: String,
    pub date: NaiveDate,
    pub start: String,
    pub end: String,
    pub publisher1: String,
    pub publisher2: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub line: i64,
    #[serde(rename = "LocationID")]
    pub location_id: i64,
    #[serde(rename = "LocationName")]
    pub location_name: String,
    #[serde(rename = "Datetime", with = "crate::time_util::go_time")]
    pub datetime: DateTime<Utc>,
    #[serde(rename = "DurationHours")]
    pub duration_hours: f64,
    #[serde(rename = "PublisherID")]
    pub publisher_id: i64,
    #[serde(rename = "PublisherName")]
    pub publisher_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Problem {
    #[serde(rename = "Line")]
    pub line: i64,
    #[serde(rename = "Message")]
    pub message: String,
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.line == 0 {
            f.write_str(&self.message)
        } else {
            write!(f, "linha {}: {}", self.line, self.message)
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Plan {
    pub entries: Vec<Entry>,
    pub problems: Vec<Problem>,
}

impl Plan {
    #[must_use]
    pub fn ok(&self) -> bool {
        self.problems.is_empty() && !self.entries.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ExportRow {
    #[serde(rename = "Location")]
    pub location: String,
    #[serde(rename = "Date")]
    pub date: String,
    #[serde(rename = "Start")]
    pub start: String,
    #[serde(rename = "End")]
    pub end: String,
    #[serde(rename = "Publisher1")]
    pub publisher1: String,
    #[serde(rename = "Publisher2")]
    pub publisher2: String,
}

#[derive(Debug, Clone, Default)]
pub struct MonthDiff {
    pub create: Vec<Entry>,
    pub delete: Vec<PWSlot>,
}

impl MonthDiff {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.create.is_empty() && self.delete.is_empty()
    }
}

/// Parses the spreadsheet, validating structure and formats.
pub fn parse(source: &str) -> std::result::Result<Vec<Row>, String> {
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(source.as_bytes());
    let mut records: Vec<Vec<String>> = Vec::new();
    for record in reader.records() {
        let record = record.map_err(|err| format!("planilha inválida: {err}"))?;
        records.push(record.iter().map(ToString::to_string).collect());
    }
    if records.is_empty() {
        return Err("planilha vazia".into());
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
            Err(err) => problems.push(format!("linha {line}: {err}")),
        }
    }
    if !problems.is_empty() {
        return Err(problems.join("\n"));
    }
    if rows.is_empty() {
        return Err("planilha sem linhas de programação".into());
    }
    Ok(rows)
}

fn check_header(record: &[String]) -> std::result::Result<(), String> {
    if record.len() < COLUMNS.len() {
        return Err(format!("cabeçalho deve ser: {}", COLUMNS.join(",")));
    }
    for (index, column) in COLUMNS.iter().enumerate() {
        let got = record[index]
            .trim_start_matches('\u{feff}')
            .trim()
            .to_lowercase();
        if got != *column {
            return Err(format!(
                "coluna {} deve ser {column:?}, encontrado {:?}",
                index + 1,
                record[index]
            ));
        }
    }
    Ok(())
}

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
            return Err(format!("campo {name:?} vazio"));
        }
    }
    let date = parse_date(&values[1])?;
    let start = parse_clock(&values[2]).map_err(|err| format!("início: {err}"))?;
    let end = parse_clock(&values[3]).map_err(|err| format!("fim: {err}"))?;
    if end <= start {
        return Err("fim deve ser depois do início".into());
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

fn parse_date(value: &str) -> std::result::Result<NaiveDate, String> {
    for format in [DATE_LAYOUT_BR, "%Y-%m-%d"] {
        if let Ok(parsed) = NaiveDate::parse_from_str(value, format) {
            return Ok(parsed);
        }
    }
    Err(format!("data {value:?} inválida, use dd/mm/aaaa"))
}

fn parse_clock(value: &str) -> std::result::Result<NaiveTime, String> {
    if let Ok(parsed) = NaiveTime::parse_from_str(value, "%H:%M") {
        return Ok(parsed);
    }
    if let Ok(parsed) = NaiveTime::parse_from_str(value, "%H:%M:%S") {
        return Ok(parsed);
    }
    if let Some((hours, minutes)) = value.split_once('h') {
        if let (Ok(hours), Ok(minutes)) = (hours.parse::<u32>(), minutes.parse::<u32>()) {
            if let Some(parsed) = NaiveTime::from_hms_opt(hours, minutes, 0) {
                return Ok(parsed);
            }
        }
    }
    Err(format!("horário {value:?} inválido, use hh:mm"))
}

fn blank(record: &[String]) -> bool {
    record.iter().all(|value| value.trim().is_empty())
}

fn date_only(date: NaiveDate) -> String {
    date.format("%Y-%m-%d").to_string()
}

fn date_br(date: NaiveDate) -> String {
    date.format(DATE_LAYOUT_BR).to_string()
}

fn clock_time(value: &str) -> NaiveTime {
    NaiveTime::parse_from_str(value, "%H:%M").unwrap_or(NaiveTime::MIN)
}

fn slot_key(location_id: i64, datetime: &str) -> String {
    format!("{location_id}|{datetime}")
}

#[expect(
    clippy::float_arithmetic,
    reason = "slot duration in hours is a fractional value"
)]
fn clock_hours(start: NaiveTime, end: NaiveTime) -> f64 {
    let seconds = i32::try_from((end - start).num_seconds()).unwrap_or(0);
    f64::from(seconds) / 3600.0
}

fn row_publishers(row: &Row) -> String {
    let names: Vec<&str> = [row.publisher1.as_str(), row.publisher2.as_str()]
        .into_iter()
        .filter(|name| !name.is_empty())
        .collect();
    if names.is_empty() {
        "sem publicador".into()
    } else {
        names.join(", ")
    }
}

fn eq_ignore_case(left: &str, right: &str) -> bool {
    left.trim().to_lowercase() == right.trim().to_lowercase()
}

fn full_name(user: &User) -> String {
    format!("{} {}", user.firstname.trim(), user.lastname.trim())
}

fn publisher_name(user: &User) -> String {
    let name = user_display_name(user);
    let trimmed = name.trim();
    if trimmed.is_empty() {
        full_name(user)
    } else {
        trimmed.to_string()
    }
}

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
            message: format!("local {:?} não encontrado no Hourglass", row.location),
        }),
        1 => {
            if matches[0].disabled {
                Err(Problem {
                    line: row.line,
                    message: format!("local {:?} está desativado", row.location),
                })
            } else {
                Ok(matches[0].clone())
            }
        }
        count => Err(Problem {
            line: row.line,
            message: format!("local {:?} é ambíguo: {count} cadastros", row.location),
        }),
    }
}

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
            message: format!("publicador {name:?} não encontrado"),
        }),
        1 => Ok(matches[0].clone()),
        count => Err(Problem {
            line,
            message: format!("publicador {name:?} é ambíguo: {count} cadastros"),
        }),
    }
}

struct RowSpan<'row> {
    row: &'row Row,
    location: &'row PWLocation,
    start: NaiveTime,
    end: NaiveTime,
}

fn overlap_problems(rows: &[Row], locations: &[PWLocation]) -> Vec<Problem> {
    let mut groups: HashMap<(i64, String), Vec<RowSpan<'_>>> = HashMap::new();
    let mut order: Vec<(i64, String)> = Vec::new();
    for row in rows {
        let Ok(resolved) = resolve_location(row, locations) else {
            continue;
        };
        let Some(location) = locations
            .iter()
            .find(|candidate| candidate.id == resolved.id)
        else {
            continue;
        };
        let key = (location.id, date_only(row.date));
        if !groups.contains_key(&key) {
            order.push(key.clone());
        }
        groups.entry(key).or_default().push(RowSpan {
            row,
            location,
            start: clock_time(&row.start),
            end: clock_time(&row.end),
        });
    }
    let mut problems = Vec::new();
    for key in order {
        let Some(spans) = groups.get(&key) else {
            continue;
        };
        for first in 0..spans.len() {
            for later in (first + 1)..spans.len() {
                if spans[first].start < spans[later].end && spans[later].start < spans[first].end {
                    let earlier = &spans[first];
                    let later = &spans[later];
                    problems.push(Problem {
                        line: later.row.line,
                        message: format!(
                            "conflito de horário em {} em {}: {}-{} ({}) sobrepõe {}-{} ({}, linha {})",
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
                    });
                }
            }
        }
    }
    problems.sort_by_key(|problem| problem.line);
    problems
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

struct PublisherSlot<'data> {
    row: &'data Row,
    location: &'data PWLocation,
    datetime: DateTime<Utc>,
    duration: f64,
    name: &'data str,
}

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
    if let Some(first) = seen.get(&entry_key) {
        plan.problems.push(Problem {
            line: row.line,
            message: format!(
                "repetido: {} já tem {} em {} {} (linha {})",
                location.name,
                publisher_name(&publisher),
                date_br(row.date),
                row.start,
                first
            ),
        });
        return;
    }
    seen.insert(entry_key, row.line);
    if taken.contains(&slot_key(location.id, &rfc3339_seconds(slot.datetime))) {
        plan.problems.push(Problem {
            line: row.line,
            message: format!(
                "já existe programação em {} para {} {}",
                location.name,
                date_br(row.date),
                row.start
            ),
        });
    }
    let busy_key = format!("{}|{}|{}", publisher.id, date_only(row.date), row.start);
    if let Some(first) = busy.get(&busy_key) {
        plan.problems.push(Problem {
            line: row.line,
            message: format!(
                "{} já está escalado no mesmo horário (linha {})",
                publisher_name(&publisher),
                first
            ),
        });
        return;
    }
    busy.insert(busy_key, row.line);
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

const fn date_at(date: NaiveDate, time: NaiveTime) -> DateTime<Utc> {
    let naive = NaiveDateTime::new(date, time);
    DateTime::from_naive_utc_and_offset(naive, Utc)
}

fn rfc3339_seconds(value: DateTime<Utc>) -> String {
    value.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn rfc3339_with_offset(value: DateTime<FixedOffset>) -> String {
    if value.offset().local_minus_utc() == 0 {
        value.format("%Y-%m-%dT%H:%M:%SZ").to_string()
    } else {
        value.format("%Y-%m-%dT%H:%M:%S%:z").to_string()
    }
}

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

fn normalize(datetime: &str) -> String {
    DateTime::parse_from_rfc3339(datetime).map_or_else(
        |_err| datetime.to_string(),
        |parsed| rfc3339_seconds(parsed.with_timezone(&Utc)),
    )
}

fn assignee(slot: &PWSlot) -> i64 {
    slot.assignee_id.unwrap_or(0)
}

#[derive(Clone)]
struct SlotTemplate {
    hour: u32,
    minute: u32,
    location: i64,
    duration: String,
    publisher: i64,
}

struct EmitState {
    seen: HashSet<String>,
    busy: HashSet<String>,
    taken: HashSet<String>,
}

impl EmitState {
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
                        "publicador {} ficaria em dois locais em {}",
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
        if let Some(templates) = week.get(key) {
            for template in templates {
                state.emit(&mut plan, date, template);
            }
        }
    }
    plan.entries.sort_by(|left, right| {
        left.datetime
            .cmp(&right.datetime)
            .then_with(|| left.location_id.cmp(&right.location_id))
    });
    plan
}

fn latest_week(source: &[PWSlot], plan: &mut Plan) -> [Vec<SlotTemplate>; 7] {
    let mut latest: [Option<NaiveDate>; 7] = [None; 7];
    let mut week: [Vec<SlotTemplate>; 7] = std::array::from_fn(|_| Vec::new());
    for slot in source {
        let Ok(at) = DateTime::parse_from_rfc3339(&slot.datetime) else {
            plan.problems.push(Problem {
                line: 0,
                message: format!("horário inválido na origem: {:?}", slot.datetime),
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

fn days_in_month(first: NaiveDate) -> u32 {
    let next_month = first
        .checked_add_months(chrono::Months::new(1))
        .unwrap_or(first);
    (next_month - Duration::days(1)).day()
}

struct SlotGroup {
    location: i64,
    at: DateTime<FixedOffset>,
    end: DateTime<FixedOffset>,
    people: Vec<String>,
}

fn user_names(users: &[User]) -> HashMap<i64, String> {
    users
        .iter()
        .map(|user| (user.id, publisher_name(user)))
        .collect()
}

fn location_names(locations: &[PWLocation]) -> HashMap<i64, String> {
    locations
        .iter()
        .map(|location| (location.id, location.name.clone()))
        .collect()
}

/// Builds spreadsheet rows from live slots, grouping publishers by location and hour.
#[must_use]
#[expect(
    clippy::float_arithmetic,
    reason = "slot duration in hours is a fractional value"
)]
pub fn to_sheet(
    slots: &[PWSlot],
    locations: &[PWLocation],
    users: &[User],
) -> (Vec<ExportRow>, Vec<Problem>) {
    let names = user_names(users);
    let places = location_names(locations);
    let mut grouped: Vec<SlotGroup> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut problems = Vec::new();
    for slot in slots {
        let Ok(at) = DateTime::parse_from_rfc3339(&slot.datetime) else {
            problems.push(Problem {
                line: 0,
                message: format!("horário inválido: {:?}", slot.datetime),
            });
            continue;
        };
        let key = format!(
            "{}|{}|{}",
            slot.location_id,
            rfc3339_with_offset(at),
            slot.duration
        );
        let position = match index.entry(key) {
            std::collections::hash_map::Entry::Occupied(entry) => *entry.get(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                let hours = duration_hours(&slot.duration);
                let end = std::time::Duration::try_from_secs_f64(hours * 3600.0)
                    .ok()
                    .and_then(|duration| Duration::from_std(duration).ok())
                    .map_or(at, |duration| at + duration);
                grouped.push(SlotGroup {
                    location: slot.location_id,
                    at,
                    end,
                    people: Vec::new(),
                });
                let position = grouped.len() - 1;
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
    let mut rows = Vec::with_capacity(grouped.len());
    for group in &mut grouped {
        group.people.sort();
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
        rows.push(row);
    }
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
    (rows, problems)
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

fn desired_row(row: &Row, locations: &[PWLocation], users: &[User]) -> (Vec<Entry>, Vec<Problem>) {
    let location = match resolve_location(row, locations) {
        Ok(location) => location,
        Err(problem) => return (Vec::new(), vec![problem]),
    };
    let start = match parse_clock(&row.start) {
        Ok(time) => time,
        Err(err) => {
            return (
                Vec::new(),
                vec![Problem {
                    line: row.line,
                    message: format!("início: {err}"),
                }],
            );
        }
    };
    let end = match parse_clock(&row.end) {
        Ok(time) => time,
        Err(err) => {
            return (
                Vec::new(),
                vec![Problem {
                    line: row.line,
                    message: format!("fim: {err}"),
                }],
            );
        }
    };
    let datetime = date_at(row.date, start);
    let duration = clock_hours(start, end);
    let mut entries = Vec::new();
    let mut problems = Vec::new();
    for name in [&row.publisher1, &row.publisher2] {
        if name.is_empty() {
            continue;
        }
        match resolve_publisher(row.line, name, users) {
            Ok(publisher) => entries.push(Entry {
                line: row.line,
                location_id: location.id,
                location_name: location.name.clone(),
                datetime,
                duration_hours: duration,
                publisher_id: publisher.id,
                publisher_name: publisher_name(&publisher),
            }),
            Err(problem) => problems.push(problem),
        }
    }
    if entries.is_empty() && problems.is_empty() {
        entries.push(Entry {
            line: row.line,
            location_id: location.id,
            location_name: location.name,
            datetime,
            duration_hours: duration,
            publisher_id: 0,
            publisher_name: String::new(),
        });
    }
    (entries, problems)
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
    let start = NaiveDate::from_ymd_opt(start.year(), start.month(), 1)?;
    let end_first = NaiveDate::from_ymd_opt(end.year(), end.month(), 1)?;
    let end = end_first.checked_add_months(chrono::Months::new(1))? - Duration::days(1);
    Some((start, end))
}
