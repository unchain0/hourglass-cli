use std::collections::{BTreeMap, HashMap, HashSet};

use crate::models::{
    AVAttendant, AVAttendantView, DeclinedAssignment, MMAssignmentView, Meeting, MeetingView,
    Notification, PrivilegeAssignment, PrivilegeAssignmentView, User, WMAssignment,
    WMAssignmentView, WMScheduleEntry, WeekendNotification,
};

#[must_use]
pub fn index_users_by_id(users: &[User]) -> HashMap<i64, User> {
    users.iter().map(|user| (user.id, user.clone())).collect()
}

#[must_use]
pub fn user_display_name(user: &User) -> String {
    if !user.descriptor.is_empty() {
        return user.descriptor.clone();
    }
    let name = format!("{} {}", user.firstname, user.lastname);
    if name == " " {
        return format!("User {}", user.id);
    }
    name
}

#[must_use]
pub fn lookup_user_name(index: &HashMap<i64, User>, user_id: i64) -> String {
    index
        .get(&user_id)
        .map_or_else(|| format!("User {user_id}"), user_display_name)
}

#[must_use]
pub fn lookup_optional_user_name(index: &HashMap<i64, User>, user_id: Option<i64>) -> String {
    user_id.map_or_else(String::new, |id| lookup_user_name(index, id))
}

#[must_use]
pub fn part_titles_from_meetings(meetings: &[Meeting]) -> HashMap<i64, String> {
    let mut titles = HashMap::new();
    for meeting in meetings {
        for part in meeting.tgw.iter().chain(&meeting.fm).chain(&meeting.lac) {
            titles.insert(part.id, part.title.clone());
        }
    }
    titles
}

#[must_use]
pub fn friendly_type_name(type_name: &str) -> String {
    match type_name {
        "ava" => "Audio/Video & Indicators".into(),
        "video" => "Video".into(),
        "console" => "Console".into(),
        "mics" => "Microphone".into(),
        "attendant" => "Attendant".into(),
        "pubwit" => "Public Witnessing".into(),
        "fm" => "Field Ministry Meeting".into(),
        other => other.to_string(),
    }
}

#[must_use]
pub fn midweek_flag_name(flag: i64) -> String {
    match flag {
        10 | 11 => "Bible Reading".into(),
        20 => "Speaker/Chairman".into(),
        30 => "Student".into(),
        40 => "Assistant".into(),
        50 => "Special Assignment".into(),
        60 => "Other Assignment".into(),
        other => format!("Assignment (flag {other})"),
    }
}

fn assignment_title(notification: &Notification, part_titles: &HashMap<i64, String>) -> String {
    if let Some(title) = part_titles.get(&notification.part) {
        if !title.is_empty() {
            return title.clone();
        }
    }
    if notification.kind == "mm" {
        return midweek_flag_name(notification.flag);
    }
    friendly_type_name(&notification.kind)
}

/// Reports whether another pending/complete notification covers the declined slot.
#[must_use]
pub fn has_substitute(all: &[Notification], declined: &Notification) -> bool {
    all.iter().any(|candidate| {
        if candidate.id == declined.id {
            return false;
        }
        if candidate.date != declined.date
            || candidate.part != declined.part
            || candidate.kind != declined.kind
            || candidate.classroom != declined.classroom
        {
            return false;
        }
        if candidate.assignee == declined.assignee {
            return false;
        }
        matches!(candidate.status.as_str(), "pending" | "complete")
    })
}

#[must_use]
pub fn enrich_declined_notifications(
    notifications: &[Notification],
    users: &HashMap<i64, User>,
    part_titles: Option<&HashMap<i64, String>>,
) -> Vec<DeclinedAssignment> {
    let empty = HashMap::new();
    let titles = part_titles.unwrap_or(&empty);
    notifications
        .iter()
        .filter(|notification| notification.status == "declined")
        .map(|notification| DeclinedAssignment {
            id: notification.id,
            kind: notification.kind.clone(),
            date: notification.date.clone(),
            part: notification.part,
            classroom: notification.classroom,
            assignment: assignment_title(notification, titles),
            assignee_id: notification.assignee,
            assignee_name: lookup_user_name(users, notification.assignee),
            status: notification.status.clone(),
            substitute_assigned: has_substitute(notifications, notification),
        })
        .collect()
}

#[must_use]
pub fn enrich_av_attendants(
    attendants: &[AVAttendant],
    users: &HashMap<i64, User>,
) -> Vec<AVAttendantView> {
    attendants
        .iter()
        .map(|row| AVAttendantView {
            id: row.id,
            kind: row.kind.clone(),
            assignee_id: row.assignee,
            assignee_name: lookup_optional_user_name(users, row.assignee),
            slot: row.slot,
            date: row.date.clone(),
            extra: row.extra,
            status: row.status.clone(),
            confirmed: row.confirmed,
            published: row.published,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
        .collect()
}

fn meeting_part_ids(meeting: &Meeting) -> HashSet<i64> {
    meeting
        .tgw
        .iter()
        .chain(&meeting.fm)
        .chain(&meeting.lac)
        .map(|part| part.id)
        .collect()
}

fn assignments_for_meeting(
    rows: Option<&Vec<MMAssignmentView>>,
    parts: &HashSet<i64>,
    sole_on_date: bool,
) -> Vec<MMAssignmentView> {
    let rows = rows.cloned().unwrap_or_default();
    if parts.is_empty() {
        if !sole_on_date || rows.is_empty() {
            return Vec::new();
        }
        return rows;
    }
    rows.into_iter()
        .filter(|row| parts.contains(&row.part_id))
        .collect()
}

fn assignments_by_date(
    notifications: &[Notification],
    titles: &HashMap<i64, String>,
    users: &HashMap<i64, User>,
) -> BTreeMap<String, Vec<MMAssignmentView>> {
    let mut by_date: BTreeMap<String, Vec<MMAssignmentView>> = BTreeMap::new();
    for notification in notifications {
        if !notification.kind.is_empty() && notification.kind != "mm" {
            continue;
        }
        by_date
            .entry(notification.date.clone())
            .or_default()
            .push(MMAssignmentView {
                date: notification.date.clone(),
                part_id: notification.part,
                title: assignment_title(notification, titles),
                flag: notification.flag,
                assignee_id: notification.assignee,
                assignee_name: lookup_user_name(users, notification.assignee),
                status: notification.status.clone(),
                classroom: notification.classroom,
            });
    }
    by_date
}

fn meetings_per_date(meetings: &[Meeting]) -> HashMap<String, usize> {
    let mut per_date = HashMap::new();
    for meeting in meetings {
        *per_date.entry(meeting.date.clone()).or_insert(0) += 1;
    }
    per_date
}

struct EnrichState {
    per_date: HashMap<String, usize>,
    claimed: HashMap<String, HashSet<i64>>,
    took_all: HashSet<String>,
    seen: HashSet<String>,
}

impl EnrichState {
    fn meeting_view(
        &mut self,
        meeting: &Meeting,
        by_date: &BTreeMap<String, Vec<MMAssignmentView>>,
    ) -> MeetingView {
        self.seen.insert(meeting.date.clone());
        let parts = meeting_part_ids(meeting);
        let sole_on_date = self.per_date.get(&meeting.date).copied() == Some(1);
        let assignments = assignments_for_meeting(by_date.get(&meeting.date), &parts, sole_on_date);
        self.claim(&meeting.date, &parts, sole_on_date, assignments.len());
        MeetingView {
            date: meeting.date.clone(),
            lgroup: meeting.lgroup,
            tgw: meeting.tgw.clone(),
            fm: meeting.fm.clone(),
            lac: meeting.lac.clone(),
            assignments,
        }
    }

    fn claim(&mut self, date: &str, parts: &HashSet<i64>, sole_on_date: bool, count: usize) {
        if parts.is_empty() {
            if sole_on_date && count > 0 {
                self.took_all.insert(date.to_string());
            }
            return;
        }
        self.claimed
            .entry(date.to_string())
            .or_default()
            .extend(parts.iter().copied());
    }

    fn with_leftovers(
        self,
        mut out: Vec<MeetingView>,
        by_date: &BTreeMap<String, Vec<MMAssignmentView>>,
    ) -> Vec<MeetingView> {
        for (date, assignments) in by_date {
            if !self.seen.contains(date) {
                out.push(MeetingView {
                    date: date.clone(),
                    assignments: assignments.clone(),
                    ..MeetingView::default()
                });
                continue;
            }
            if self.took_all.contains(date) {
                continue;
            }
            let claimed = self.claimed.get(date);
            let leftovers: Vec<MMAssignmentView> = assignments
                .iter()
                .filter(|row| !claimed.is_some_and(|set| set.contains(&row.part_id)))
                .cloned()
                .collect();
            if leftovers.is_empty() {
                continue;
            }
            out.push(MeetingView {
                date: date.clone(),
                assignments: leftovers,
                ..MeetingView::default()
            });
        }
        out
    }
}

#[must_use]
pub fn enrich_meetings_with_assignments(
    meetings: &[Meeting],
    notifications: &[Notification],
    users: &HashMap<i64, User>,
) -> Vec<MeetingView> {
    let titles = part_titles_from_meetings(meetings);
    let by_date = assignments_by_date(notifications, &titles, users);
    let per_date = meetings_per_date(meetings);
    let mut state = EnrichState {
        per_date,
        claimed: HashMap::new(),
        took_all: HashSet::new(),
        seen: HashSet::new(),
    };
    let out: Vec<MeetingView> = meetings
        .iter()
        .map(|meeting| state.meeting_view(meeting, &by_date))
        .collect();
    state.with_leftovers(out, &by_date)
}

#[must_use]
pub fn enrich_wm_assignments(
    rows: &[WMAssignment],
    users: &HashMap<i64, User>,
) -> Vec<WMAssignmentView> {
    rows.iter()
        .map(|row| WMAssignmentView {
            id: row.id,
            role: row.role.clone(),
            assignee_id: row.assignee,
            assignee_name: lookup_optional_user_name(users, row.assignee),
            status: row.status.clone(),
            date: row.date.clone(),
            extra: row.extra,
            confirmed: row.confirmed,
            published: row.published,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
        .collect()
}

#[must_use]
pub fn enrich_privileges(
    rows: &[PrivilegeAssignment],
    users: &HashMap<i64, User>,
) -> Vec<PrivilegeAssignmentView> {
    rows.iter()
        .map(|row| PrivilegeAssignmentView {
            id: row.id,
            kind: row.kind.clone(),
            assignee_id: row.assignee,
            assignee_name: lookup_optional_user_name(users, row.assignee),
            status: row.status.clone(),
            date: row.date.clone(),
            confirmed: row.confirmed,
            published: row.published,
        })
        .collect()
}

/// Combines AV attendant slots and weekend notifications into one read-only schedule.
#[must_use]
pub fn build_wm_schedule(
    attendants: &[AVAttendant],
    parts: &[WeekendNotification],
    users: &HashMap<i64, User>,
) -> Vec<WMScheduleEntry> {
    let mut entries = Vec::with_capacity(attendants.len() + parts.len());
    for row in attendants {
        entries.push(WMScheduleEntry {
            role: row.kind.clone(),
            part_id: 0,
            date: row.date.clone(),
            assignee_id: row.assignee,
            assignee_name: lookup_optional_user_name(users, row.assignee),
            status: row.status.clone(),
            source: "av_attendant".into(),
        });
    }
    for row in parts {
        entries.push(WMScheduleEntry {
            role: "weekend_part".into(),
            part_id: row.part,
            date: row.date.clone(),
            assignee_id: row.assignee,
            assignee_name: lookup_optional_user_name(users, row.assignee),
            status: row.status.clone(),
            source: "notifications/fm".into(),
        });
    }
    entries.sort_by(|left, right| {
        left.date
            .cmp(&right.date)
            .then_with(|| left.role.cmp(&right.role))
    });
    entries
}
