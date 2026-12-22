use std::collections::{BTreeMap, HashMap, HashSet};

use crate::models::{
    AVAttendant, AVAttendantView, DeclinedAssignment, MMAssignmentView, Meeting, MeetingView,
    Notification, PrivilegeAssignment, PrivilegeAssignmentView, User, WMAssignment,
    WMAssignmentView, WMScheduleEntry, WeekendNotification,
};

/// Clones users into a lookup map keyed by user id.
#[must_use]
pub fn index_users_by_id(users: &[User]) -> HashMap<i64, User> {
    users.iter().map(|user| (user.id, user.clone())).collect()
}

/// Returns the descriptor when present, else the full name, falling back to `User <id>`.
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

/// Resolves a user id to a display name, falling back to `User <id>` when unknown.
#[must_use]
pub fn lookup_user_name(index: &HashMap<i64, User>, user_id: i64) -> String {
    index
        .get(&user_id)
        .map_or_else(|| format!("User {user_id}"), user_display_name)
}

/// Resolves an optional user id to a display name, returning an empty string for `None`.
#[must_use]
pub fn lookup_optional_user_name(index: &HashMap<i64, User>, user_id: Option<i64>) -> String {
    user_id.map_or_else(String::new, |id| lookup_user_name(index, id))
}

/// Collects part ids to titles across all meeting sections.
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

/// Maps API type codes to human-readable assignment names.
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

/// Maps midweek assignment flag codes to human-readable names.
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

/// Resolves a notification title from meeting parts, midweek flags, or its type.
fn assignment_title(notification: &Notification, part_titles: &HashMap<i64, String>) -> String {
    if let Some(title) = part_titles.get(&notification.part)
        && !title.is_empty()
    {
        return title.clone();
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

/// Builds declined assignment views with assignee names and substitute status.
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

/// Builds AV attendant views with assignee names.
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

/// Collects all part ids belonging to a meeting.
fn meeting_part_ids(meeting: &Meeting) -> HashSet<i64> {
    meeting
        .tgw
        .iter()
        .chain(&meeting.fm)
        .chain(&meeting.lac)
        .map(|part| part.id)
        .collect()
}

/// Selects assignments for a meeting, falling back to all rows only for a sole meeting without parts.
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

/// Groups midweek notification rows by date with resolved titles and assignees.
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

/// Counts meetings per date to detect sole meetings.
fn meetings_per_date(meetings: &[Meeting]) -> HashMap<String, usize> {
    let mut per_date = HashMap::new();
    for meeting in meetings {
        *per_date.entry(meeting.date.clone()).or_insert(0) += 1;
    }
    per_date
}

/// Tracks which notification rows have been claimed while building meeting views.
struct EnrichState {
    /// Number of meetings on each date.
    per_date: HashMap<String, usize>,
    /// Part ids claimed per date by emitted meetings.
    claimed: HashMap<String, HashSet<i64>>,
    /// Dates whose assignments were claimed wholesale.
    took_all: HashSet<String>,
    /// Dates that have at least one emitted meeting.
    seen: HashSet<String>,
}

impl EnrichState {
    /// Builds a meeting view, claiming matching assignments for the date.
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

    /// Marks assignments for a date as claimed, wholesale when the meeting has no parts.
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

    /// Appends views for unclaimed assignments and dates without meetings.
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

/// Attaches midweek assignments to meetings, preserving unmatched assignments as extra views.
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

/// Builds weekend meeting assignment views with assignee names.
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

/// Builds privilege assignment views with assignee names.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{MeetingPart, PrivilegeAssignment, WMAssignment};

    fn user(id: i64, first: &str, last: &str, descriptor: &str) -> User {
        User {
            id,
            firstname: first.into(),
            lastname: last.into(),
            descriptor: descriptor.into(),
            ..User::default()
        }
    }

    fn notification(
        id: i64,
        date: &str,
        part: i64,
        kind: &str,
        status: &str,
        assignee: i64,
    ) -> Notification {
        Notification {
            id,
            date: date.into(),
            part,
            kind: kind.into(),
            status: status.into(),
            assignee,
            classroom: 1,
            ..Notification::default()
        }
    }

    fn meeting(date: &str, parts: &[(i64, &str)]) -> Meeting {
        Meeting {
            date: date.into(),
            lgroup: 7,
            tgw: parts
                .iter()
                .map(|(id, title)| MeetingPart {
                    id: *id,
                    title: (*title).into(),
                    ..MeetingPart::default()
                })
                .collect(),
            ..Meeting::default()
        }
    }

    fn assignment(part_id: i64) -> MMAssignmentView {
        MMAssignmentView {
            part_id,
            ..MMAssignmentView::default()
        }
    }

    #[test]
    fn user_names_fall_back_when_missing_or_blank() {
        let users = vec![
            user(1, "Ana", "Silva", "Ana S"),
            user(2, "Bruno", "Costa", ""),
            user(3, "", "", ""),
        ];
        assert_eq!(user_display_name(&users[0]), "Ana S");
        assert_eq!(user_display_name(&users[1]), "Bruno Costa");
        assert_eq!(user_display_name(&users[2]), "User 3");
        let index = index_users_by_id(&users);
        assert_eq!(lookup_user_name(&index, 1), "Ana S");
        assert_eq!(lookup_user_name(&index, 9), "User 9");
        assert_eq!(lookup_optional_user_name(&index, None), "");
        assert_eq!(lookup_optional_user_name(&index, Some(2)), "Bruno Costa");
        assert_eq!(lookup_optional_user_name(&index, Some(9)), "User 9");
    }

    #[test]
    fn friendly_and_midweek_names_cover_all_codes() {
        assert_eq!(friendly_type_name("ava"), "Audio/Video & Indicators");
        assert_eq!(friendly_type_name("video"), "Video");
        assert_eq!(friendly_type_name("console"), "Console");
        assert_eq!(friendly_type_name("mics"), "Microphone");
        assert_eq!(friendly_type_name("attendant"), "Attendant");
        assert_eq!(friendly_type_name("pubwit"), "Public Witnessing");
        assert_eq!(friendly_type_name("fm"), "Field Ministry Meeting");
        assert_eq!(friendly_type_name("custom"), "custom");
        assert_eq!(midweek_flag_name(10), "Bible Reading");
        assert_eq!(midweek_flag_name(11), "Bible Reading");
        assert_eq!(midweek_flag_name(20), "Speaker/Chairman");
        assert_eq!(midweek_flag_name(30), "Student");
        assert_eq!(midweek_flag_name(40), "Assistant");
        assert_eq!(midweek_flag_name(50), "Special Assignment");
        assert_eq!(midweek_flag_name(60), "Other Assignment");
        assert_eq!(midweek_flag_name(99), "Assignment (flag 99)");
    }

    #[test]
    fn assignment_title_resolves_parts_flags_and_types() {
        let titles: HashMap<i64, String> = [
            (1, "Talk".to_string()),
            (2, String::new()),
            (3, "Part".to_string()),
        ]
        .into_iter()
        .collect();
        let first_row = notification(1, "2026-01-01", 1, "mm", "declined", 1);
        assert_eq!(assignment_title(&first_row, &titles), "Talk");
        let empty_title = notification(2, "2026-01-01", 2, "mm", "declined", 1);
        assert_eq!(
            assignment_title(&empty_title, &titles),
            "Assignment (flag 0)"
        );
        let with_flag = Notification {
            flag: 30,
            ..notification(3, "2026-01-01", 99, "mm", "declined", 1)
        };
        assert_eq!(assignment_title(&with_flag, &titles), "Student");
        let typed = notification(4, "2026-01-01", 99, "video", "declined", 1);
        assert_eq!(assignment_title(&typed, &titles), "Video");
        let no_titles = HashMap::new();
        assert_eq!(
            assignment_title(&first_row, &no_titles),
            "Assignment (flag 0)"
        );
    }

    #[test]
    fn has_substitute_checks_matching_slot_and_status() {
        let declined = notification(1, "2026-01-01", 1, "mm", "declined", 10);
        assert!(!has_substitute(std::slice::from_ref(&declined), &declined));
        let different_date = notification(2, "2026-01-02", 1, "mm", "pending", 11);
        assert!(!has_substitute(&[different_date], &declined));
        let different_part = notification(3, "2026-01-01", 2, "mm", "pending", 11);
        assert!(!has_substitute(&[different_part], &declined));
        let different_kind = notification(4, "2026-01-01", 1, "ava", "pending", 11);
        assert!(!has_substitute(&[different_kind], &declined));
        let different_classroom = Notification {
            classroom: 2,
            ..notification(5, "2026-01-01", 1, "mm", "pending", 11)
        };
        assert!(!has_substitute(&[different_classroom], &declined));
        let same_assignee = notification(6, "2026-01-01", 1, "mm", "pending", 10);
        assert!(!has_substitute(&[same_assignee], &declined));
        let still_declined = notification(7, "2026-01-01", 1, "mm", "declined", 11);
        assert!(!has_substitute(&[still_declined], &declined));
        let pending = notification(8, "2026-01-01", 1, "mm", "pending", 11);
        let complete = notification(9, "2026-01-01", 1, "mm", "complete", 12);
        assert!(has_substitute(&[pending], &declined));
        assert!(has_substitute(&[complete], &declined));
    }

    #[test]
    fn enrich_declined_filters_and_marks_substitutes() {
        let users: HashMap<i64, User> = HashMap::from([(1, user(1, "Ana", "Silva", "Ana"))]);
        let notifications = vec![
            notification(1, "2026-01-01", 4, "mm", "declined", 1),
            notification(2, "2026-01-01", 4, "mm", "pending", 2),
            notification(3, "2026-01-02", 5, "ava", "confirmed", 1),
        ];
        let rows = enrich_declined_notifications(&notifications, &users, None);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].assignment, "Assignment (flag 0)");
        assert_eq!(rows[0].assignee_name, "Ana");
        assert!(rows[0].substitute_assigned);
        let titles: HashMap<i64, String> = HashMap::from([(4, "Talk".to_string())]);
        let with_titles = enrich_declined_notifications(&notifications, &users, Some(&titles));
        assert_eq!(with_titles[0].assignment, "Talk");
    }

    #[test]
    fn enrich_views_resolve_assignees() {
        let users: HashMap<i64, User> = HashMap::from([(1, user(1, "Ana", "Silva", "Ana"))]);
        let attendants = vec![
            AVAttendant {
                id: 1,
                kind: "ava".into(),
                assignee: Some(1),
                slot: 2,
                date: "2026-01-01".into(),
                status: "ok".into(),
                extra: true,
                confirmed: true,
                published: true,
                ..AVAttendant::default()
            },
            AVAttendant {
                id: 2,
                kind: "video".into(),
                assignee: None,
                ..AVAttendant::default()
            },
        ];
        let av = enrich_av_attendants(&attendants, &users);
        assert_eq!(av[0].assignee_name, "Ana");
        assert!(av[0].extra && av[0].confirmed && av[0].published);
        assert_eq!(av[1].assignee_name, "");

        let wm_rows = vec![
            WMAssignment {
                id: 3,
                role: "chairman".into(),
                assignee: Some(1),
                status: "ok".into(),
                date: "2026-01-02".into(),
                extra: true,
                confirmed: true,
                published: true,
                ..WMAssignment::default()
            },
            WMAssignment {
                id: 4,
                role: "reader".into(),
                assignee: None,
                ..WMAssignment::default()
            },
        ];
        let wm = enrich_wm_assignments(&wm_rows, &users);
        assert_eq!(wm[0].assignee_name, "Ana");
        assert!(wm[0].extra && wm[0].confirmed && wm[0].published);
        assert_eq!(wm[1].assignee_name, "");

        let privileges = vec![
            PrivilegeAssignment {
                id: 5,
                kind: "elder".into(),
                assignee: Some(1),
                status: "ok".into(),
                date: "2026-01-03".into(),
                confirmed: true,
                published: true,
            },
            PrivilegeAssignment {
                id: 6,
                kind: "ms".into(),
                assignee: None,
                ..PrivilegeAssignment::default()
            },
        ];
        let out = enrich_privileges(&privileges, &users);
        assert_eq!(out[0].assignee_name, "Ana");
        assert!(out[0].confirmed && out[0].published);
        assert_eq!(out[1].assignee_name, "");
    }

    #[test]
    fn assignments_for_meeting_filters_and_falls_back() {
        let rows = vec![assignment(1), assignment(2)];
        let empty = HashSet::new();
        assert_eq!(assignments_for_meeting(Some(&rows), &empty, true), rows);
        assert_eq!(assignments_for_meeting(Some(&rows), &empty, false).len(), 0);
        assert_eq!(assignments_for_meeting(None, &empty, true).len(), 0);
        let parts: HashSet<i64> = HashSet::from([2]);
        let filtered = assignments_for_meeting(Some(&rows), &parts, false);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].part_id, 2);
    }

    #[test]
    fn enrich_meetings_preserves_unmatched_assignments() {
        let users: HashMap<i64, User> = HashMap::from([(1, user(1, "Ana", "Silva", "Ana"))]);
        let meetings = vec![meeting("2026-01-04", &[(1, "Opening")])];
        let notifications = vec![
            notification(1, "2026-01-04", 1, "mm", "ok", 1),
            notification(2, "2026-01-04", 2, "mm", "ok", 1),
            notification(3, "2026-01-05", 3, "mm", "ok", 1),
            notification(4, "2026-01-04", 4, "ava", "ok", 1),
        ];
        let views = enrich_meetings_with_assignments(&meetings, &notifications, &users);
        assert_eq!(views.len(), 3);
        assert_eq!(views[0].assignments.len(), 1);
        assert_eq!(views[0].assignments[0].part_id, 1);
        assert_eq!(views[1].date, "2026-01-04");
        assert_eq!(views[1].assignments[0].part_id, 2);
        assert_eq!(views[2].date, "2026-01-05");
        assert_eq!(views[2].assignments[0].part_id, 3);
    }

    #[test]
    fn enrich_meetings_handles_sole_and_duplicate_empty_meetings() {
        let users = HashMap::new();
        let meetings = vec![
            meeting("2026-01-08", &[]),
            meeting("2026-01-10", &[]),
            meeting("2026-01-10", &[]),
            meeting("2026-01-11", &[]),
        ];
        let notifications = vec![
            notification(1, "2026-01-08", 9, "mm", "ok", 1),
            notification(2, "2026-01-10", 9, "mm", "ok", 1),
        ];
        let views = enrich_meetings_with_assignments(&meetings, &notifications, &users);
        assert_eq!(views.len(), 5);
        assert_eq!(views[0].assignments.len(), 1);
        assert_eq!(views[3].assignments.len(), 0);
        assert_eq!(views[4].date, "2026-01-10");
        assert_eq!(views[4].assignments.len(), 1);
    }

    #[test]
    fn assignments_by_date_accepts_blank_and_midweek_kinds() {
        let users = HashMap::new();
        let titles = HashMap::new();
        let notifications = vec![
            notification(1, "2026-01-01", 1, "", "ok", 1),
            notification(2, "2026-01-01", 2, "mm", "ok", 1),
            notification(3, "2026-01-01", 3, "ava", "ok", 1),
        ];
        let by_date = assignments_by_date(&notifications, &titles, &users);
        assert_eq!(by_date.get("2026-01-01").map(Vec::len), Some(2));
    }

    #[test]
    fn enrich_meetings_skips_fully_claimed_dates() {
        let users = HashMap::new();
        let meetings = vec![meeting("2026-01-07", &[(4, "Part")])];
        let notifications = vec![notification(1, "2026-01-07", 4, "mm", "ok", 1)];
        let views = enrich_meetings_with_assignments(&meetings, &notifications, &users);
        assert_eq!(views.len(), 1);
        assert_eq!(views[0].assignments.len(), 1);
    }

    #[test]
    fn build_wm_schedule_sorts_same_date_by_role() {
        let users: HashMap<i64, User> = HashMap::from([(1, user(1, "Ana", "Silva", "Ana"))]);
        let attendants = vec![
            AVAttendant {
                kind: "b".into(),
                date: "2026-01-01".into(),
                assignee: Some(1),
                ..AVAttendant::default()
            },
            AVAttendant {
                kind: "a".into(),
                date: "2026-01-01".into(),
                assignee: None,
                ..AVAttendant::default()
            },
        ];
        let parts = vec![WeekendNotification {
            date: "2026-01-01".into(),
            part: 5,
            assignee: Some(1),
            ..WeekendNotification::default()
        }];
        let entries = build_wm_schedule(&attendants, &parts, &users);
        let roles: Vec<&str> = entries.iter().map(|entry| entry.role.as_str()).collect();
        assert_eq!(roles, vec!["a", "b", "weekend_part"]);
        assert_eq!(entries[0].source, "av_attendant");
        assert_eq!(entries[2].source, "notifications/fm");
        assert_eq!(entries[2].part_id, 5);
        assert_eq!(entries[2].assignee_name, "Ana");
    }
}
