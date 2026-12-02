// Package cartimport turns a public witnessing spreadsheet into validated
// Hourglass slots. It never writes to the API; it produces a plan the caller
// can review and, once the write contract is confirmed, send.
package cartimport

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"hourglass-rejections-rpa/src/services/hourglass"
)

// Columns are the spreadsheet headers, in order.
var Columns = []string{"local", "data", "inicio", "fim", "publicador1", "publicador2"}

const dateLayoutBR = "02/01/2006"

// Row is one spreadsheet line with its original values.
type Row struct {
	Line       int
	Location   string
	Date       time.Time
	Start      string
	End        string
	Publisher1 string
	Publisher2 string
}

// Entry is one publisher assignment ready to be reviewed.
type Entry struct {
	Line          int
	LocationID    int
	LocationName  string
	Datetime      time.Time
	DurationHours float64
	PublisherID   int
	PublisherName string
}

// Problem blocks the whole import until it is fixed.
type Problem struct {
	Line    int
	Message string
}

func (p Problem) String() string {
	if p.Line == 0 {
		return p.Message
	}
	return fmt.Sprintf("linha %d: %s", p.Line, p.Message)
}

// Plan is the validated preview of an import.
type Plan struct {
	Entries  []Entry
	Problems []Problem
}

// OK reports whether the plan can be applied.
func (p Plan) OK() bool { return len(p.Problems) == 0 && len(p.Entries) > 0 }

// Parse reads the spreadsheet, validating structure and formats.
func Parse(source io.Reader) ([]Row, error) {
	reader := csv.NewReader(source)
	reader.FieldsPerRecord = -1
	reader.TrimLeadingSpace = true

	records, err := reader.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("planilha inválida: %w", err)
	}
	if len(records) == 0 {
		return nil, errors.New("planilha vazia")
	}
	if err := checkHeader(records[0]); err != nil {
		return nil, err
	}

	rows := make([]Row, 0, len(records)-1)
	problems := make([]string, 0)
	for index, record := range records[1:] {
		line := index + 2
		if blank(record) {
			continue
		}
		row, err := parseRow(line, record)
		if err != nil {
			problems = append(problems, fmt.Sprintf("linha %d: %v", line, err))
			continue
		}
		rows = append(rows, row)
	}
	if len(problems) > 0 {
		return nil, errors.New(strings.Join(problems, "\n"))
	}
	if len(rows) == 0 {
		return nil, errors.New("planilha sem linhas de programação")
	}
	return rows, nil
}

func checkHeader(record []string) error {
	if len(record) < len(Columns) {
		return fmt.Errorf("cabeçalho deve ser: %s", strings.Join(Columns, ","))
	}
	for i, column := range Columns {
		got := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(record[i], "\ufeff")))
		if got != column {
			return fmt.Errorf("coluna %d deve ser %q, encontrado %q", i+1, column, record[i])
		}
	}
	return nil
}

func parseRow(line int, record []string) (Row, error) {
	for len(record) < len(Columns) {
		record = append(record, "")
	}
	values := make([]string, len(Columns))
	for i := range Columns {
		values[i] = strings.TrimSpace(record[i])
	}
	for i, name := range Columns[:4] {
		if values[i] == "" {
			return Row{}, fmt.Errorf("campo %q vazio", name)
		}
	}
	date, err := parseDate(values[1])
	if err != nil {
		return Row{}, err
	}
	start, err := parseClock(values[2])
	if err != nil {
		return Row{}, fmt.Errorf("início: %w", err)
	}
	end, err := parseClock(values[3])
	if err != nil {
		return Row{}, fmt.Errorf("fim: %w", err)
	}
	if !end.After(start) {
		return Row{}, errors.New("fim deve ser depois do início")
	}

	return Row{
		Line:       line,
		Location:   values[0],
		Date:       date,
		Start:      start.Format("15:04"),
		End:        end.Format("15:04"),
		Publisher1: values[4],
		Publisher2: values[5],
	}, nil
}

func parseDate(value string) (time.Time, error) {
	for _, layout := range []string{dateLayoutBR, time.DateOnly} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed, nil
		}
	}
	return time.Time{}, fmt.Errorf("data %q inválida, use dd/mm/aaaa", value)
}

func parseClock(value string) (time.Time, error) {
	for _, layout := range []string{"15:04", "15h04", "15:04:05"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed, nil
		}
	}
	return time.Time{}, fmt.Errorf("horário %q inválido, use hh:mm", value)
}

func blank(record []string) bool {
	for _, value := range record {
		if strings.TrimSpace(value) != "" {
			return false
		}
	}
	return true
}

// overlapKey identifies one location's day. Only rows that share both may
// conflict: the same time at another location is a valid parallel schedule.
type overlapKey struct {
	location int
	date     string
}

type rowSpan struct {
	row      Row
	location hourglass.PWLocation
	start    time.Time
	end      time.Time
}

// overlapProblems reports rows whose time ranges intersect on the same location
// and date. Ranges that only touch (one ends when the other starts) stay valid.
func overlapProblems(rows []Row, locations []hourglass.PWLocation) []Problem {
	groups, order := groupSpans(rows, locations)
	var problems []Problem
	for _, key := range order {
		problems = append(problems, conflictProblems(groups[key])...)
	}
	sort.SliceStable(problems, func(i, j int) bool { return problems[i].Line < problems[j].Line })
	return problems
}

func groupSpans(rows []Row, locations []hourglass.PWLocation) (map[overlapKey][]rowSpan, []overlapKey) {
	groups := make(map[overlapKey][]rowSpan, len(rows))
	order := make([]overlapKey, 0, len(rows))
	for _, row := range rows {
		location, problem := resolveLocation(row, locations)
		if problem != nil {
			continue
		}
		key := overlapKey{location: location.ID, date: row.Date.Format(time.DateOnly)}
		if _, seen := groups[key]; !seen {
			order = append(order, key)
		}
		groups[key] = append(groups[key], rowSpan{
			row:      row,
			location: location,
			start:    clockTime(row.Start),
			end:      clockTime(row.End),
		})
	}
	return groups, order
}

func conflictProblems(spans []rowSpan) []Problem {
	var problems []Problem
	for first := range spans {
		for later := first + 1; later < len(spans); later++ {
			if spans[first].start.Before(spans[later].end) && spans[later].start.Before(spans[first].end) {
				problems = append(problems, overlapProblem(spans[first], spans[later]))
			}
		}
	}
	return problems
}

func overlapProblem(earlier, later rowSpan) Problem {
	return Problem{later.row.Line, fmt.Sprintf(
		"conflito de horário em %s em %s: %s-%s (%s) sobrepõe %s-%s (%s, linha %d)",
		later.location.Name, later.row.Date.Format(dateLayoutBR),
		later.row.Start, later.row.End, rowPublishers(later.row),
		earlier.row.Start, earlier.row.End, rowPublishers(earlier.row), earlier.row.Line)}
}

// clockTime reads an HH:MM row time. Parse already validated these values.
func clockTime(value string) time.Time {
	parsed, _ := time.Parse("15:04", value)
	return parsed
}

func rowPublishers(row Row) string {
	names := make([]string, 0, 2)
	for _, name := range []string{row.Publisher1, row.Publisher2} {
		if name != "" {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return "sem publicador"
	}
	return strings.Join(names, ", ")
}

// Build resolves names against Hourglass and reports every blocking problem.
func Build(rows []Row, locations []hourglass.PWLocation, users []hourglass.User, existing []hourglass.PWSlot) Plan {
	builder := planBuilder{
		plan:      Plan{Problems: overlapProblems(rows, locations)},
		locations: locations,
		users:     users,
		taken:     make(map[string]struct{}, len(existing)),
		seen:      make(map[string]int),
		busy:      make(map[string]int),
	}
	for _, slot := range existing {
		builder.taken[slotKey(slot.LocationID, slot.Datetime)] = struct{}{}
	}
	for _, row := range rows {
		builder.addRow(row)
	}
	sort.SliceStable(builder.plan.Entries, func(i, j int) bool {
		if builder.plan.Entries[i].Datetime.Equal(builder.plan.Entries[j].Datetime) {
			return builder.plan.Entries[i].LocationName < builder.plan.Entries[j].LocationName
		}
		return builder.plan.Entries[i].Datetime.Before(builder.plan.Entries[j].Datetime)
	})
	return builder.plan
}

type planBuilder struct {
	plan      Plan
	locations []hourglass.PWLocation
	users     []hourglass.User
	taken     map[string]struct{}
	seen      map[string]int
	busy      map[string]int
}

func (b *planBuilder) addRow(row Row) {
	location, problem := resolveLocation(row, b.locations)
	if problem != nil {
		b.plan.Problems = append(b.plan.Problems, *problem)
		return
	}
	start, _ := time.Parse("15:04", row.Start)
	end, _ := time.Parse("15:04", row.End)
	datetime := time.Date(row.Date.Year(), row.Date.Month(), row.Date.Day(), start.Hour(), start.Minute(), 0, 0, time.UTC)
	duration := end.Sub(start).Hours()

	assigned := false
	for _, name := range []string{row.Publisher1, row.Publisher2} {
		if name == "" {
			continue
		}
		assigned = true
		b.addPublisher(row, location, datetime, duration, name)
	}
	if !assigned {
		b.plan.Entries = append(b.plan.Entries, Entry{
			Line:          row.Line,
			LocationID:    location.ID,
			LocationName:  location.Name,
			Datetime:      datetime,
			DurationHours: duration,
		})
	}
}

func (b *planBuilder) addPublisher(row Row, location hourglass.PWLocation, datetime time.Time, duration float64, name string) {
	publisher, problem := resolvePublisher(row.Line, name, b.users)
	if problem != nil {
		b.plan.Problems = append(b.plan.Problems, *problem)
		return
	}
	entryKey := fmt.Sprintf("%d|%s|%s|%d", location.ID, row.Date.Format(time.DateOnly), row.Start, publisher.ID)
	if first, duplicate := b.seen[entryKey]; duplicate {
		b.plan.Problems = append(b.plan.Problems, Problem{row.Line, fmt.Sprintf(
			"repetido: %s já tem %s em %s %s (linha %d)",
			location.Name, publisherName(publisher), row.Date.Format(dateLayoutBR), row.Start, first)})
		return
	}
	b.seen[entryKey] = row.Line

	if _, exists := b.taken[slotKey(location.ID, datetime.Format(time.RFC3339))]; exists {
		b.plan.Problems = append(b.plan.Problems, Problem{row.Line, fmt.Sprintf(
			"já existe programação em %s para %s %s", location.Name, row.Date.Format(dateLayoutBR), row.Start)})
	}

	busyKey := fmt.Sprintf("%d|%s|%s", publisher.ID, row.Date.Format(time.DateOnly), row.Start)
	if first, clash := b.busy[busyKey]; clash {
		b.plan.Problems = append(b.plan.Problems, Problem{row.Line, fmt.Sprintf(
			"%s já está escalado no mesmo horário (linha %d)", publisherName(publisher), first)})
		return
	}
	b.busy[busyKey] = row.Line

	b.plan.Entries = append(b.plan.Entries, Entry{
		Line:          row.Line,
		LocationID:    location.ID,
		LocationName:  location.Name,
		Datetime:      datetime,
		DurationHours: duration,
		PublisherID:   publisher.ID,
		PublisherName: publisherName(publisher),
	})
}

func slotKey(locationID int, datetime string) string {
	return fmt.Sprintf("%d|%s", locationID, datetime)
}

func resolveLocation(row Row, locations []hourglass.PWLocation) (hourglass.PWLocation, *Problem) {
	var matches []hourglass.PWLocation
	for _, location := range locations {
		if strings.EqualFold(strings.TrimSpace(location.Name), row.Location) {
			matches = append(matches, location)
		}
	}
	switch len(matches) {
	case 0:
		return hourglass.PWLocation{}, &Problem{row.Line, fmt.Sprintf("local %q não encontrado no Hourglass", row.Location)}
	case 1:
		if matches[0].Disabled {
			return hourglass.PWLocation{}, &Problem{row.Line, fmt.Sprintf("local %q está desativado", row.Location)}
		}
		return matches[0], nil
	default:
		return hourglass.PWLocation{}, &Problem{row.Line, fmt.Sprintf("local %q é ambíguo: %d cadastros", row.Location, len(matches))}
	}
}

func resolvePublisher(line int, name string, users []hourglass.User) (hourglass.User, *Problem) {
	var matches []hourglass.User
	for _, user := range users {
		if strings.EqualFold(publisherName(user), name) || strings.EqualFold(fullName(user), name) {
			matches = append(matches, user)
		}
	}
	switch len(matches) {
	case 0:
		return hourglass.User{}, &Problem{line, fmt.Sprintf("publicador %q não encontrado", name)}
	case 1:
		return matches[0], nil
	default:
		return hourglass.User{}, &Problem{line, fmt.Sprintf("publicador %q é ambíguo: %d cadastros", name, len(matches))}
	}
}

func publisherName(user hourglass.User) string {
	if name := strings.TrimSpace(hourglass.UserDisplayName(user)); name != "" {
		return name
	}
	return fullName(user)
}

func fullName(user hourglass.User) string {
	return fmt.Sprintf("%s %s", strings.TrimSpace(user.Firstname), strings.TrimSpace(user.Lastname))
}
