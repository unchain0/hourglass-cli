package cartimport

import (
	"os"
	"strings"
	"testing"

	"hourglass-rejections-rpa/src/services/hourglass"
)

func TestDesiredRejectsOverlappingRanges(t *testing.T) {
	locations, users := fixture()
	cases := []struct {
		name string
		rows []Row
		want int
	}{
		{"interseção parcial", []Row{
			row(2, "Local Exemplo 2", "02/12/2026", "05:45", "07:30", "Pessoa Exemplo A", ""),
			row(3, "Local Exemplo 2", "02/12/2026", "07:00", "09:30", "Pessoa Exemplo B", ""),
		}, 1},
		{"interseção total", []Row{
			row(2, "Local Exemplo 2", "02/12/2026", "08:00", "12:00", "Pessoa Exemplo A", ""),
			row(3, "Local Exemplo 2", "02/12/2026", "09:00", "10:00", "Pessoa Exemplo B", ""),
		}, 1},
		{"intervalos iguais", []Row{
			row(2, "Local Exemplo 2", "02/12/2026", "08:00", "10:00", "Pessoa Exemplo A", ""),
			row(3, "Local Exemplo 2", "02/12/2026", "08:00", "10:00", "Pessoa Exemplo B", ""),
		}, 1},
		{"intervalos que encostam", []Row{
			row(2, "Local Exemplo 2", "02/12/2026", "08:00", "10:00", "Pessoa Exemplo A", ""),
			row(3, "Local Exemplo 2", "02/12/2026", "10:00", "12:00", "Pessoa Exemplo B", ""),
		}, 0},
		{"locais diferentes", []Row{
			row(2, "Local Exemplo 1", "02/12/2026", "08:00", "10:00", "Pessoa Exemplo A", ""),
			row(3, "Local Exemplo 2", "02/12/2026", "08:00", "10:00", "Pessoa Exemplo B", ""),
		}, 0},
		{"linhas sem publicador", []Row{
			row(2, "Local Exemplo 2", "02/12/2026", "08:00", "10:00", "", ""),
			row(3, "Local Exemplo 2", "02/12/2026", "09:00", "11:00", "", ""),
		}, 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entries, problems := Desired(tc.rows, locations, users)
			if len(problems) != tc.want {
				t.Fatalf("expected %d problem(s), got %v", tc.want, problemMessages(problems))
			}
			if len(entries) == 0 {
				t.Fatal("entries must still be listed for review")
			}
			if tc.want == 0 {
				return
			}
			text := problems[0].String()
			for _, want := range []string{
				"conflito de horário", "02/12/2026", "Local Exemplo 2",
				tc.rows[1].Start + "-" + tc.rows[1].End, tc.rows[0].Start + "-" + tc.rows[0].End,
				"linha 2",
			} {
				if !strings.Contains(text, want) {
					t.Fatalf("problem %q should mention %q", text, want)
				}
			}
			if !strings.Contains(text, "Pessoa Exemplo") && !strings.Contains(text, "sem publicador") {
				t.Fatalf("problem %q should name the publishers", text)
			}
		})
	}
}

func TestBuildSurfacesOverlapProblems(t *testing.T) {
	locations, users := fixture()
	plan := Build([]Row{
		row(2, "Local Exemplo 2", "02/12/2026", "06:00", "09:00", "Pessoa Exemplo A", ""),
		row(3, "Local Exemplo 2", "02/12/2026", "08:00", "10:00", "Pessoa Exemplo B", ""),
	}, locations, users, nil)

	if plan.OK() {
		t.Fatal("plan with overlapping ranges must not be applicable")
	}
	if !strings.Contains(problemMessages(plan.Problems), "conflito de horário") {
		t.Fatalf("unexpected problems: %v", problemMessages(plan.Problems))
	}
}

func TestOverlapProblemsSkipUnknownLocations(t *testing.T) {
	locations, users := fixture()
	_, problems := Desired([]Row{
		row(2, "Inexistente", "02/12/2026", "08:00", "10:00", "Pessoa Exemplo A", ""),
		row(3, "Inexistente", "02/12/2026", "09:00", "11:00", "Pessoa Exemplo B", ""),
	}, locations, users)

	if len(problems) != 2 {
		t.Fatalf("expected one problem per unresolved row, got %v", problemMessages(problems))
	}
	if strings.Contains(problemMessages(problems), "conflito") {
		t.Fatalf("unresolved locations must not be reported as a time conflict: %v", problemMessages(problems))
	}
}

// TestRealSpreadsheetReportsTenOverlaps mirrors the December 2026 sheet that was
// applied with overlapping times: 10 conflicts across 5 dates. Names are
// anonymised; every date, location, time and pairing is unchanged.
func TestRealSpreadsheetReportsTenOverlaps(t *testing.T) {
	source, err := os.Open("testdata/cart-2026-12-overlap.csv")
	if err != nil {
		t.Fatalf("open fixture: %v", err)
	}
	defer func() { _ = source.Close() }()

	rows, err := Parse(source)
	if err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	_, problems := Desired(rows, sheetLocations(rows), sheetUsers(rows))
	if len(problems) != 10 {
		t.Fatalf("expected 10 conflicts, got %d: %v", len(problems), problemMessages(problems))
	}

	dates := make(map[string]int)
	pairs := make(map[string]int)
	for _, problem := range problems {
		message := problem.String()
		for _, date := range []string{"02/12/2026", "09/12/2026", "16/12/2026", "23/12/2026", "30/12/2026"} {
			if strings.Contains(message, date) {
				dates[date]++
			}
		}
		switch {
		case strings.Contains(message, "05:45-07:30") && strings.Contains(message, "07:00-09:30"):
			pairs["05:45-07:30 x 07:00-09:30"]++
		case strings.Contains(message, "07:00-09:30") && strings.Contains(message, "07:30-09:00"):
			pairs["07:00-09:30 x 07:30-09:00"]++
		}
		if strings.Contains(message, "05:45-07:30") && strings.Contains(message, "07:30-09:00") {
			t.Fatalf("touching ranges must not conflict: %q", message)
		}
	}

	if len(dates) != 5 {
		t.Fatalf("expected conflicts on 5 dates, got %v", dates)
	}
	for date := range dates {
		if dates[date] != 2 {
			t.Fatalf("expected 2 conflicts on %s, got %d", date, dates[date])
		}
	}
	want := map[string]int{"05:45-07:30 x 07:00-09:30": 5, "07:00-09:30 x 07:30-09:00": 5}
	for pair, count := range want {
		if pairs[pair] != count {
			t.Fatalf("expected %d %s conflicts, got %d (%v)", count, pair, pairs[pair], pairs)
		}
	}
}

func sheetLocations(rows []Row) []hourglass.PWLocation {
	seen := make(map[string]bool, len(rows))
	locations := make([]hourglass.PWLocation, 0)
	for _, row := range rows {
		if seen[row.Location] {
			continue
		}
		seen[row.Location] = true
		locations = append(locations, hourglass.PWLocation{ID: len(locations) + 1, Name: row.Location})
	}
	return locations
}

func sheetUsers(rows []Row) []hourglass.User {
	seen := make(map[string]bool, len(rows))
	users := make([]hourglass.User, 0)
	for _, row := range rows {
		for _, name := range []string{row.Publisher1, row.Publisher2} {
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			users = append(users, hourglass.User{ID: 100 + len(users), Descriptor: name})
		}
	}
	return users
}

func problemMessages(problems []Problem) string {
	texts := make([]string, 0, len(problems))
	for _, problem := range problems {
		texts = append(texts, problem.String())
	}
	return strings.Join(texts, "\n")
}
