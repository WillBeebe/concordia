package concordia

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testClock() time.Time {
	return time.Date(2026, 12, 13, 15, 0, 0, 0, time.UTC)
}

func makeTestStudy() StudyDefinition {
	return StudyDefinition{
		Schema:           StudySchema,
		StudyID:          "study-2026-01",
		Title:            "Multi-Lab Score",
		MetricName:       "score",
		ValueColumn:      "score",
		DecimalPlaces:    2,
		Unit:             "pts",
		MinSamplesPerLab: 3,
		MinLabs:          2,
	}
}

type testLab struct {
	id   string
	priv ed25519.PrivateKey
	pin  PinnedLabKey
}

func makeTestLabs(t *testing.T, ids ...string) (map[string]testLab, Keyring) {
	t.Helper()
	labs := make(map[string]testLab, len(ids))
	kr := Keyring{
		Schema: KeyringSchema,
		Labs:   make([]PinnedLabKey, 0, len(ids)),
	}
	for _, id := range ids {
		pf, pin, err := GenerateLabKey(id)
		if err != nil {
			t.Fatalf("GenerateLabKey(%q): %v", id, err)
		}
		priv, err := pf.ParsePrivateKey()
		if err != nil {
			t.Fatalf("ParsePrivateKey(%q): %v", id, err)
		}
		labs[id] = testLab{id: id, priv: priv, pin: pin}
		kr.Labs = append(kr.Labs, pin)
	}
	return labs, kr
}

func makeCSV(col string, vals ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "patient_id,%s,notes\n", col)
	for i, v := range vals {
		fmt.Fprintf(&b, "SECRET-PATIENT-%04d,%s,private-note-%d\n", i+1, v, i+1)
	}
	return b.String()
}

func TestWeightedAggregationUnequalCohorts(t *testing.T) {
	study := makeTestStudy()
	labs, kr := makeTestLabs(t, "lab-small", "lab-large", "lab-neg")

	// lab-small: n=3, values 100.00 -> sum=300.00, mean=100.00
	sSmall, err := SummarizeCSV(
		strings.NewReader(makeCSV("score", "95.00", "100.00", "105.00")),
		study, "lab-small", labs["lab-small"].priv, SummarizeOptions{Now: testClock},
	)
	if err != nil {
		t.Fatalf("summarize lab-small: %v", err)
	}

	// lab-large: n=9, values mean=10.00 -> sum=90.00
	sLarge, err := SummarizeCSV(
		strings.NewReader(makeCSV("score", "8.25", "9.00", "9.50", "10.00", "10.00", "10.00", "10.50", "11.00", "11.75")),
		study, "lab-large", labs["lab-large"].priv, SummarizeOptions{Now: testClock},
	)
	if err != nil {
		t.Fatalf("summarize lab-large: %v", err)
	}

	// lab-neg: n=4, negative values -> sum=-30.00, mean=-7.50
	sNeg, err := SummarizeCSV(
		strings.NewReader(makeCSV("score", "-10.50", "-9.50", "-5.00", "-5.00")),
		study, "lab-neg", labs["lab-neg"].priv, SummarizeOptions{Now: testClock},
	)
	if err != nil {
		t.Fatalf("summarize lab-neg: %v", err)
	}

	// Combined: n = 3 + 9 + 4 = 16; sum = 300 + 90 - 30 = 360.00 -> exact weighted mean = 22.5
	// Unweighted mean of means = (100 + 10 - 7.5) / 3 = 34.166667
	res, err := Aggregate(study, kr, []LabSummary{sSmall, sLarge, sNeg}, AggregateOptions{MinLabs: 3})
	if err != nil {
		t.Fatalf("Aggregate: %v", err)
	}

	if res.LabCount != 3 {
		t.Fatalf("LabCount = %d, want 3", res.LabCount)
	}
	if res.TotalCount != 16 {
		t.Fatalf("TotalCount = %d, want 16", res.TotalCount)
	}
	if res.TotalSumScaled != 36000 {
		t.Fatalf("TotalSumScaled = %d, want 36000", res.TotalSumScaled)
	}
	if res.TotalSumDecimal != "360.00" {
		t.Fatalf("TotalSumDecimal = %q, want 360.00", res.TotalSumDecimal)
	}
	if res.WeightedMeanDecimal != "22.5" {
		t.Fatalf("WeightedMeanDecimal = %q, want 22.5", res.WeightedMeanDecimal)
	}
	if math.Abs(res.WeightedMean-22.5) > 1e-12 {
		t.Fatalf("WeightedMean = %v, want 22.5", res.WeightedMean)
	}
	if res.UnweightedMeanDecimal != "34.166667" {
		t.Fatalf("UnweightedMeanDecimal = %q, want 34.166667", res.UnweightedMeanDecimal)
	}
	if res.DifferentialPrivacyUsed {
		t.Fatalf("DifferentialPrivacyUsed must be false")
	}
	if res.DisclosureNotice == "" {
		t.Fatalf("DisclosureNotice must be non-empty")
	}
	// Contributions must be deterministically sorted by LabID.
	if res.Labs[0].LabID != "lab-large" || res.Labs[1].LabID != "lab-neg" || res.Labs[2].LabID != "lab-small" {
		t.Fatalf("unexpected lab ordering: %+v", res.Labs)
	}
}

func TestNoRawRowsLeakIntoSummaryOrErrors(t *testing.T) {
	study := makeTestStudy()
	labs, _ := makeTestLabs(t, "lab-a")

	csvData := makeCSV("score", "12.34", "56.78", "90.12")
	summary, err := SummarizeCSV(strings.NewReader(csvData), study, "lab-a", labs["lab-a"].priv, SummarizeOptions{Now: testClock})
	if err != nil {
		t.Fatalf("SummarizeCSV: %v", err)
	}
	encoded, err := json.Marshal(summary)
	if err != nil {
		t.Fatalf("Marshal summary: %v", err)
	}
	for _, forbidden := range []string{"SECRET-PATIENT", "private-note", "12.34", "56.78", "90.12"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("summary leaked raw data %q: %s", forbidden, string(encoded))
		}
	}

	// Malformed cell must not leak its raw value into the error message.
	badCSV := "patient_id,score\nSECRET-PII-999,SENSITIVE-TOKEN-XYZ\n"
	_, err = SummarizeCSV(strings.NewReader(badCSV), study, "lab-a", labs["lab-a"].priv, SummarizeOptions{Now: testClock})
	if !errors.Is(err, ErrInvalidCSV) {
		t.Fatalf("expected ErrInvalidCSV, got %v", err)
	}
	if strings.Contains(err.Error(), "SENSITIVE-TOKEN-XYZ") || strings.Contains(err.Error(), "SECRET-PII-999") {
		t.Fatalf("error leaked raw CSV cell content: %v", err)
	}

	// Smuggled unknown JSON fields (e.g. raw_rows) must be rejected by strict decoding.
	var obj map[string]any
	if err := json.Unmarshal(encoded, &obj); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	obj["raw_rows"] = []string{"SECRET-PATIENT-0001"}
	smuggled, _ := json.Marshal(obj)
	if _, err := DecodeSummaryJSON(smuggled); !errors.Is(err, ErrInvalidSummary) {
		t.Fatalf("expected ErrInvalidSummary for unknown field, got %v", err)
	}
}

func TestStudyDigestSensitivity(t *testing.T) {
	base := makeTestStudy()
	baseDigest, err := base.Digest()
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	again, err := base.Digest()
	if err != nil || again != baseDigest {
		t.Fatalf("Digest not deterministic: %q vs %q (%v)", baseDigest, again, err)
	}

	mutations := []struct {
		name string
		edit func(*StudyDefinition)
	}{
		{"study_id", func(s *StudyDefinition) { s.StudyID = "study-2026-02" }},
		{"title", func(s *StudyDefinition) { s.Title = "Changed Title" }},
		{"metric_name", func(s *StudyDefinition) { s.MetricName = "other_metric" }},
		{"value_column", func(s *StudyDefinition) { s.ValueColumn = "other_col" }},
		{"decimal_places", func(s *StudyDefinition) { s.DecimalPlaces = 3 }},
		{"unit", func(s *StudyDefinition) { s.Unit = "ms" }},
		{"min_samples_per_lab", func(s *StudyDefinition) { s.MinSamplesPerLab = 4 }},
		{"min_labs", func(s *StudyDefinition) { s.MinLabs = 3 }},
	}

	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			mod := base
			tc.edit(&mod)
			d, err := mod.Digest()
			if err != nil {
				t.Fatalf("Digest(%s): %v", tc.name, err)
			}
			if d == baseDigest {
				t.Fatalf("mutating %s did not change definition digest", tc.name)
			}
		})
	}
}

func TestRejectDuplicateLab(t *testing.T) {
	study := makeTestStudy()
	labs, kr := makeTestLabs(t, "lab-a", "lab-b")

	sA, err := SummarizeCSV(strings.NewReader(makeCSV("score", "10", "20", "30")), study, "lab-a", labs["lab-a"].priv, SummarizeOptions{Now: testClock})
	if err != nil {
		t.Fatalf("summarize lab-a: %v", err)
	}
	sB, err := SummarizeCSV(strings.NewReader(makeCSV("score", "40", "50", "60")), study, "lab-b", labs["lab-b"].priv, SummarizeOptions{Now: testClock})
	if err != nil {
		t.Fatalf("summarize lab-b: %v", err)
	}

	_, err = Aggregate(study, kr, []LabSummary{sA, sA, sB}, AggregateOptions{})
	if !errors.Is(err, ErrDuplicateLab) {
		t.Fatalf("expected ErrDuplicateLab, got %v", err)
	}
}

func TestRejectTamperingAndUnpinnedKeys(t *testing.T) {
	study := makeTestStudy()
	labs, kr := makeTestLabs(t, "lab-a", "lab-b")
	rogueLabs, _ := makeTestLabs(t, "lab-rogue", "lab-a")

	sA, err := SummarizeCSV(strings.NewReader(makeCSV("score", "10", "20", "30")), study, "lab-a", labs["lab-a"].priv, SummarizeOptions{Now: testClock})
	if err != nil {
		t.Fatalf("summarize lab-a: %v", err)
	}
	sB, err := SummarizeCSV(strings.NewReader(makeCSV("score", "40", "50", "60")), study, "lab-b", labs["lab-b"].priv, SummarizeOptions{Now: testClock})
	if err != nil {
		t.Fatalf("summarize lab-b: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(LabSummary) LabSummary
		want   error
	}{
		{"tamper sum_scaled", func(s LabSummary) LabSummary { s.SumScaled += 1; return s }, ErrInvalidSignature},
		{"tamper count", func(s LabSummary) LabSummary { s.Count += 1; return s }, ErrInvalidSignature},
		{"tamper definition_digest", func(s LabSummary) LabSummary { s.DefinitionDigest = "sha256:0000"; return s }, ErrInvalidSignature},
		{"tamper study_id", func(s LabSummary) LabSummary { s.StudyID = "other"; return s }, ErrInvalidSignature},
		{"tamper created_at", func(s LabSummary) LabSummary { s.CreatedAt = "2027-01-01T00:00:00Z"; return s }, ErrInvalidSignature},
		{"tamper key_id", func(s LabSummary) LabSummary { s.KeyID = "ed25519:deadbeefdeadbeef"; return s }, ErrInvalidSignature},
		{"corrupt signature", func(s LabSummary) LabSummary { s.Signature = "AAAA"; return s }, ErrInvalidSignature},
		{"swap lab_id to another pinned lab", func(s LabSummary) LabSummary { s.LabID = "lab-b"; return s }, ErrInvalidSignature},
		{"unpinned lab", func(s LabSummary) LabSummary {
			u, _ := SummarizeCSV(strings.NewReader(makeCSV("score", "1", "2", "3")), study, "lab-rogue", rogueLabs["lab-rogue"].priv, SummarizeOptions{Now: testClock})
			return u
		}, ErrUnknownLab},
		{"wrong key signing for pinned lab", func(s LabSummary) LabSummary {
			u, _ := SummarizeCSV(strings.NewReader(makeCSV("score", "1", "2", "3")), study, "lab-a", rogueLabs["lab-a"].priv, SummarizeOptions{Now: testClock})
			return u
		}, ErrInvalidSignature},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mod := tc.mutate(sA)
			_, err := Aggregate(study, kr, []LabSummary{mod, sB}, AggregateOptions{})
			if !errors.Is(err, tc.want) {
				t.Fatalf("%s: got %v, want %v", tc.name, err, tc.want)
			}
		})
	}
}

func TestRejectIncompatibleDefinition(t *testing.T) {
	study := makeTestStudy()
	labs, kr := makeTestLabs(t, "lab-a", "lab-b")

	sA, err := SummarizeCSV(strings.NewReader(makeCSV("score", "10", "20", "30")), study, "lab-a", labs["lab-a"].priv, SummarizeOptions{Now: testClock})
	if err != nil {
		t.Fatalf("summarize lab-a: %v", err)
	}

	otherStudy := study
	otherStudy.MetricName = "different_metric"
	sBWrongMetric, err := SummarizeCSV(strings.NewReader(makeCSV("score", "40", "50", "60")), otherStudy, "lab-b", labs["lab-b"].priv, SummarizeOptions{Now: testClock})
	if err != nil {
		t.Fatalf("summarize lab-b otherStudy: %v", err)
	}

	_, err = Aggregate(study, kr, []LabSummary{sA, sBWrongMetric}, AggregateOptions{})
	if !errors.Is(err, ErrIncompatibleDefinition) {
		t.Fatalf("expected ErrIncompatibleDefinition, got %v", err)
	}

	// Different decimal_places also fails.
	otherScale := study
	otherScale.DecimalPlaces = 0
	sBWrongScale, err := SummarizeCSV(strings.NewReader(makeCSV("score", "40", "50", "60")), otherScale, "lab-b", labs["lab-b"].priv, SummarizeOptions{Now: testClock})
	if err != nil {
		t.Fatalf("summarize lab-b otherScale: %v", err)
	}
	_, err = Aggregate(study, kr, []LabSummary{sA, sBWrongScale}, AggregateOptions{})
	if !errors.Is(err, ErrIncompatibleDefinition) {
		t.Fatalf("expected ErrIncompatibleDefinition for decimal_places mismatch, got %v", err)
	}
}

func TestRejectOverflowLocalAndAggregate(t *testing.T) {
	intStudy := StudyDefinition{
		Schema:           StudySchema,
		StudyID:          "study-int-overflow",
		MetricName:       "raw_int",
		ValueColumn:      "val",
		DecimalPlaces:    0,
		MinSamplesPerLab: 2,
		MinLabs:          2,
	}
	labs, kr := makeTestLabs(t, "lab-a", "lab-b")

	// 1. Local positive sum overflow.
	posOverflowCSV := makeCSV("val", "9223372036854775807", "1")
	if _, err := SummarizeCSV(strings.NewReader(posOverflowCSV), intStudy, "lab-a", labs["lab-a"].priv, SummarizeOptions{Now: testClock}); !errors.Is(err, ErrOverflow) {
		t.Fatalf("local positive sum overflow: got %v, want ErrOverflow", err)
	}

	// 2. Local negative sum overflow.
	negOverflowCSV := makeCSV("val", "-9223372036854775808", "-1")
	if _, err := SummarizeCSV(strings.NewReader(negOverflowCSV), intStudy, "lab-a", labs["lab-a"].priv, SummarizeOptions{Now: testClock}); !errors.Is(err, ErrOverflow) {
		t.Fatalf("local negative sum overflow: got %v, want ErrOverflow", err)
	}

	// 3. Local parse scaling overflow.
	decStudy := makeTestStudy()
	scaleOverflowCSV := makeCSV("score", "92233720368547758.08", "1", "1")
	if _, err := SummarizeCSV(strings.NewReader(scaleOverflowCSV), decStudy, "lab-a", labs["lab-a"].priv, SummarizeOptions{Now: testClock}); !errors.Is(err, ErrOverflow) {
		t.Fatalf("local scale overflow: got %v, want ErrOverflow", err)
	}

	// 4. Aggregate positive sum overflow across two valid signed labs.
	sA, err := SummarizeCSV(strings.NewReader(makeCSV("val", "9223372036854775800", "5")), intStudy, "lab-a", labs["lab-a"].priv, SummarizeOptions{Now: testClock})
	if err != nil {
		t.Fatalf("summarize lab-a: %v", err)
	}
	sB, err := SummarizeCSV(strings.NewReader(makeCSV("val", "10", "5")), intStudy, "lab-b", labs["lab-b"].priv, SummarizeOptions{Now: testClock})
	if err != nil {
		t.Fatalf("summarize lab-b: %v", err)
	}
	if _, err := Aggregate(intStudy, kr, []LabSummary{sA, sB}, AggregateOptions{}); !errors.Is(err, ErrOverflow) {
		t.Fatalf("aggregate positive sum overflow: got %v, want ErrOverflow", err)
	}

	// 5. Aggregate negative sum overflow across two valid signed labs.
	sANeg, err := SummarizeCSV(strings.NewReader(makeCSV("val", "-9223372036854775800", "-5")), intStudy, "lab-a", labs["lab-a"].priv, SummarizeOptions{Now: testClock})
	if err != nil {
		t.Fatalf("summarize lab-a neg: %v", err)
	}
	sBNeg, err := SummarizeCSV(strings.NewReader(makeCSV("val", "-10", "-5")), intStudy, "lab-b", labs["lab-b"].priv, SummarizeOptions{Now: testClock})
	if err != nil {
		t.Fatalf("summarize lab-b neg: %v", err)
	}
	if _, err := Aggregate(intStudy, kr, []LabSummary{sANeg, sBNeg}, AggregateOptions{}); !errors.Is(err, ErrOverflow) {
		t.Fatalf("aggregate negative sum overflow: got %v, want ErrOverflow", err)
	}

	// 6. Aggregate count overflow (even if sum is 0).
	digest, _ := intStudy.Digest()
	countA := LabSummary{
		Schema:           SummarySchema,
		StudyID:          intStudy.StudyID,
		DefinitionDigest: digest,
		LabID:            "lab-a",
		Count:            math.MaxInt64 - 1,
		SumScaled:        0,
		DecimalPlaces:    0,
		CreatedAt:        testClock().Format(time.RFC3339),
	}
	_ = countA.Sign(labs["lab-a"].priv)
	countB := LabSummary{
		Schema:           SummarySchema,
		StudyID:          intStudy.StudyID,
		DefinitionDigest: digest,
		LabID:            "lab-b",
		Count:            10,
		SumScaled:        0,
		DecimalPlaces:    0,
		CreatedAt:        testClock().Format(time.RFC3339),
	}
	_ = countB.Sign(labs["lab-b"].priv)
	if _, err := Aggregate(intStudy, kr, []LabSummary{countA, countB}, AggregateOptions{}); !errors.Is(err, ErrOverflow) {
		t.Fatalf("aggregate count overflow: got %v, want ErrOverflow", err)
	}
}

func TestRejectTooSmallSamplesAndTooFewLabs(t *testing.T) {
	study := makeTestStudy() // MinSamplesPerLab=3, MinLabs=2
	labs, kr := makeTestLabs(t, "lab-a", "lab-b", "lab-c")

	// 1. Local summarization rejects too-small sample (< 3).
	if _, err := SummarizeCSV(strings.NewReader(makeCSV("score", "10", "20")), study, "lab-a", labs["lab-a"].priv, SummarizeOptions{Now: testClock}); !errors.Is(err, ErrSampleTooSmall) {
		t.Fatalf("local small sample: got %v, want ErrSampleTooSmall", err)
	}

	// 2. Aggregator rejects validly signed summary whose count is below study.MinSamplesPerLab.
	sA, err := SummarizeCSV(strings.NewReader(makeCSV("score", "10", "20", "30")), study, "lab-a", labs["lab-a"].priv, SummarizeOptions{Now: testClock})
	if err != nil {
		t.Fatalf("summarize lab-a: %v", err)
	}
	digest, _ := study.Digest()
	tinyB := LabSummary{
		Schema:           SummarySchema,
		StudyID:          study.StudyID,
		DefinitionDigest: digest,
		LabID:            "lab-b",
		Count:            2,
		SumScaled:        4000,
		DecimalPlaces:    study.DecimalPlaces,
		CreatedAt:        testClock().Format(time.RFC3339),
	}
	if err := tinyB.Sign(labs["lab-b"].priv); err != nil {
		t.Fatalf("sign tinyB: %v", err)
	}
	if _, err := Aggregate(study, kr, []LabSummary{sA, tinyB}, AggregateOptions{}); !errors.Is(err, ErrSampleTooSmall) {
		t.Fatalf("aggregate small sample: got %v, want ErrSampleTooSmall", err)
	}

	// 3. Aggregator MinSamplesPerLab override raises floor above study threshold.
	sB, err := SummarizeCSV(strings.NewReader(makeCSV("score", "10", "20", "30")), study, "lab-b", labs["lab-b"].priv, SummarizeOptions{Now: testClock})
	if err != nil {
		t.Fatalf("summarize lab-b: %v", err)
	}
	if _, err := Aggregate(study, kr, []LabSummary{sA, sB}, AggregateOptions{MinSamplesPerLab: 5}); !errors.Is(err, ErrSampleTooSmall) {
		t.Fatalf("aggregate min-samples override: got %v, want ErrSampleTooSmall", err)
	}

	// 4. Too few labs (1 < study.MinLabs=2).
	if _, err := Aggregate(study, kr, []LabSummary{sA}, AggregateOptions{}); !errors.Is(err, ErrTooFewLabs) {
		t.Fatalf("aggregate too few labs: got %v, want ErrTooFewLabs", err)
	}

	// 5. Too few labs against aggregator policy override (2 < opts.MinLabs=3).
	if _, err := Aggregate(study, kr, []LabSummary{sA, sB}, AggregateOptions{MinLabs: 3}); !errors.Is(err, ErrTooFewLabs) {
		t.Fatalf("aggregate min-labs override: got %v, want ErrTooFewLabs", err)
	}
}

func TestKeyringAndCSVValidation(t *testing.T) {
	study := makeTestStudy()
	labs, kr := makeTestLabs(t, "lab-a", "lab-b")

	// Duplicate lab_id in keyring rejected.
	dupIDKr := Keyring{Schema: KeyringSchema, Labs: []PinnedLabKey{kr.Labs[0], kr.Labs[0]}}
	if _, err := dupIDKr.ValidateAndMap(); !errors.Is(err, ErrInvalidKeyring) {
		t.Fatalf("expected ErrInvalidKeyring for duplicate lab_id, got %v", err)
	}

	// Shared public key across distinct lab IDs rejected.
	reusedPub := kr.Labs[0]
	reusedPub.LabID = "lab-clone"
	dupPubKr := Keyring{Schema: KeyringSchema, Labs: []PinnedLabKey{kr.Labs[0], reusedPub}}
	if _, err := dupPubKr.ValidateAndMap(); !errors.Is(err, ErrInvalidKeyring) {
		t.Fatalf("expected ErrInvalidKeyring for shared public key, got %v", err)
	}

	// Missing column in CSV rejected.
	if _, err := SummarizeCSV(strings.NewReader("patient_id,other\n1,10\n2,20\n3,30\n"), study, "lab-a", labs["lab-a"].priv, SummarizeOptions{}); !errors.Is(err, ErrInvalidCSV) {
		t.Fatalf("missing column: got %v, want ErrInvalidCSV", err)
	}

	// Duplicate target column in CSV rejected.
	if _, err := SummarizeCSV(strings.NewReader("score,score\n10,20\n30,40\n50,60\n"), study, "lab-a", labs["lab-a"].priv, SummarizeOptions{}); !errors.Is(err, ErrInvalidCSV) {
		t.Fatalf("duplicate column: got %v, want ErrInvalidCSV", err)
	}

	// Excess fractional digits rejected.
	if _, err := SummarizeCSV(strings.NewReader(makeCSV("score", "1.234", "2.00", "3.00")), study, "lab-a", labs["lab-a"].priv, SummarizeOptions{}); !errors.Is(err, ErrInvalidCSV) {
		t.Fatalf("excess decimals: got %v, want ErrInvalidCSV", err)
	}

	// Fractional digits rejected when decimal_places == 0.
	intStudy := study
	intStudy.DecimalPlaces = 0
	if _, err := SummarizeCSV(strings.NewReader(makeCSV("score", "1.5", "2", "3")), intStudy, "lab-a", labs["lab-a"].priv, SummarizeOptions{}); !errors.Is(err, ErrInvalidCSV) {
		t.Fatalf("fraction with decimal_places=0: got %v, want ErrInvalidCSV", err)
	}
}

func TestStrictJSONRejectsDuplicateCaseVariantAndInvalidUTF8(t *testing.T) {
	// Duplicate exact key in StudyDefinition.
	dupExact := []byte(`{
		"schema":"concordia.study/v1",
		"study_id":"s1",
		"metric_name":"m",
		"value_column":"v",
		"decimal_places":0,
		"min_samples_per_lab":10,
		"min_labs":3,
		"min_labs":1
	}`)
	if _, err := DecodeStudyJSON(dupExact); !errors.Is(err, ErrInvalidStudy) {
		t.Fatalf("duplicate exact key: got %v, want ErrInvalidStudy", err)
	}

	// Case-variant duplicate key overriding threshold.
	dupCase := []byte(`{
		"schema":"concordia.study/v1",
		"study_id":"s1",
		"metric_name":"m",
		"value_column":"v",
		"decimal_places":0,
		"min_samples_per_lab":10,
		"Min_Samples_Per_Lab":1,
		"min_labs":2
	}`)
	if _, err := DecodeStudyJSON(dupCase); !errors.Is(err, ErrInvalidStudy) {
		t.Fatalf("case-variant duplicate key: got %v, want ErrInvalidStudy", err)
	}

	// Non-lowercase key even without duplicate.
	mixedCase := []byte(`{
		"schema":"concordia.study/v1",
		"study_id":"s1",
		"metric_name":"m",
		"value_column":"v",
		"decimal_places":0,
		"min_samples_per_lab":10,
		"Min_Labs":2
	}`)
	if _, err := DecodeStudyJSON(mixedCase); !errors.Is(err, ErrInvalidStudy) {
		t.Fatalf("mixed-case key: got %v, want ErrInvalidStudy", err)
	}

	// Nested case-variant duplicate key inside Keyring.labs[].
	_, pin, err := GenerateLabKey("lab-a")
	if err != nil {
		t.Fatalf("GenerateLabKey: %v", err)
	}
	nestedDup := []byte(fmt.Sprintf(`{
		"schema":"concordia.keyring/v1",
		"labs":[{
			"lab_id":"lab-a",
			"Lab_ID":"lab-b",
			"public_key_base64":%q
		}]
	}`, pin.PublicKey))
	if _, err := DecodeKeyringJSON(nestedDup); !errors.Is(err, ErrInvalidKeyring) {
		t.Fatalf("nested duplicate key in keyring: got %v, want ErrInvalidKeyring", err)
	}

	// Invalid UTF-8 bytes in JSON.
	badUTF8 := []byte("{\"schema\":\"concordia.study/v1\",\"study_id\":\"s1\",\"title\":\"\xff\xfe\",\"metric_name\":\"m\",\"value_column\":\"v\",\"decimal_places\":0,\"min_samples_per_lab\":1,\"min_labs\":1}")
	if _, err := DecodeStudyJSON(badUTF8); !errors.Is(err, ErrInvalidStudy) {
		t.Fatalf("invalid UTF-8 JSON: got %v, want ErrInvalidStudy", err)
	}
}

func TestWriteJSONFileExclusive(t *testing.T) {
	dir := t.TempDir()

	// Fresh file created with exact 0600 mode.
	freshPath := filepath.Join(dir, "fresh.key.json")
	if err := WriteJSONFileExclusive(freshPath, map[string]string{"k": "v"}, 0o600); err != nil {
		t.Fatalf("WriteJSONFileExclusive fresh: %v", err)
	}
	info, err := os.Lstat(freshPath)
	if err != nil {
		t.Fatalf("Lstat fresh: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("fresh mode = %04o, want 0600", info.Mode().Perm())
	}

	// Existing 0644 regular file refused; contents and mode preserved.
	existingPath := filepath.Join(dir, "existing.json")
	origContent := "preserve-existing-0644"
	if err := os.WriteFile(existingPath, []byte(origContent), 0o644); err != nil {
		t.Fatalf("write existing: %v", err)
	}
	if err := os.Chmod(existingPath, 0o644); err != nil {
		t.Fatalf("chmod existing: %v", err)
	}
	if err := WriteJSONFileExclusive(existingPath, map[string]string{"secret": "leaked"}, 0o600); !errors.Is(err, ErrPathExists) {
		t.Fatalf("expected ErrPathExists for existing file, got %v", err)
	}
	gotBytes, err := os.ReadFile(existingPath)
	if err != nil || string(gotBytes) != origContent {
		t.Fatalf("existing file mutated: got %q (%v), want %q", string(gotBytes), err, origContent)
	}
	if st, err := os.Lstat(existingPath); err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("existing file mode mutated: got %v (%v), want 0644", st.Mode().Perm(), err)
	}

	// Symlink to existing 0644 file refused; target preserved.
	linkPath := filepath.Join(dir, "link.json")
	if err := os.Symlink(existingPath, linkPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if err := WriteJSONFileExclusive(linkPath, map[string]string{"secret": "leaked"}, 0o600); !errors.Is(err, ErrPathExists) {
		t.Fatalf("expected ErrPathExists for symlink, got %v", err)
	}
	gotBytes, err = os.ReadFile(existingPath)
	if err != nil || string(gotBytes) != origContent {
		t.Fatalf("symlink target mutated: got %q (%v)", string(gotBytes), err)
	}

	// Dangling symlink refused; target not created.
	danglingTarget := filepath.Join(dir, "never-created.json")
	danglingLink := filepath.Join(dir, "dangling.json")
	if err := os.Symlink(danglingTarget, danglingLink); err != nil {
		t.Fatalf("Symlink dangling: %v", err)
	}
	if err := WriteJSONFileExclusive(danglingLink, map[string]string{"secret": "leaked"}, 0o600); !errors.Is(err, ErrPathExists) {
		t.Fatalf("expected ErrPathExists for dangling symlink, got %v", err)
	}
	if _, err := os.Lstat(danglingTarget); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dangling symlink target should not exist, got err=%v", err)
	}
}

func TestRejectOmittedOrNullZeroValuedFields(t *testing.T) {
	// Exact Astra #126 repro: values 1 and -1 at decimal_places 0 yield
	// genuine sum_scaled=0 and decimal_places=0. Deleting either field or
	// setting either to null must be rejected before signature verification.
	study := StudyDefinition{
		Schema:           StudySchema,
		StudyID:          "study-zero-fields",
		MetricName:       "delta",
		ValueColumn:      "v",
		DecimalPlaces:    0,
		MinSamplesPerLab: 2,
		MinLabs:          1,
	}
	labs, kr := makeTestLabs(t, "lab-a")
	summary, err := SummarizeCSV(
		strings.NewReader(makeCSV("v", "1", "-1")),
		study, "lab-a", labs["lab-a"].priv, SummarizeOptions{Now: testClock},
	)
	if err != nil {
		t.Fatalf("SummarizeCSV(1, -1): %v", err)
	}
	if summary.SumScaled != 0 || summary.DecimalPlaces != 0 {
		t.Fatalf("expected sum_scaled=0 and decimal_places=0, got %+v", summary)
	}
	validJSON, err := json.Marshal(summary)
	if err != nil {
		t.Fatalf("Marshal valid summary: %v", err)
	}
	decoded, err := DecodeSummaryJSON(validJSON)
	if err != nil {
		t.Fatalf("DecodeSummaryJSON valid control: %v", err)
	}
	if err := VerifySummary(study, kr, decoded, 0); err != nil {
		t.Fatalf("VerifySummary valid control: %v", err)
	}

	mutateSummary := func(t *testing.T, fn func(map[string]any)) []byte {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal(validJSON, &m); err != nil {
			t.Fatalf("unmarshal map: %v", err)
		}
		fn(m)
		out, err := json.Marshal(m)
		if err != nil {
			t.Fatalf("marshal mutated map: %v", err)
		}
		return out
	}

	cases := []struct {
		name string
		fn   func(map[string]any)
	}{
		{"omit sum_scaled", func(m map[string]any) { delete(m, "sum_scaled") }},
		{"null sum_scaled", func(m map[string]any) { m["sum_scaled"] = nil }},
		{"omit decimal_places", func(m map[string]any) { delete(m, "decimal_places") }},
		{"null decimal_places", func(m map[string]any) { m["decimal_places"] = nil }},
		{"omit count", func(m map[string]any) { delete(m, "count") }},
		{"null count", func(m map[string]any) { m["count"] = nil }},
		{"omit signature", func(m map[string]any) { delete(m, "signature") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := mutateSummary(t, tc.fn)
			if _, err := DecodeSummaryJSON(raw); !errors.Is(err, ErrInvalidSummary) {
				t.Fatalf("%s: got %v, want ErrInvalidSummary", tc.name, err)
			}
		})
	}

	// StudyDefinition must also reject omitted or null decimal_places.
	studyJSON, _ := json.Marshal(study)
	for _, tc := range []struct {
		name string
		fn   func(map[string]any)
	}{
		{"study omit decimal_places", func(m map[string]any) { delete(m, "decimal_places") }},
		{"study null decimal_places", func(m map[string]any) { m["decimal_places"] = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var m map[string]any
			_ = json.Unmarshal(studyJSON, &m)
			tc.fn(m)
			raw, _ := json.Marshal(m)
			if _, err := DecodeStudyJSON(raw); !errors.Is(err, ErrInvalidStudy) {
				t.Fatalf("%s: got %v, want ErrInvalidStudy", tc.name, err)
			}
		})
	}
}

func TestExactRationalMeanAndRoundingFlagAtSixDecimalPlaces(t *testing.T) {
	// Exact Astra #126 display repro: at decimal_places=6, values 0.000001, 0, 0
	// have exact mean 1/3000000; 6-place display rounds to "0", so exact ratio
	// and rounded flag must expose the non-zero fraction unambiguously.
	study := StudyDefinition{
		Schema:           StudySchema,
		StudyID:          "study-six-places",
		MetricName:       "tiny_rate",
		ValueColumn:      "rate",
		DecimalPlaces:    6,
		MinSamplesPerLab: 3,
		MinLabs:          1,
	}
	labs, kr := makeTestLabs(t, "lab-tiny", "lab-zero")

	sTiny, err := SummarizeCSV(
		strings.NewReader(makeCSV("rate", "0.000001", "0", "0")),
		study, "lab-tiny", labs["lab-tiny"].priv, SummarizeOptions{Now: testClock},
	)
	if err != nil {
		t.Fatalf("SummarizeCSV tiny: %v", err)
	}
	res, err := Aggregate(study, kr, []LabSummary{sTiny}, AggregateOptions{})
	if err != nil {
		t.Fatalf("Aggregate tiny: %v", err)
	}
	if res.TotalCount != 3 || res.TotalSumScaled != 1 || res.TotalSumDecimal != "0.000001" {
		t.Fatalf("unexpected totals: %+v", res)
	}
	if res.MeanDecimalPlaces != MeanDisplayDecimalPlaces {
		t.Fatalf("MeanDecimalPlaces = %d, want %d", res.MeanDecimalPlaces, MeanDisplayDecimalPlaces)
	}
	if res.WeightedMeanDecimal != "0" || !res.WeightedMeanDecimalRounded {
		t.Fatalf("expected 6-place display rounded=true (decimal=%q, rounded=%v)", res.WeightedMeanDecimal, res.WeightedMeanDecimalRounded)
	}
	if res.WeightedMeanExactRatio != "1/3000000" {
		t.Fatalf("WeightedMeanExactRatio = %q, want 1/3000000", res.WeightedMeanExactRatio)
	}
	if len(res.Labs) != 1 || res.Labs[0].MeanExactRatio != "1/3000000" || !res.Labs[0].MeanDecimalRounded {
		t.Fatalf("unexpected lab exact ratio/rounding: %+v", res.Labs)
	}

	// Contrast with true exact zero (0, 0, 0): ratio is 0/1 and not rounded.
	sZero, err := SummarizeCSV(
		strings.NewReader(makeCSV("rate", "0", "0", "0")),
		study, "lab-zero", labs["lab-zero"].priv, SummarizeOptions{Now: testClock},
	)
	if err != nil {
		t.Fatalf("SummarizeCSV zero: %v", err)
	}
	resZero, err := Aggregate(study, kr, []LabSummary{sZero}, AggregateOptions{})
	if err != nil {
		t.Fatalf("Aggregate zero: %v", err)
	}
	if resZero.WeightedMeanExactRatio != "0/1" || resZero.WeightedMeanDecimalRounded {
		t.Fatalf("true zero should be exact 0/1 with rounded=false, got ratio=%q rounded=%v", resZero.WeightedMeanExactRatio, resZero.WeightedMeanDecimalRounded)
	}
}
