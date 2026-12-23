package concordia

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/WillBeebe/concordia/internal/faricodec"
	"github.com/WillBeebe/concordia/internal/faridomain"
	"github.com/WillBeebe/concordia/internal/farimath"
)

func TestStudyDigestCanonicalJSONParity(t *testing.T) {
	study := StudyDefinition{
		Schema:           StudySchema,
		StudyID:          "parity-study_01.v2",
		Title:            "Escaping <tag> & \"quotes\" \\ slash\nline\t\r\x08\x0c\u2028\u2029 😀",
		MetricName:       "latency_ms",
		ValueColumn:      "latency",
		DecimalPlaces:    4,
		Unit:             "<ms&us>",
		MinSamplesPerLab: 3,
		MinLabs:          2,
	}

	gotDigest, err := study.Digest()
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}

	rawJSON, err := json.Marshal(struct {
		Schema           string `json:"schema"`
		StudyID          string `json:"study_id"`
		Title            string `json:"title"`
		MetricName       string `json:"metric_name"`
		ValueColumn      string `json:"value_column"`
		DecimalPlaces    int    `json:"decimal_places"`
		Unit             string `json:"unit"`
		MinSamplesPerLab int64  `json:"min_samples_per_lab"`
		MinLabs          int    `json:"min_labs"`
	}{
		Schema:           study.Schema,
		StudyID:          study.StudyID,
		Title:            study.Title,
		MetricName:       study.MetricName,
		ValueColumn:      study.ValueColumn,
		DecimalPlaces:    study.DecimalPlaces,
		Unit:             study.Unit,
		MinSamplesPerLab: study.MinSamplesPerLab,
		MinLabs:          study.MinLabs,
	})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	h := sha256.New()
	_, _ = h.Write([]byte("concordia:study-digest:v1\n"))
	_, _ = h.Write(rawJSON)
	wantDigest := "sha256:" + hex.EncodeToString(h.Sum(nil))
	if gotDigest != wantDigest {
		pre := faridomain.CanonicalStudyPreimage(study.toFariInput())
		t.Fatalf("Digest mismatch:\n got: %s\nwant: %s\n fari: %q\n   go: %q", gotDigest, wantDigest, pre.Payload, "concordia:study-digest:v1\n"+string(rawJSON))
	}
}

func TestFariMathDecimalEdgeCases(t *testing.T) {
	if _, err := parseScaledDecimal("12.34", -1); !errors.Is(err, ErrInvalidStudy) {
		t.Fatalf("negative decimal_places: got %v, want ErrInvalidStudy", err)
	}
	if _, err := parseScaledDecimal("12.34", 7); !errors.Is(err, ErrInvalidStudy) {
		t.Fatalf("excess decimal_places: got %v, want ErrInvalidStudy", err)
	}
	if _, err := parseScaledDecimal("   ", 2); !errors.Is(err, ErrInvalidCSV) {
		t.Fatalf("blank value: got %v, want ErrInvalidCSV", err)
	}
	if _, err := parseScaledDecimal("1..2", 2); !errors.Is(err, ErrInvalidCSV) {
		t.Fatalf("double dot: got %v, want ErrInvalidCSV", err)
	}
	if _, err := parseScaledDecimal("1e3", 2); !errors.Is(err, ErrInvalidCSV) {
		t.Fatalf("scientific notation: got %v, want ErrInvalidCSV", err)
	}
	minVal, err := parseScaledDecimal("-9223372036854775808", 0)
	if err != nil || minVal != math.MinInt64 {
		t.Fatalf("MinInt64 parse = (%d, %v), want (%d, nil)", minVal, err, math.MinInt64)
	}
	if got := formatScaledInt64(math.MinInt64, 0); got != "-9223372036854775808" {
		t.Fatalf("formatScaledInt64(MinInt64, 0) = %q", got)
	}
	if got := formatScaledInt64(math.MinInt64, 2); got != "-92233720368547758.08" {
		t.Fatalf("formatScaledInt64(MinInt64, 2) = %q", got)
	}
	if !farimath.RoundtripScaledOk(-123456, 4) {
		t.Fatalf("RoundtripScaledOk failed")
	}
}

func TestFariCodecEscapedKeysDepthAndFloats(t *testing.T) {
	// Escaped duplicate key ("study_id" and "\u0073tudy_id") must be rejected.
	escDup := []byte(`{"schema":"concordia.study/v1","study_id":"s1","\u0073tudy_id":"s2","metric_name":"m","value_column":"v","decimal_places":0,"min_samples_per_lab":1,"min_labs":1}`)
	if _, err := DecodeStudyJSON(escDup); !errors.Is(err, ErrInvalidStudy) {
		t.Fatalf("escaped duplicate key: got %v, want ErrInvalidStudy", err)
	}

	// Non-integer float in integer field must be rejected.
	floatDP := []byte(`{"schema":"concordia.study/v1","study_id":"s1","metric_name":"m","value_column":"v","decimal_places":2.0,"min_samples_per_lab":1,"min_labs":1}`)
	if _, err := DecodeStudyJSON(floatDP); !errors.Is(err, ErrInvalidStudy) {
		t.Fatalf("float in decimal_places: got %v, want ErrInvalidStudy", err)
	}

	// Surrogate pair and \uXXXX escape unmarshaling in StudyDefinition.Title.
	withSurr := []byte(`{"schema":"concordia.study/v1","study_id":"s1","title":"hi-\ud83d\ude00-\u0041","metric_name":"m","value_column":"v","decimal_places":0,"min_samples_per_lab":1,"min_labs":1}`)
	s, err := DecodeStudyJSON(withSurr)
	if err != nil {
		t.Fatalf("DecodeStudyJSON with surrogate pair: %v", err)
	}
	if s.Title != "hi-😀-A" {
		t.Fatalf("Title = %q, want %q", s.Title, "hi-😀-A")
	}

	// Nesting depth boundary: 64 nested arrays allowed, 65 nested arrays rejected.
	depth64 := strings.Repeat("[", 64) + "1" + strings.Repeat("]", 64)
	if res := faricodec.ValidateStrictJson(depth64, true, true, true, 64); !res.Ok {
		t.Fatalf("depth 64 rejected unexpectedly: %s", res.Message)
	}
	depth65 := strings.Repeat("[", 65) + "1" + strings.Repeat("]", 65)
	if res := faricodec.ValidateStrictJson(depth65, true, true, true, 64); res.Ok {
		t.Fatalf("depth 65 unexpectedly accepted")
	}

	// Verify domain helper parity directly.
	if !faridomain.CohortTwoLabsSortedOk() || !faridomain.CohortDuplicateLabRejected() || !faridomain.SampleAccumOverflowDetected() {
		t.Fatalf("faridomain cohort invariants failed")
	}
}
