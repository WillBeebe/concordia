package concordia

import (
	"crypto/ed25519"
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"time"
)

// SummarizeOptions configures local CSV analysis.
type SummarizeOptions struct {
	// Now sets the summary timestamp (defaults to time.Now().UTC()).
	Now func() time.Time
}

// SummarizeCSV streams a local CSV reader, extracts study.ValueColumn, computes
// exact count and scaled sum with overflow protection, enforces study.MinSamplesPerLab,
// and returns a signed LabSummary. Raw rows are never retained in the summary or
// echoed in error messages.
func SummarizeCSV(r io.Reader, study StudyDefinition, labID string, priv ed25519.PrivateKey, opts SummarizeOptions) (LabSummary, error) {
	if r == nil {
		return LabSummary{}, fmt.Errorf("%w: nil CSV reader", ErrInvalidCSV)
	}
	digest, err := study.Digest()
	if err != nil {
		return LabSummary{}, err
	}
	if err := validateIdentifier("lab_id", labID); err != nil {
		return LabSummary{}, fmt.Errorf("%w: %v", ErrInvalidSummary, err)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return LabSummary{}, fmt.Errorf("%w: expected %d-byte Ed25519 private key", ErrInvalidKey, ed25519.PrivateKeySize)
	}

	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1 // validated explicitly against header width

	header, err := cr.Read()
	if err != nil {
		if err == io.EOF {
			return LabSummary{}, fmt.Errorf("%w: CSV is empty", ErrInvalidCSV)
		}
		return LabSummary{}, fmt.Errorf("%w: read header: %v", ErrInvalidCSV, err)
	}
	if len(header) == 0 {
		return LabSummary{}, fmt.Errorf("%w: empty header row", ErrInvalidCSV)
	}

	colIdx := -1
	for i, col := range header {
		if col == study.ValueColumn {
			if colIdx >= 0 {
				return LabSummary{}, fmt.Errorf("%w: duplicate column %q in CSV header", ErrInvalidCSV, study.ValueColumn)
			}
			colIdx = i
		}
	}
	if colIdx < 0 {
		return LabSummary{}, fmt.Errorf("%w: target column %q not found in CSV header", ErrInvalidCSV, study.ValueColumn)
	}

	var count int64
	var sumScaled int64
	rowNum := int64(1) // header is row 1; first data row is row 2

	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		rowNum++
		if err != nil {
			return LabSummary{}, fmt.Errorf("%w: row %d: CSV parse error", ErrInvalidCSV, rowNum)
		}
		if len(rec) != len(header) {
			return LabSummary{}, fmt.Errorf("%w: row %d: expected %d columns, got %d", ErrInvalidCSV, rowNum, len(header), len(rec))
		}

		val, err := parseScaledDecimal(rec[colIdx], study.DecimalPlaces)
		if err != nil {
			// Deliberately omit raw cell content from errors so local data never leaks.
			return LabSummary{}, fmt.Errorf("row %d: %w", rowNum, err)
		}

		nextCount, ok := addInt64Checked(count, 1)
		if !ok {
			return LabSummary{}, fmt.Errorf("%w: row %d: local sample count overflow", ErrOverflow, rowNum)
		}
		nextSum, ok := addInt64Checked(sumScaled, val)
		if !ok {
			return LabSummary{}, fmt.Errorf("%w: row %d: local sum overflow", ErrOverflow, rowNum)
		}
		count = nextCount
		sumScaled = nextSum
	}

	if count < study.MinSamplesPerLab {
		return LabSummary{}, fmt.Errorf("%w: local sample count %d is below study minimum %d", ErrSampleTooSmall, count, study.MinSamplesPerLab)
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	summary := LabSummary{
		Schema:           SummarySchema,
		StudyID:          study.StudyID,
		DefinitionDigest: digest,
		LabID:            labID,
		Count:            count,
		SumScaled:        sumScaled,
		DecimalPlaces:    study.DecimalPlaces,
		CreatedAt:        nowFn().UTC().Format(time.RFC3339),
	}
	if err := summary.Sign(priv); err != nil {
		return LabSummary{}, err
	}
	return summary, nil
}

// SummarizeCSVFile opens a local CSV file and executes SummarizeCSV.
func SummarizeCSVFile(csvPath string, study StudyDefinition, labID string, priv ed25519.PrivateKey, opts SummarizeOptions) (LabSummary, error) {
	f, err := os.Open(csvPath)
	if err != nil {
		return LabSummary{}, fmt.Errorf("open CSV file: %w", err)
	}
	defer f.Close()
	return SummarizeCSV(f, study, labID, priv, opts)
}
