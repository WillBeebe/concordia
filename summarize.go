package concordia

import (
	"crypto/ed25519"
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/WillBeebe/concordia/internal/faridomain"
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
	prep, err := faridomain.TryPrepareSummarizeInputs(r != nil, study.toFariInput(), labID, len(priv) == ed25519.PrivateKeySize)
	if err != nil {
		return LabSummary{}, fmt.Errorf("%w: %v", ErrInvalidSummary, err)
	}
	if !prep.Ok {
		return LabSummary{}, fariErr(prep.ErrKind, prep.Message)
	}
	digest, err := study.Digest()
	if err != nil {
		return LabSummary{}, err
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
	colRes, err := faridomain.TryLocateCsvValueColumn(header, study.ValueColumn)
	if err != nil {
		return LabSummary{}, fmt.Errorf("%w: %v", ErrInvalidCSV, err)
	}
	if !colRes.Ok {
		return LabSummary{}, fariErr(colRes.ErrKind, colRes.Message)
	}
	colIdx := int(colRes.ColIdx)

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

		step, err := faridomain.TryAccumulateSampleStep(count, sumScaled, val, rowNum)
		if err != nil {
			return LabSummary{}, fmt.Errorf("%w: %v", ErrOverflow, err)
		}
		if !step.Ok {
			return LabSummary{}, fariErr(step.ErrKind, step.Message)
		}
		count = step.NextCount
		sumScaled = step.NextSum
	}

	fin := faridomain.FinalizeSampleCount(count, study.MinSamplesPerLab)
	if !fin.Ok {
		return LabSummary{}, fariErr(fin.ErrKind, fin.Message)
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
