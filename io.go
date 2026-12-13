package concordia

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

type ed25519PublicKey = ed25519.PublicKey

const maxJSONDepth = 64

// ErrPathExists is returned when exclusive file creation refuses to overwrite
// an existing file, directory, or symlink.
var ErrPathExists = errors.New("concordia: destination path already exists")

// validateStrictJSON rejects invalid UTF-8, excessive nesting depth, duplicate
// or case-variant JSON object keys (including nested objects), non-lowercase
// keys, and trailing tokens.
func validateStrictJSON(data []byte) error {
	if !utf8.Valid(data) {
		return errors.New("invalid UTF-8 in JSON input")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if err := validateJSONValue(dec, tok, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected trailing JSON content")
	}
	return nil
}

func validateJSONValue(dec *json.Decoder, tok json.Token, depth int) error {
	if depth > maxJSONDepth {
		return fmt.Errorf("JSON nesting depth exceeds maximum %d", maxJSONDepth)
	}
	if tok == nil {
		return errors.New("JSON null values are not allowed")
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return errors.New("expected string object key")
			}
			lower := strings.ToLower(key)
			if _, dup := seen[lower]; dup {
				return fmt.Errorf("duplicate or case-variant JSON key %q", key)
			}
			if key != lower {
				return fmt.Errorf("non-lowercase JSON key %q", key)
			}
			seen[lower] = struct{}{}

			valTok, err := dec.Token()
			if err != nil {
				return err
			}
			if err := validateJSONValue(dec, valTok, depth+1); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if endTok != json.Delim('}') {
			return errors.New("expected closing object brace")
		}
	case '[':
		for dec.More() {
			valTok, err := dec.Token()
			if err != nil {
				return err
			}
			if err := validateJSONValue(dec, valTok, depth+1); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if endTok != json.Delim(']') {
			return errors.New("expected closing array bracket")
		}
	}
	return nil
}

// decodeStrictJSON validates UTF-8 and recursive case-insensitive key uniqueness,
// then unmarshals a single JSON object while rejecting unknown fields (such as
// smuggled raw rows) and trailing non-whitespace tokens.
func decodeStrictJSON(data []byte, dst any) error {
	if err := validateStrictJSON(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("unexpected trailing JSON content")
	}
	return nil
}

type rawStudyDefinition struct {
	Schema           *string `json:"schema"`
	StudyID          *string `json:"study_id"`
	Title            *string `json:"title"`
	MetricName       *string `json:"metric_name"`
	ValueColumn      *string `json:"value_column"`
	DecimalPlaces    *int    `json:"decimal_places"`
	Unit             *string `json:"unit"`
	MinSamplesPerLab *int64  `json:"min_samples_per_lab"`
	MinLabs          *int    `json:"min_labs"`
}

// DecodeStudyJSON strictly parses and validates a StudyDefinition JSON payload,
// requiring all mandatory fields (including zero-valued decimal_places) to be
// explicitly present and non-null.
func DecodeStudyJSON(data []byte) (StudyDefinition, error) {
	var raw rawStudyDefinition
	if err := decodeStrictJSON(data, &raw); err != nil {
		return StudyDefinition{}, fmt.Errorf("%w: %v", ErrInvalidStudy, err)
	}
	if raw.Schema == nil || raw.StudyID == nil || raw.MetricName == nil || raw.ValueColumn == nil ||
		raw.DecimalPlaces == nil || raw.MinSamplesPerLab == nil || raw.MinLabs == nil {
		return StudyDefinition{}, fmt.Errorf("%w: missing required field (schema, study_id, metric_name, value_column, decimal_places, min_samples_per_lab, min_labs must all be present)", ErrInvalidStudy)
	}
	s := StudyDefinition{
		Schema:           *raw.Schema,
		StudyID:          *raw.StudyID,
		MetricName:       *raw.MetricName,
		ValueColumn:      *raw.ValueColumn,
		DecimalPlaces:    *raw.DecimalPlaces,
		MinSamplesPerLab: *raw.MinSamplesPerLab,
		MinLabs:          *raw.MinLabs,
	}
	if raw.Title != nil {
		s.Title = *raw.Title
	}
	if raw.Unit != nil {
		s.Unit = *raw.Unit
	}
	if err := s.Validate(); err != nil {
		return StudyDefinition{}, err
	}
	return s, nil
}

// LoadStudyFile reads and validates a StudyDefinition JSON file.
func LoadStudyFile(path string) (StudyDefinition, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return StudyDefinition{}, fmt.Errorf("read study file: %w", err)
	}
	return DecodeStudyJSON(data)
}

// DecodeKeyringJSON strictly parses and validates a Keyring JSON payload.
func DecodeKeyringJSON(data []byte) (Keyring, error) {
	var kr Keyring
	if err := decodeStrictJSON(data, &kr); err != nil {
		return Keyring{}, fmt.Errorf("%w: %v", ErrInvalidKeyring, err)
	}
	if _, err := kr.ValidateAndMap(); err != nil {
		return Keyring{}, err
	}
	return kr, nil
}

// LoadKeyringFile reads and validates a separately pinned Keyring JSON file.
func LoadKeyringFile(path string) (Keyring, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Keyring{}, fmt.Errorf("read keyring file: %w", err)
	}
	return DecodeKeyringJSON(data)
}

// DecodePrivateKeyJSON strictly parses and validates a LabPrivateKeyFile payload.
func DecodePrivateKeyJSON(data []byte) (LabPrivateKeyFile, ed25519.PrivateKey, error) {
	var kf LabPrivateKeyFile
	if err := decodeStrictJSON(data, &kf); err != nil {
		return LabPrivateKeyFile{}, nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	priv, err := kf.ParsePrivateKey()
	if err != nil {
		return LabPrivateKeyFile{}, nil, err
	}
	return kf, priv, nil
}

// LoadPrivateKeyFile reads and validates a lab Ed25519 private key JSON file.
func LoadPrivateKeyFile(path string) (LabPrivateKeyFile, ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return LabPrivateKeyFile{}, nil, fmt.Errorf("read private key file: %w", err)
	}
	return DecodePrivateKeyJSON(data)
}

type rawLabSummary struct {
	Schema           *string `json:"schema"`
	StudyID          *string `json:"study_id"`
	DefinitionDigest *string `json:"definition_digest"`
	LabID            *string `json:"lab_id"`
	Count            *int64  `json:"count"`
	SumScaled        *int64  `json:"sum_scaled"`
	DecimalPlaces    *int    `json:"decimal_places"`
	CreatedAt        *string `json:"created_at"`
	KeyID            *string `json:"key_id"`
	Signature        *string `json:"signature"`
}

// DecodeSummaryJSON strictly parses a LabSummary JSON payload, rejecting unknown
// fields, null values, or omitted required fields (including numeric fields
// whose genuine value is 0 such as sum_scaled or decimal_places).
func DecodeSummaryJSON(data []byte) (LabSummary, error) {
	var raw rawLabSummary
	if err := decodeStrictJSON(data, &raw); err != nil {
		return LabSummary{}, fmt.Errorf("%w: %v", ErrInvalidSummary, err)
	}
	if raw.Schema == nil || raw.StudyID == nil || raw.DefinitionDigest == nil ||
		raw.LabID == nil || raw.Count == nil || raw.SumScaled == nil ||
		raw.DecimalPlaces == nil || raw.CreatedAt == nil || raw.KeyID == nil ||
		raw.Signature == nil {
		return LabSummary{}, fmt.Errorf("%w: missing required field (all summary fields including count, sum_scaled, and decimal_places must be present and non-null)", ErrInvalidSummary)
	}
	return LabSummary{
		Schema:           *raw.Schema,
		StudyID:          *raw.StudyID,
		DefinitionDigest: *raw.DefinitionDigest,
		LabID:            *raw.LabID,
		Count:            *raw.Count,
		SumScaled:        *raw.SumScaled,
		DecimalPlaces:    *raw.DecimalPlaces,
		CreatedAt:        *raw.CreatedAt,
		KeyID:            *raw.KeyID,
		Signature:        *raw.Signature,
	}, nil
}

// LoadSummaryFile reads and strictly parses a LabSummary JSON file.
func LoadSummaryFile(path string) (LabSummary, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return LabSummary{}, fmt.Errorf("read summary file: %w", err)
	}
	return DecodeSummaryJSON(data)
}

// WriteJSONFile writes v as indented JSON with a trailing newline using mode perm.
// It refuses to write through an existing symlink.
func WriteJSONFile(path string, v any, perm os.FileMode) error {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write through symlink %q", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, perm)
}

// CheckExclusiveOutputPath verifies via Lstat that path does not already exist
// as a file, directory, or symlink (including dangling symlinks).
func CheckExclusiveOutputPath(path string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("output path must not be empty")
	}
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%w: refusing to overwrite existing path or symlink %q", ErrPathExists, path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// WriteJSONFileExclusive atomically creates a new file with O_CREATE|O_EXCL at
// mode perm and writes v as indented JSON. It refuses existing files and
// symlinks (preserving any pre-existing contents and permissions), enforces
// exact permissions via f.Chmod(perm), syncs, and removes the file on write error.
func WriteJSONFileExclusive(path string, v any, perm os.FileMode) error {
	if err := CheckExclusiveOutputPath(path); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%w: refusing to overwrite existing path or symlink %q", ErrPathExists, path)
		}
		return err
	}

	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(path)
	}

	if err := f.Chmod(perm); err != nil {
		cleanup()
		return err
	}
	if _, err := f.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// PathsAlias reports whether two filesystem paths refer to the same target
// location (resolving relative paths and parent-directory symlinks even when
// the target files do not exist yet).
func PathsAlias(a, b string) (bool, error) {
	ca, err := canonicalTargetPath(a)
	if err != nil {
		return false, err
	}
	cb, err := canonicalTargetPath(b)
	if err != nil {
		return false, err
	}
	if ca == cb {
		return true, nil
	}
	// If both paths already exist, also ask the OS directly (handles hard links
	// and case-insensitive filesystems).
	ia, errA := os.Lstat(a)
	ib, errB := os.Lstat(b)
	if errA == nil && errB == nil && os.SameFile(ia, ib) {
		return true, nil
	}
	return false, nil
}

func canonicalTargetPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(abs)
	base := filepath.Base(abs)
	if resolvedDir, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolvedDir
	}
	return filepath.Join(dir, base), nil
}
