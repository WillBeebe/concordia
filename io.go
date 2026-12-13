package concordia

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

type ed25519PublicKey = ed25519.PublicKey

// decodeStrictJSON unmarshals a single JSON object while rejecting unknown
// fields (such as smuggled raw rows) and trailing non-whitespace tokens.
func decodeStrictJSON(data []byte, dst any) error {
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

// DecodeStudyJSON strictly parses and validates a StudyDefinition JSON payload.
func DecodeStudyJSON(data []byte) (StudyDefinition, error) {
	var s StudyDefinition
	if err := decodeStrictJSON(data, &s); err != nil {
		return StudyDefinition{}, fmt.Errorf("%w: %v", ErrInvalidStudy, err)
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

// DecodeSummaryJSON strictly parses a LabSummary JSON payload, rejecting unknown
// fields so raw rows cannot be smuggled inside summary files.
func DecodeSummaryJSON(data []byte) (LabSummary, error) {
	var s LabSummary
	if err := decodeStrictJSON(data, &s); err != nil {
		return LabSummary{}, fmt.Errorf("%w: %v", ErrInvalidSummary, err)
	}
	return s, nil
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
func WriteJSONFile(path string, v any, perm os.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, perm)
}
