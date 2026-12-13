// Package concordia implements a standalone federated experiment toolkit.
//
// Each participating lab runs local CSV analysis and emits a cryptographically
// signed (count, sum_scaled) summary bound to a canonical study and metric
// definition digest. Raw CSV rows never leave local analysis. An aggregator
// verifies each summary against separately pinned Ed25519 lab public keys,
// checks definition compatibility, sample thresholds, duplicate labs, and
// 64-bit integer overflow, and computes the exact count-weighted federated mean.
//
// Privacy note: Concordia performs exact aggregate computation and does NOT
// implement differential privacy or formal disclosure-avoidance noise.
package concordia

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	// StudySchema identifies a canonical study and metric definition document.
	StudySchema = "concordia.study/v1"
	// SummarySchema identifies a signed per-lab summary artifact.
	SummarySchema = "concordia.summary/v1"
	// KeyringSchema identifies a separately pinned lab public keyring.
	KeyringSchema = "concordia.keyring/v1"
	// PrivateKeySchema identifies a local lab Ed25519 signing key file.
	PrivateKeySchema = "concordia.private-key/v1"
	// AggregateSchema identifies an aggregated federated study result.
	AggregateSchema = "concordia.aggregate/v1"

	studyDigestDomain = "concordia:study-digest:v1\n"
	summarySignDomain = "concordia:summary-sign:v1\n"

	// DisclosureNotice is attached to aggregate reports to make privacy limits explicit.
	DisclosureNotice = "Exact aggregate release only; no differential privacy noise or formal privacy budget is applied. Small cohorts, outliers, and overlapping queries may still leak individual information."
)

// Sentinel errors returned by validation, summarization, and aggregation.
var (
	ErrInvalidStudy           = errors.New("concordia: invalid study definition")
	ErrInvalidKeyring         = errors.New("concordia: invalid keyring")
	ErrInvalidKey             = errors.New("concordia: invalid Ed25519 key")
	ErrInvalidSummary         = errors.New("concordia: invalid lab summary")
	ErrInvalidCSV             = errors.New("concordia: invalid CSV input")
	ErrDuplicateLab           = errors.New("concordia: duplicate lab summary")
	ErrUnknownLab             = errors.New("concordia: lab not present in pinned keyring")
	ErrInvalidSignature       = errors.New("concordia: invalid or tampered signature")
	ErrIncompatibleDefinition = errors.New("concordia: incompatible study or metric definition")
	ErrOverflow               = errors.New("concordia: integer overflow")
	ErrSampleTooSmall         = errors.New("concordia: sample count below minimum threshold")
	ErrTooFewLabs             = errors.New("concordia: participating lab count below minimum threshold")
)

// StudyDefinition canonically defines a federated experiment metric and minimum
// participation thresholds. Its SHA-256 Digest binds every signed LabSummary.
type StudyDefinition struct {
	Schema           string `json:"schema"`
	StudyID          string `json:"study_id"`
	Title            string `json:"title,omitempty"`
	MetricName       string `json:"metric_name"`
	ValueColumn      string `json:"value_column"`
	DecimalPlaces    int    `json:"decimal_places"`
	Unit             string `json:"unit,omitempty"`
	MinSamplesPerLab int64  `json:"min_samples_per_lab"`
	MinLabs          int    `json:"min_labs"`
}

type canonicalStudyPayload struct {
	Schema           string `json:"schema"`
	StudyID          string `json:"study_id"`
	Title            string `json:"title"`
	MetricName       string `json:"metric_name"`
	ValueColumn      string `json:"value_column"`
	DecimalPlaces    int    `json:"decimal_places"`
	Unit             string `json:"unit"`
	MinSamplesPerLab int64  `json:"min_samples_per_lab"`
	MinLabs          int    `json:"min_labs"`
}

// Validate checks that all required study definition fields are well-formed.
func (s StudyDefinition) Validate() error {
	if s.Schema != StudySchema {
		return fmt.Errorf("%w: schema must be %q", ErrInvalidStudy, StudySchema)
	}
	if err := validateIdentifier("study_id", s.StudyID); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidStudy, err)
	}
	if err := validateNonEmptyTrimmed("metric_name", s.MetricName); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidStudy, err)
	}
	if err := validateNonEmptyTrimmed("value_column", s.ValueColumn); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidStudy, err)
	}
	if s.DecimalPlaces < 0 || s.DecimalPlaces > MaxDecimalPlaces {
		return fmt.Errorf("%w: decimal_places must be in [0, %d]", ErrInvalidStudy, MaxDecimalPlaces)
	}
	if s.MinSamplesPerLab < 1 {
		return fmt.Errorf("%w: min_samples_per_lab must be >= 1", ErrInvalidStudy)
	}
	if s.MinLabs < 1 {
		return fmt.Errorf("%w: min_labs must be >= 1", ErrInvalidStudy)
	}
	return nil
}

// Digest returns the deterministic domain-separated SHA-256 digest of the study
// and metric definition in the format "sha256:<64-hex>".
func (s StudyDefinition) Digest() (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	payload := canonicalStudyPayload{
		Schema:           s.Schema,
		StudyID:          s.StudyID,
		Title:            s.Title,
		MetricName:       s.MetricName,
		ValueColumn:      s.ValueColumn,
		DecimalPlaces:    s.DecimalPlaces,
		Unit:             s.Unit,
		MinSamplesPerLab: s.MinSamplesPerLab,
		MinLabs:          s.MinLabs,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("%w: marshal canonical study: %v", ErrInvalidStudy, err)
	}
	h := sha256.New()
	_, _ = h.Write([]byte(studyDigestDomain))
	_, _ = h.Write(raw)
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// LabSummary is the only artifact that leaves a lab's local CSV analysis.
// It contains no raw rows—only exact aggregate count and scaled sum, bound to
// the study ID and canonical definition digest and signed with the lab's key.
type LabSummary struct {
	Schema           string `json:"schema"`
	StudyID          string `json:"study_id"`
	DefinitionDigest string `json:"definition_digest"`
	LabID            string `json:"lab_id"`
	Count            int64  `json:"count"`
	SumScaled        int64  `json:"sum_scaled"`
	DecimalPlaces    int    `json:"decimal_places"`
	CreatedAt        string `json:"created_at"`
	KeyID            string `json:"key_id"`
	Signature        string `json:"signature"`
}

type canonicalSummaryPayload struct {
	Schema           string `json:"schema"`
	StudyID          string `json:"study_id"`
	DefinitionDigest string `json:"definition_digest"`
	LabID            string `json:"lab_id"`
	Count            int64  `json:"count"`
	SumScaled        int64  `json:"sum_scaled"`
	DecimalPlaces    int    `json:"decimal_places"`
	CreatedAt        string `json:"created_at"`
	KeyID            string `json:"key_id"`
}

func (s LabSummary) signingPayload() ([]byte, error) {
	payload := canonicalSummaryPayload{
		Schema:           s.Schema,
		StudyID:          s.StudyID,
		DefinitionDigest: s.DefinitionDigest,
		LabID:            s.LabID,
		Count:            s.Count,
		SumScaled:        s.SumScaled,
		DecimalPlaces:    s.DecimalPlaces,
		CreatedAt:        s.CreatedAt,
		KeyID:            s.KeyID,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal signing payload: %v", ErrInvalidSummary, err)
	}
	out := make([]byte, 0, len(summarySignDomain)+len(raw))
	out = append(out, summarySignDomain...)
	out = append(out, raw...)
	return out, nil
}

// Sign computes and attaches the Ed25519 signature for this summary using priv.
func (s *LabSummary) Sign(priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("%w: expected %d-byte Ed25519 private key", ErrInvalidKey, ed25519.PrivateKeySize)
	}
	pub := priv.Public().(ed25519.PublicKey)
	s.KeyID = PublicKeyID(pub)
	payload, err := s.signingPayload()
	if err != nil {
		return err
	}
	sig := ed25519.Sign(priv, payload)
	s.Signature = base64.StdEncoding.EncodeToString(sig)
	return nil
}

// VerifySignature checks the summary's Ed25519 signature against the provided
// separately pinned public key.
func (s LabSummary) VerifySignature(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: expected %d-byte Ed25519 public key", ErrInvalidKey, ed25519.PublicKeySize)
	}
	if s.Schema != SummarySchema {
		return fmt.Errorf("%w: schema must be %q", ErrInvalidSummary, SummarySchema)
	}
	if s.KeyID != "" && s.KeyID != PublicKeyID(pub) {
		return fmt.Errorf("%w: key_id does not match pinned key for lab %q", ErrInvalidSignature, s.LabID)
	}
	if s.Signature == "" {
		return fmt.Errorf("%w: empty signature for lab %q", ErrInvalidSignature, s.LabID)
	}
	sig, err := base64.StdEncoding.DecodeString(s.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: malformed Ed25519 signature for lab %q", ErrInvalidSignature, s.LabID)
	}
	payload, err := s.signingPayload()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, payload, sig) {
		return fmt.Errorf("%w: signature verification failed for lab %q", ErrInvalidSignature, s.LabID)
	}
	return nil
}

// LabPrivateKeyFile is the on-disk representation of a lab's Ed25519 signing key.
type LabPrivateKeyFile struct {
	Schema     string `json:"schema"`
	LabID      string `json:"lab_id"`
	KeyID      string `json:"key_id"`
	PrivateKey string `json:"private_key_base64"`
	PublicKey  string `json:"public_key_base64"`
}

// PinnedLabKey binds a lab identifier to a pinned Ed25519 public key.
type PinnedLabKey struct {
	LabID     string `json:"lab_id"`
	KeyID     string `json:"key_id,omitempty"`
	PublicKey string `json:"public_key_base64"`
}

// Keyring is a separately managed list of pinned Ed25519 public keys trusted by
// the aggregator. Public keys embedded in or transmitted alongside summaries are
// never trusted; verification always resolves lab_id through this keyring.
type Keyring struct {
	Schema string         `json:"schema"`
	Labs   []PinnedLabKey `json:"labs"`
}

// GenerateLabKey generates a fresh Ed25519 keypair for labID.
func GenerateLabKey(labID string) (LabPrivateKeyFile, PinnedLabKey, error) {
	if err := validateIdentifier("lab_id", labID); err != nil {
		return LabPrivateKeyFile{}, PinnedLabKey{}, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return LabPrivateKeyFile{}, PinnedLabKey{}, fmt.Errorf("%w: generate key: %v", ErrInvalidKey, err)
	}
	keyID := PublicKeyID(pub)
	privB64 := base64.StdEncoding.EncodeToString(priv)
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	privFile := LabPrivateKeyFile{
		Schema:     PrivateKeySchema,
		LabID:      labID,
		KeyID:      keyID,
		PrivateKey: privB64,
		PublicKey:  pubB64,
	}
	pinned := PinnedLabKey{
		LabID:     labID,
		KeyID:     keyID,
		PublicKey: pubB64,
	}
	return privFile, pinned, nil
}

// ParsePrivateKey validates and extracts the Ed25519 private key from LabPrivateKeyFile.
func (k LabPrivateKeyFile) ParsePrivateKey() (ed25519.PrivateKey, error) {
	if k.Schema != PrivateKeySchema {
		return nil, fmt.Errorf("%w: schema must be %q", ErrInvalidKey, PrivateKeySchema)
	}
	if err := validateIdentifier("lab_id", k.LabID); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	raw, err := base64.StdEncoding.DecodeString(k.PrivateKey)
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: invalid Ed25519 private key encoding", ErrInvalidKey)
	}
	priv := ed25519.PrivateKey(raw)
	pub := priv.Public().(ed25519.PublicKey)
	if k.PublicKey != "" {
		rawPub, err := base64.StdEncoding.DecodeString(k.PublicKey)
		if err != nil || len(rawPub) != ed25519.PublicKeySize || !pub.Equal(ed25519.PublicKey(rawPub)) {
			return nil, fmt.Errorf("%w: public_key_base64 does not match private key", ErrInvalidKey)
		}
	}
	if k.KeyID != "" && k.KeyID != PublicKeyID(pub) {
		return nil, fmt.Errorf("%w: key_id does not match derived public key", ErrInvalidKey)
	}
	return priv, nil
}

// ValidateAndMap validates the keyring and returns a lab_id -> ed25519.PublicKey map.
// Duplicate lab IDs and duplicate public keys across distinct labs are rejected.
func (kr Keyring) ValidateAndMap() (map[string]ed25519.PublicKey, error) {
	if kr.Schema != KeyringSchema {
		return nil, fmt.Errorf("%w: schema must be %q", ErrInvalidKeyring, KeyringSchema)
	}
	if len(kr.Labs) == 0 {
		return nil, fmt.Errorf("%w: keyring must pin at least one lab", ErrInvalidKeyring)
	}
	byLab := make(map[string]ed25519.PublicKey, len(kr.Labs))
	seenPubs := make(map[string]string, len(kr.Labs))
	for _, entry := range kr.Labs {
		if err := validateIdentifier("lab_id", entry.LabID); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidKeyring, err)
		}
		if _, dup := byLab[entry.LabID]; dup {
			return nil, fmt.Errorf("%w: duplicate lab_id %q in keyring", ErrInvalidKeyring, entry.LabID)
		}
		rawPub, err := base64.StdEncoding.DecodeString(entry.PublicKey)
		if err != nil || len(rawPub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: invalid Ed25519 public key for lab %q", ErrInvalidKeyring, entry.LabID)
		}
		pub := ed25519.PublicKey(rawPub)
		keyID := PublicKeyID(pub)
		if entry.KeyID != "" && entry.KeyID != keyID {
			return nil, fmt.Errorf("%w: key_id mismatch for lab %q", ErrInvalidKeyring, entry.LabID)
		}
		if prevLab, dupPub := seenPubs[keyID]; dupPub {
			return nil, fmt.Errorf("%w: labs %q and %q share identical public key", ErrInvalidKeyring, prevLab, entry.LabID)
		}
		seenPubs[keyID] = entry.LabID
		byLab[entry.LabID] = pub
	}
	return byLab, nil
}

// PublicKeyID returns a deterministic short fingerprint for an Ed25519 public key.
func PublicKeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "ed25519:" + hex.EncodeToString(sum[:8])
}

func validateIdentifier(field, value string) error {
	if err := validateNonEmptyTrimmed(field, value); err != nil {
		return err
	}
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			continue
		}
		return fmt.Errorf("%s contains invalid character %q", field, r)
	}
	return nil
}

func validateNonEmptyTrimmed(field, value string) error {
	if value == "" {
		return fmt.Errorf("%s must not be empty", field)
	}
	if strings.TrimSpace(value) != value {
		return fmt.Errorf("%s must not have leading or trailing whitespace", field)
	}
	return nil
}
