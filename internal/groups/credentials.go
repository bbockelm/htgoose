package groups

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bbockelm/htgoose/internal/auth"
)

// Credential kinds. The DB stores the literal string.
const (
	CredKindPaste      = "paste"
	CredKindSigningKey = "signing_key"
	CredKindOAuth2     = "oauth2"
	// CredKindIDToken: the IDTOKEN htgoose presents to the
	// factory's collector for cedar IDTOKENS auth. Operator
	// pastes the bytes the factory admin handed them; htgoose
	// decodes the `sub` claim at use time to derive the
	// AuthenticatedID the factory will see. Never re-signed —
	// the bytes ride the wire unchanged.
	CredKindIDToken = "idtoken"
)

// GlideinCredential is one row of glidein_credentials, as the API
// surfaces it to clients. The actual secret payload never appears in
// JSON; HasSecret signals whether one is stored. Use credentialStore's
// readSecret to decrypt when the daemon needs the bytes (signing,
// refresh, paste readout).
type GlideinCredential struct {
	ID          string                 `json:"id"`
	FactoryID   string                 `json:"factory_id"`
	EntryName   string                 `json:"entry_name,omitempty"`
	Kind        string                 `json:"kind"`
	Description string                 `json:"description,omitempty"`
	Config      map[string]any         `json:"config,omitempty"`
	HasSecret   bool                   `json:"has_secret"`
	CreatedAt   time.Time              `json:"created_at"`
	UpdatedAt   time.Time              `json:"updated_at"`
}

// CredentialStore wraps glidein_credentials. Encryption is required —
// passing a nil seal will cause Create() to fail loudly rather than
// store plaintext secrets.
type CredentialStore struct {
	db   *sql.DB
	seal *AESGCMSeal
}

func NewCredentialStore(db *sql.DB, seal *AESGCMSeal) *CredentialStore {
	return &CredentialStore{db: db, seal: seal}
}

// HasSeal reports whether the store can accept new secrets. Useful
// for the API layer to return a clear error when the operator hasn't
// configured a KEK yet.
func (s *CredentialStore) HasSeal() bool { return s != nil && s.seal != nil }

var ErrCredentialNotFound = errors.New("credential not found")

// Create inserts a new credential. secret may be nil to leave the
// secret column empty (useful for OAuth2 records that will accept a
// refresh token via a later authorize-callback flow).
func (s *CredentialStore) Create(ctx context.Context, c *GlideinCredential, secret []byte) error {
	if s.seal == nil && len(secret) > 0 {
		return errors.New("credential storage disabled: configure HTGOOSE_CRED_KEK_FILE")
	}
	if c.ID == "" {
		c.ID = auth.NewUUID()
	}
	if c.Kind == "" {
		return errors.New("kind is required")
	}
	// CredKindIDToken: validate the bytes parse as a JWT with a
	// non-empty `sub` claim. Catches the obvious operator error
	// (pasted base64 garbage, an SSH key, or a SciToken by
	// mistake) at create time rather than at first advertise.
	// We deliberately don't verify the signature — htgoose
	// doesn't hold the factory's pool signing key.
	if c.Kind == CredKindIDToken {
		if len(secret) == 0 {
			return errors.New("idtoken credential: pasted JWT bytes required")
		}
		jwtStr := strings.TrimSpace(string(secret))
		if _, err := ExtractJWTSubject(jwtStr); err != nil {
			return fmt.Errorf("idtoken credential: %w", err)
		}
	}
	cfgJSON, err := marshalConfig(c.Config)
	if err != nil {
		return fmt.Errorf("config json: %w", err)
	}
	enc := ""
	if len(secret) > 0 {
		enc, err = s.seal.Seal(secret)
		if err != nil {
			return fmt.Errorf("seal secret: %w", err)
		}
	}
	now := nowUTC()
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO glidein_credentials
			(id, factory_id, entry_name, kind, description, config_json, secret_enc, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.FactoryID, c.EntryName, c.Kind, c.Description, cfgJSON, enc, now, now)
	if err != nil {
		return fmt.Errorf("insert credential: %w", err)
	}
	c.HasSecret = enc != ""
	c.CreatedAt = parseT(now)
	c.UpdatedAt = c.CreatedAt
	return nil
}

func (s *CredentialStore) Delete(ctx context.Context, factoryID, credID string) error {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM glidein_credentials WHERE id = ? AND factory_id = ?`,
		credID, factoryID)
	if err != nil {
		return fmt.Errorf("delete credential: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return ErrCredentialNotFound
	}
	return nil
}

func (s *CredentialStore) Get(ctx context.Context, factoryID, credID string) (*GlideinCredential, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, factory_id, entry_name, kind, description, config_json,
		        CASE WHEN secret_enc = '' THEN 0 ELSE 1 END,
		        created_at, updated_at
		   FROM glidein_credentials WHERE id = ? AND factory_id = ?`,
		credID, factoryID)
	c := &GlideinCredential{}
	var cfgJSON, created, updated string
	var hasSecret int
	if err := row.Scan(&c.ID, &c.FactoryID, &c.EntryName, &c.Kind, &c.Description,
		&cfgJSON, &hasSecret, &created, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrCredentialNotFound
		}
		return nil, fmt.Errorf("get credential: %w", err)
	}
	c.Config = unmarshalConfig(cfgJSON)
	c.HasSecret = hasSecret != 0
	c.CreatedAt = parseT(created)
	c.UpdatedAt = parseT(updated)
	return c, nil
}

func (s *CredentialStore) List(ctx context.Context, factoryID string) ([]*GlideinCredential, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, factory_id, entry_name, kind, description, config_json,
		        CASE WHEN secret_enc = '' THEN 0 ELSE 1 END,
		        created_at, updated_at
		   FROM glidein_credentials WHERE factory_id = ? ORDER BY entry_name, kind`,
		factoryID)
	if err != nil {
		return nil, fmt.Errorf("list credentials: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*GlideinCredential
	for rows.Next() {
		c := &GlideinCredential{}
		var cfgJSON, created, updated string
		var hasSecret int
		if err := rows.Scan(&c.ID, &c.FactoryID, &c.EntryName, &c.Kind, &c.Description,
			&cfgJSON, &hasSecret, &created, &updated); err != nil {
			return nil, err
		}
		c.Config = unmarshalConfig(cfgJSON)
		c.HasSecret = hasSecret != 0
		c.CreatedAt = parseT(created)
		c.UpdatedAt = parseT(updated)
		out = append(out, c)
	}
	return out, rows.Err()
}

// updateSecret reseals + persists a fresh secret payload. Used by
// the OAuth2 refresh path when the token endpoint rotates the
// refresh token; everything else uses Create + Delete.
func (s *CredentialStore) updateSecret(ctx context.Context, factoryID, credID string, secret []byte) error {
	if s.seal == nil {
		return errors.New("credential storage disabled: configure HTGOOSE_CRED_KEK_FILE")
	}
	enc, err := s.seal.Seal(secret)
	if err != nil {
		return fmt.Errorf("seal secret: %w", err)
	}
	now := nowUTC()
	res, err := s.db.ExecContext(ctx,
		`UPDATE glidein_credentials SET secret_enc = ?, updated_at = ?
		   WHERE id = ? AND factory_id = ?`,
		enc, now, credID, factoryID)
	if err != nil {
		return fmt.Errorf("update secret: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return ErrCredentialNotFound
	}
	return nil
}

// readSecret returns the decrypted secret bytes for a credential.
// Errors when the credential has no secret stored (paste-mode with an
// empty token, OAuth2 without a refresh token yet, etc.).
func (s *CredentialStore) readSecret(ctx context.Context, factoryID, credID string) ([]byte, error) {
	var enc string
	err := s.db.QueryRowContext(ctx,
		`SELECT secret_enc FROM glidein_credentials WHERE id = ? AND factory_id = ?`,
		credID, factoryID).Scan(&enc)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrCredentialNotFound
		}
		return nil, err
	}
	if strings.TrimSpace(enc) == "" {
		return nil, errors.New("no secret stored for this credential")
	}
	return s.seal.Open(enc)
}

func nowUTC() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
}

func marshalConfig(m map[string]any) (string, error) {
	if m == nil {
		return "{}", nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func unmarshalConfig(s string) map[string]any {
	if s == "" {
		return map[string]any{}
	}
	out := map[string]any{}
	_ = json.Unmarshal([]byte(s), &out)
	return out
}
