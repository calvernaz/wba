// Package httpsig implements RFC 9421 HTTP Message Signatures,
// with specific support for the Web Bot Auth profile (tag="web-bot-auth").
package httpsig

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/calvernaz/wba/internal/sfv"
)

// Algorithm identifies a signing algorithm.
type Algorithm string

const (
	AlgEd25519 Algorithm = "ed25519"
)

// TagWebBotAuth is the required tag for WBA signatures.
const TagWebBotAuth = "web-bot-auth"

// TagDirectory is the tag for directory self-signatures.
const TagDirectory = "http-message-signatures-directory"

// SignatureParams holds the parameters for a signature.
type SignatureParams struct {
	Components []Component // ordered list of components to sign
	Created    int64       // unix timestamp
	Expires    int64       // unix timestamp
	KeyID      string      // JWK Thumbprint
	Algorithm  Algorithm
	Nonce      string // base64url random bytes
	Tag        string // "web-bot-auth" or "http-message-signatures-directory"
}

// Component identifies a component to include in the signature base.
type Component struct {
	ID     string     // e.g. "@authority", "signature-agent", "content-type"
	Params []KeyValue // e.g. key="sig1", req
}

// KeyValue is a key-value pair for component parameters.
type KeyValue struct {
	Key   string
	Value any // string, bool, int64, etc.
}

// SignResult is the output of signing.
type SignResult struct {
	Label          string // e.g. "sig1"
	Signature      []byte // raw signature bytes
	SignatureBase  string // the computed signature base (for debugging)
	SignatureInput string // serialized Signature-Input value for this label
}

// Signer signs HTTP messages.
type Signer struct {
	label      string
	privateKey crypto.PrivateKey
	params     SignatureParams
}

// NewSigner creates a new Signer.
func NewSigner(label string, privateKey crypto.PrivateKey, params SignatureParams) *Signer {
	return &Signer{
		label:      label,
		privateKey: privateKey,
		params:     params,
	}
}

// Sign signs a request and returns the result. It does NOT modify the request.
func (s *Signer) Sign(req *http.Request) (*SignResult, error) {
	base, err := BuildSignatureBase(req, s.params)
	if err != nil {
		return nil, fmt.Errorf("httpsig: build base: %w", err)
	}

	sig, err := sign(s.privateKey, s.params.Algorithm, []byte(base))
	if err != nil {
		return nil, fmt.Errorf("httpsig: sign: %w", err)
	}

	inputVal, err := serializeSignatureInput(s.params)
	if err != nil {
		return nil, fmt.Errorf("httpsig: serialize input: %w", err)
	}

	return &SignResult{
		Label:          s.label,
		Signature:      sig,
		SignatureBase:  base,
		SignatureInput: s.label + "=" + inputVal,
	}, nil
}

// ApplyToRequest signs and applies the signature headers to a request.
func (s *Signer) ApplyToRequest(req *http.Request) error {
	result, err := s.Sign(req)
	if err != nil {
		return err
	}

	// Append (don't overwrite) — a request can have multiple signatures
	existing := req.Header.Get("Signature-Input")
	if existing != "" {
		req.Header.Set("Signature-Input", existing+", "+result.SignatureInput)
	} else {
		req.Header.Set("Signature-Input", result.SignatureInput)
	}

	sigVal := result.Label + "=:" + base64.StdEncoding.EncodeToString(result.Signature) + ":"
	existingSig := req.Header.Get("Signature")
	if existingSig != "" {
		req.Header.Set("Signature", existingSig+", "+sigVal)
	} else {
		req.Header.Set("Signature", sigVal)
	}

	return nil
}

// --- Signature Base Construction (RFC 9421 §2) ---

// BuildSignatureBase constructs the signature base string per RFC 9421 §2.5.
func BuildSignatureBase(req *http.Request, params SignatureParams) (string, error) {
	var lines []string

	for _, comp := range params.Components {
		val, err := resolveComponent(req, comp)
		if err != nil {
			return "", fmt.Errorf("component %q: %w", comp.ID, err)
		}
		line := formatComponentID(comp) + ": " + val
		lines = append(lines, line)
	}

	// Add @signature-params as the last line
	sigParamsLine, err := serializeSignatureInput(params)
	if err != nil {
		return "", err
	}
	lines = append(lines, `"@signature-params": `+sigParamsLine)

	return strings.Join(lines, "\n"), nil
}

// resolveComponent extracts the value of a component from the request.
func resolveComponent(req *http.Request, comp Component) (string, error) {
	id := strings.ToLower(comp.ID)

	// Derived components (start with @)
	if strings.HasPrefix(id, "@") {
		return resolveDerived(req, comp)
	}

	// Regular header
	val := req.Header.Get(comp.ID)
	if val == "" {
		return "", fmt.Errorf("header %q not found", comp.ID)
	}

	// If component has a key parameter, extract that key from the structured field
	for _, kv := range comp.Params {
		if kv.Key == "key" {
			keyName, ok := kv.Value.(string)
			if !ok {
				return "", fmt.Errorf("key param must be a string")
			}
			return extractDictionaryMember(val, keyName)
		}
	}

	return strings.TrimSpace(val), nil
}

// extractDictionaryMember extracts a specific member value from an sf-dictionary header.
func extractDictionaryMember(headerVal string, key string) (string, error) {
	dict, err := sfv.ParseDictionary(headerVal)
	if err != nil {
		return "", fmt.Errorf("parse dictionary: %w", err)
	}
	m, ok := dict.Get(key)
	if !ok {
		return "", fmt.Errorf("key %q not found in dictionary", key)
	}
	if m.IsInnerList {
		return "", fmt.Errorf("key %q is an inner list, expected item", key)
	}
	s, ok := m.Item.Value.(string)
	if !ok {
		return "", fmt.Errorf("key %q value is not a string", key)
	}
	return s, nil
}

func resolveDerived(req *http.Request, comp Component) (string, error) {
	switch strings.ToLower(comp.ID) {
	case "@method":
		return req.Method, nil
	case "@target-uri":
		return req.URL.String(), nil
	case "@authority":
		host := req.Host
		if host == "" {
			host = req.URL.Host
		}
		return host, nil
	case "@scheme":
		if req.URL.Scheme != "" {
			return req.URL.Scheme, nil
		}
		return "https", nil
	case "@request-target":
		target := req.URL.RequestURI()
		return target, nil
	case "@path":
		return req.URL.Path, nil
	case "@query":
		q := req.URL.RawQuery
		return "?" + q, nil
	default:
		return "", fmt.Errorf("unknown derived component: %s", comp.ID)
	}
}

// formatComponentID produces the quoted component identifier with parameters.
// e.g. "@authority" or "signature-agent";key="sig1"
func formatComponentID(comp Component) string {
	var b strings.Builder
	b.WriteString(`"`)
	b.WriteString(strings.ToLower(comp.ID))
	b.WriteString(`"`)
	for _, kv := range comp.Params {
		b.WriteString(";")
		b.WriteString(kv.Key)
		switch v := kv.Value.(type) {
		case string:
			b.WriteString(`="`)
			b.WriteString(v)
			b.WriteString(`"`)
		case bool:
			if !v {
				b.WriteString("=?0")
			}
			// true = no value (boolean shorthand)
		case int64:
			b.WriteString("=")
			b.WriteString(strconv.FormatInt(v, 10))
		}
	}
	return b.String()
}

// serializeSignatureInput produces the Signature-Input value for the given params.
// e.g. ("@authority" "signature-agent";key="sig1");created=1735689600;keyid="abc";alg="ed25519";tag="web-bot-auth"
func serializeSignatureInput(params SignatureParams) (string, error) {
	var b strings.Builder

	// Inner list of components
	b.WriteString("(")
	for i, comp := range params.Components {
		if i > 0 {
			b.WriteString(" ")
		}
		b.WriteString(formatComponentID(comp))
	}
	b.WriteString(")")

	// Parameters
	if params.Created != 0 {
		b.WriteString(";created=")
		b.WriteString(strconv.FormatInt(params.Created, 10))
	}
	if params.Expires != 0 {
		b.WriteString(";expires=")
		b.WriteString(strconv.FormatInt(params.Expires, 10))
	}
	if params.KeyID != "" {
		b.WriteString(`;keyid="`)
		b.WriteString(params.KeyID)
		b.WriteString(`"`)
	}
	if params.Algorithm != "" {
		b.WriteString(`;alg="`)
		b.WriteString(string(params.Algorithm))
		b.WriteString(`"`)
	}
	if params.Nonce != "" {
		b.WriteString(`;nonce="`)
		b.WriteString(params.Nonce)
		b.WriteString(`"`)
	}
	if params.Tag != "" {
		b.WriteString(`;tag="`)
		b.WriteString(params.Tag)
		b.WriteString(`"`)
	}
	return b.String(), nil
}

// --- Signing ---

func sign(key crypto.PrivateKey, alg Algorithm, data []byte) ([]byte, error) {
	switch alg {
	case AlgEd25519:
		edKey, ok := key.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("httpsig: key is not ed25519.PrivateKey")
		}
		return ed25519.Sign(edKey, data), nil
	default:
		return nil, fmt.Errorf("httpsig: unsupported algorithm: %s", alg)
	}
}

// --- Verification ---

// VerifyParams are the parsed parameters from a Signature-Input member.
type VerifyParams struct {
	Label      string
	Components []Component
	Created    int64
	Expires    int64
	KeyID      string
	Algorithm  Algorithm
	Nonce      string
	Tag        string
}

// Verifier verifies HTTP message signatures.
type Verifier struct{}

// NewVerifier creates a new Verifier.
func NewVerifier() *Verifier {
	return &Verifier{}
}

// ExtractSignatures parses Signature-Input and Signature headers from a request,
// returning all signature entries.
func (v *Verifier) ExtractSignatures(req *http.Request) ([]VerifyParams, map[string][]byte, error) {
	sigInputStr := req.Header.Get("Signature-Input")
	sigStr := req.Header.Get("Signature")

	if sigInputStr == "" || sigStr == "" {
		return nil, nil, errors.New("httpsig: missing Signature-Input or Signature header")
	}

	// Parse Signature-Input as sf-dictionary
	inputDict, err := sfv.ParseDictionary(sigInputStr)
	if err != nil {
		return nil, nil, fmt.Errorf("httpsig: parse Signature-Input: %w", err)
	}

	// Parse Signature as sf-dictionary
	sigDict, err := sfv.ParseDictionary(sigStr)
	if err != nil {
		return nil, nil, fmt.Errorf("httpsig: parse Signature: %w", err)
	}

	var paramsList []VerifyParams
	sigValues := make(map[string][]byte)

	for _, label := range inputDict.Keys {
		member, _ := inputDict.Get(label)
		if !member.IsInnerList {
			continue
		}

		vp := VerifyParams{Label: label}

		// Parse components from inner list items
		for _, item := range member.InnerList.Items {
			compID, ok := item.Value.(string)
			if !ok {
				continue
			}
			comp := Component{ID: compID}
			for _, pk := range item.Params.Keys {
				pv := item.Params.Values[pk]
				comp.Params = append(comp.Params, KeyValue{Key: pk, Value: pv})
			}
			vp.Components = append(vp.Components, comp)
		}

		// Parse signature parameters
		il := member.InnerList
		if v, ok := il.Params.Get("created"); ok {
			if n, ok := v.(int64); ok {
				vp.Created = n
			}
		}
		if v, ok := il.Params.Get("expires"); ok {
			if n, ok := v.(int64); ok {
				vp.Expires = n
			}
		}
		if v, ok := il.Params.Get("keyid"); ok {
			if s, ok := v.(string); ok {
				vp.KeyID = s
			}
		}
		if v, ok := il.Params.Get("alg"); ok {
			if s, ok := v.(string); ok {
				vp.Algorithm = Algorithm(s)
			}
		}
		if v, ok := il.Params.Get("nonce"); ok {
			if s, ok := v.(string); ok {
				vp.Nonce = s
			}
		}
		if v, ok := il.Params.Get("tag"); ok {
			if s, ok := v.(string); ok {
				vp.Tag = s
			}
		}

		paramsList = append(paramsList, vp)

		// Extract signature bytes
		sigMember, ok := sigDict.Get(label)
		if ok && !sigMember.IsInnerList {
			if bs, ok := sigMember.Item.Value.(sfv.ByteSequence); ok {
				sigValues[label] = []byte(bs)
			}
		}
	}

	return paramsList, sigValues, nil
}

// Verify verifies a specific signature on a request.
func (v *Verifier) Verify(req *http.Request, params VerifyParams, signature []byte, publicKey crypto.PublicKey) error {
	// Check expiry
	now := time.Now().Unix()
	if params.Expires != 0 && now > params.Expires {
		return errors.New("httpsig: signature expired")
	}
	if params.Created != 0 && now < params.Created-300 { // 5 min clock skew tolerance
		return errors.New("httpsig: signature not yet valid")
	}

	// Reconstruct signature base
	sigParams := SignatureParams{
		Components: params.Components,
		Created:    params.Created,
		Expires:    params.Expires,
		KeyID:      params.KeyID,
		Algorithm:  params.Algorithm,
		Nonce:      params.Nonce,
		Tag:        params.Tag,
	}
	base, err := BuildSignatureBase(req, sigParams)
	if err != nil {
		return fmt.Errorf("httpsig: build base: %w", err)
	}

	// Verify
	return verifySignature(publicKey, params.Algorithm, []byte(base), signature)
}

func verifySignature(key crypto.PublicKey, alg Algorithm, data, sig []byte) error {
	switch alg {
	case AlgEd25519:
		edKey, ok := key.(ed25519.PublicKey)
		if !ok {
			return errors.New("httpsig: key is not ed25519.PublicKey")
		}
		if !ed25519.Verify(edKey, data, sig) {
			return errors.New("httpsig: signature verification failed")
		}
		return nil
	default:
		return fmt.Errorf("httpsig: unsupported algorithm: %s", alg)
	}
}

// --- Helpers ---

// GenerateNonce generates a random nonce (64 bytes, base64url encoded).
func GenerateNonce() (string, error) {
	b := make([]byte, 64)
	_, err := rand.Read(b)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// WBAComponents returns the standard WBA component set:
// ("@authority" "signature-agent";key=<label>)
func WBAComponents(label string) []Component {
	return []Component{
		{ID: "@authority"},
		{ID: "signature-agent", Params: []KeyValue{{Key: "key", Value: label}}},
	}
}

// WBAParams creates SignatureParams for a standard WBA signature.
func WBAParams(keyID string, label string, ttl time.Duration) (SignatureParams, error) {
	nonce, err := GenerateNonce()
	if err != nil {
		return SignatureParams{}, err
	}
	now := time.Now().Unix()
	return SignatureParams{
		Components: WBAComponents(label),
		Created:    now,
		Expires:    now + int64(ttl.Seconds()),
		KeyID:      keyID,
		Algorithm:  AlgEd25519,
		Nonce:      nonce,
		Tag:        TagWebBotAuth,
	}, nil
}
