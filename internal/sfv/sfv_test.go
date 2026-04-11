package sfv

import (
	"testing"
)

func TestParseDictionary(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		wantKeys []string
	}{
		{
			name:     "simple string values",
			input:    `sig1="https://example.com"`,
			wantKeys: []string{"sig1"},
		},
		{
			name:     "multiple members",
			input:    `sig1="https://a.com", sig2="https://b.com"`,
			wantKeys: []string{"sig1", "sig2"},
		},
		{
			name:     "boolean shorthand",
			input:    `member1`,
			wantKeys: []string{"member1"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := ParseDictionary(tt.input)
			if err != nil {
				t.Fatalf("ParseDictionary(%q) error: %v", tt.input, err)
			}
			if len(d.Keys) != len(tt.wantKeys) {
				t.Fatalf("got %d keys, want %d", len(d.Keys), len(tt.wantKeys))
			}
			for i, k := range tt.wantKeys {
				if d.Keys[i] != k {
					t.Errorf("key[%d] = %q, want %q", i, d.Keys[i], k)
				}
			}
		})
	}
}

func TestParseItem(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantVal any
	}{
		{"string", `"hello"`, "hello"},
		{"integer", `42`, int64(42)},
		{"negative", `-7`, int64(-7)},
		{"boolean true", `?1`, true},
		{"boolean false", `?0`, false},
		{"token", `ed25519`, Token("ed25519")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			item, err := ParseItem(tt.input)
			if err != nil {
				t.Fatalf("ParseItem(%q) error: %v", tt.input, err)
			}
			switch want := tt.wantVal.(type) {
			case string:
				if got, ok := item.Value.(string); !ok || got != want {
					t.Errorf("got %v (%T), want %q", item.Value, item.Value, want)
				}
			case int64:
				if got, ok := item.Value.(int64); !ok || got != want {
					t.Errorf("got %v (%T), want %d", item.Value, item.Value, want)
				}
			case bool:
				if got, ok := item.Value.(bool); !ok || got != want {
					t.Errorf("got %v (%T), want %v", item.Value, item.Value, want)
				}
			case Token:
				if got, ok := item.Value.(Token); !ok || got != want {
					t.Errorf("got %v (%T), want %q", item.Value, item.Value, want)
				}
			}
		})
	}
}

func TestParseItemWithParameters(t *testing.T) {
	input := `sig1=("@authority" "signature-agent");created=1735689600;expires=1735693200;keyid="abc123";alg="ed25519";tag="web-bot-auth"`
	d, err := ParseDictionary(input)
	if err != nil {
		t.Fatalf("ParseDictionary error: %v", err)
	}

	m, ok := d.Get("sig1")
	if !ok {
		t.Fatal("missing sig1")
	}
	if !m.IsInnerList {
		t.Fatal("expected inner list")
	}
	if len(m.InnerList.Items) != 2 {
		t.Fatalf("inner list has %d items, want 2", len(m.InnerList.Items))
	}
	if m.InnerList.Items[0].Value != "@authority" {
		t.Errorf("item[0] = %v, want @authority", m.InnerList.Items[0].Value)
	}

	created, ok := m.InnerList.Params.Get("created")
	if !ok {
		t.Fatal("missing created param")
	}
	if created != int64(1735689600) {
		t.Errorf("created = %v, want 1735689600", created)
	}

	tag, ok := m.InnerList.Params.Get("tag")
	if !ok {
		t.Fatal("missing tag param")
	}
	if tag != "web-bot-auth" {
		t.Errorf("tag = %v, want web-bot-auth", tag)
	}
}

func TestParseByteSequence(t *testing.T) {
	input := `:aGVsbG8=:`
	item, err := ParseItem(input)
	if err != nil {
		t.Fatalf("ParseItem error: %v", err)
	}
	bs, ok := item.Value.(ByteSequence)
	if !ok {
		t.Fatalf("expected ByteSequence, got %T", item.Value)
	}
	if string(bs) != "hello" {
		t.Errorf("got %q, want %q", string(bs), "hello")
	}
}

func TestSerializeDictionary(t *testing.T) {
	d := NewDictionary()
	d.Set("sig1", Member{Item: Item{Value: "https://example.com", Params: NewParameters()}})

	s, err := SerializeDictionary(d)
	if err != nil {
		t.Fatalf("SerializeDictionary error: %v", err)
	}
	expected := `sig1="https://example.com"`
	if s != expected {
		t.Errorf("got %q, want %q", s, expected)
	}
}

func TestSerializeItemWithParams(t *testing.T) {
	params := NewParameters()
	params.Set("created", int64(1735689600))
	params.Set("alg", "ed25519")
	item := Item{Value: Token("sig1"), Params: params}
	s, err := SerializeItem(item)
	if err != nil {
		t.Fatalf("SerializeItem error: %v", err)
	}
	expected := `sig1;created=1735689600;alg="ed25519"`
	if s != expected {
		t.Errorf("got %q, want %q", s, expected)
	}
}

func TestRoundTripDictionary(t *testing.T) {
	input := `sig1="https://example.com", sig2="https://other.com"`
	d, err := ParseDictionary(input)
	if err != nil {
		t.Fatal(err)
	}
	s, err := SerializeDictionary(d)
	if err != nil {
		t.Fatal(err)
	}
	if s != input {
		t.Errorf("round-trip:\n  got:  %q\n  want: %q", s, input)
	}
}

func TestParseSignatureInputWithKeyParam(t *testing.T) {
	// From the draft: Signature-Agent is now an sf-dictionary with key parameter
	input := `sig1=("@authority" "signature-agent";key="sig1");created=1735689600;keyid="abc";alg="ed25519";tag="web-bot-auth"`
	d, err := ParseDictionary(input)
	if err != nil {
		t.Fatalf("ParseDictionary error: %v", err)
	}

	m, ok := d.Get("sig1")
	if !ok {
		t.Fatal("missing sig1")
	}

	// Check that "signature-agent" item has a key parameter
	sigAgentItem := m.InnerList.Items[1]
	if sigAgentItem.Value != "signature-agent" {
		t.Errorf("item[1] = %v, want signature-agent", sigAgentItem.Value)
	}
	keyParam, ok := sigAgentItem.Params.Get("key")
	if !ok {
		t.Fatal("missing key param on signature-agent item")
	}
	if keyParam != "sig1" {
		t.Errorf("key param = %v, want sig1", keyParam)
	}
}
