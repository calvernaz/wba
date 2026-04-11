// Package sfv implements a subset of RFC 8941 Structured Field Values
// sufficient for HTTP Message Signatures (RFC 9421).
//
// It supports parsing and serializing:
//   - Dictionaries (sf-dictionary)
//   - Inner Lists
//   - Items (sf-item) with Parameters
//   - Strings, Tokens, Integers, Byte Sequences
package sfv

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// Item represents a bare item with optional parameters.
type Item struct {
	Value  any
	Params Parameters
}

// Parameters is an ordered map of parameter key→value.
type Parameters struct {
	Keys   []string
	Values map[string]any
}

func NewParameters() Parameters {
	return Parameters{Values: make(map[string]any)}
}

func (p *Parameters) Set(key string, value any) {
	if _, ok := p.Values[key]; !ok {
		p.Keys = append(p.Keys, key)
	}
	p.Values[key] = value
}

func (p *Parameters) Get(key string) (any, bool) {
	v, ok := p.Values[key]
	return v, ok
}

// InnerList is a list of Items with optional parameters on the list itself.
type InnerList struct {
	Items  []Item
	Params Parameters
}

// Member is either an Item or InnerList in a dictionary/list.
type Member struct {
	IsInnerList bool
	Item        Item
	InnerList   InnerList
}

// Dictionary is an ordered map of name→Member.
type Dictionary struct {
	Keys   []string
	Values map[string]Member
}

func NewDictionary() Dictionary {
	return Dictionary{Values: make(map[string]Member)}
}

func (d *Dictionary) Set(key string, m Member) {
	if _, ok := d.Values[key]; !ok {
		d.Keys = append(d.Keys, key)
	}
	d.Values[key] = m
}

func (d *Dictionary) Get(key string) (Member, bool) {
	m, ok := d.Values[key]
	return m, ok
}

// --- Parsing ---

type parser struct {
	input string
	pos   int
}

func (p *parser) remaining() string {
	if p.pos >= len(p.input) {
		return ""
	}
	return p.input[p.pos:]
}

func (p *parser) peek() (byte, bool) {
	if p.pos >= len(p.input) {
		return 0, false
	}
	return p.input[p.pos], true
}

func (p *parser) advance() {
	p.pos++
}

func (p *parser) skipSP() {
	for p.pos < len(p.input) && p.input[p.pos] == ' ' {
		p.pos++
	}
}

func (p *parser) skipOWS() {
	for p.pos < len(p.input) && (p.input[p.pos] == ' ' || p.input[p.pos] == '\t') {
		p.pos++
	}
}

// ParseDictionary parses an sf-dictionary from a header value.
func ParseDictionary(input string) (Dictionary, error) {
	p := &parser{input: strings.TrimSpace(input)}
	return p.parseDictionary()
}

func (p *parser) parseDictionary() (Dictionary, error) {
	d := NewDictionary()
	p.skipSP()
	if p.pos >= len(p.input) {
		return d, nil
	}

	for {
		key, err := p.parseKey()
		if err != nil {
			return d, err
		}
		var m Member
		ch, ok := p.peek()
		if ok && ch == '=' {
			p.advance()
			m, err = p.parseMember()
		} else {
			// Boolean true shorthand
			m = Member{Item: Item{Value: true, Params: NewParameters()}}
			m.Item.Params, err = p.parseParameters()
		}
		if err != nil {
			return d, err
		}
		d.Set(key, m)

		p.skipOWS()
		if p.pos >= len(p.input) {
			return d, nil
		}
		ch, ok = p.peek()
		if !ok || ch != ',' {
			return d, fmt.Errorf("sfv: expected ',' in dictionary at pos %d", p.pos)
		}
		p.advance()
		p.skipOWS()
		if p.pos >= len(p.input) {
			return d, fmt.Errorf("sfv: trailing comma in dictionary")
		}
	}
}

func (p *parser) parseMember() (Member, error) {
	ch, ok := p.peek()
	if ok && ch == '(' {
		il, err := p.parseInnerList()
		if err != nil {
			return Member{}, err
		}
		return Member{IsInnerList: true, InnerList: il}, nil
	}
	item, err := p.parseItem()
	if err != nil {
		return Member{}, err
	}
	return Member{Item: item}, nil
}

// ParseItem parses a single sf-item from a header value.
func ParseItem(input string) (Item, error) {
	p := &parser{input: strings.TrimSpace(input)}
	return p.parseItem()
}

func (p *parser) parseItem() (Item, error) {
	val, err := p.parseBareItem()
	if err != nil {
		return Item{}, err
	}
	params, err := p.parseParameters()
	if err != nil {
		return Item{}, err
	}
	return Item{Value: val, Params: params}, nil
}

func (p *parser) parseBareItem() (any, error) {
	ch, ok := p.peek()
	if !ok {
		return nil, errors.New("sfv: unexpected end of input")
	}
	switch {
	case ch == '"':
		return p.parseString()
	case ch == ':':
		return p.parseByteSequence()
	case ch == '?':
		return p.parseBoolean()
	case ch == '-' || (ch >= '0' && ch <= '9'):
		return p.parseIntegerOrDecimal()
	case ch == '*' || isAlpha(ch):
		return p.parseToken()
	default:
		return nil, fmt.Errorf("sfv: unexpected character %q at pos %d", ch, p.pos)
	}
}

func (p *parser) parseString() (string, error) {
	if ch, _ := p.peek(); ch != '"' {
		return "", errors.New("sfv: expected '\"'")
	}
	p.advance()
	var b strings.Builder
	for {
		ch, ok := p.peek()
		if !ok {
			return "", errors.New("sfv: unterminated string")
		}
		if ch == '\\' {
			p.advance()
			esc, ok := p.peek()
			if !ok {
				return "", errors.New("sfv: unterminated escape")
			}
			if esc != '"' && esc != '\\' {
				return "", fmt.Errorf("sfv: invalid escape \\%c", esc)
			}
			b.WriteByte(esc)
			p.advance()
		} else if ch == '"' {
			p.advance()
			return b.String(), nil
		} else if ch < 0x20 || ch > 0x7E {
			return "", fmt.Errorf("sfv: invalid string char 0x%02x", ch)
		} else {
			b.WriteByte(ch)
			p.advance()
		}
	}
}

// ByteSequence wraps a decoded byte sequence from base64.
type ByteSequence []byte

func (p *parser) parseByteSequence() (ByteSequence, error) {
	if ch, _ := p.peek(); ch != ':' {
		return nil, errors.New("sfv: expected ':'")
	}
	p.advance()
	start := p.pos
	for {
		ch, ok := p.peek()
		if !ok {
			return nil, errors.New("sfv: unterminated byte sequence")
		}
		if ch == ':' {
			encoded := p.input[start:p.pos]
			p.advance()
			decoded, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil {
				return nil, fmt.Errorf("sfv: invalid base64: %w", err)
			}
			return ByteSequence(decoded), nil
		}
		p.advance()
	}
}

func (p *parser) parseBoolean() (bool, error) {
	if ch, _ := p.peek(); ch != '?' {
		return false, errors.New("sfv: expected '?'")
	}
	p.advance()
	ch, ok := p.peek()
	if !ok {
		return false, errors.New("sfv: unexpected end after '?'")
	}
	p.advance()
	switch ch {
	case '0':
		return false, nil
	case '1':
		return true, nil
	default:
		return false, fmt.Errorf("sfv: invalid boolean value %q", ch)
	}
}

func (p *parser) parseIntegerOrDecimal() (any, error) {
	start := p.pos
	isDecimal := false
	if ch, _ := p.peek(); ch == '-' {
		p.advance()
	}
	for {
		ch, ok := p.peek()
		if !ok {
			break
		}
		if ch == '.' && !isDecimal {
			isDecimal = true
			p.advance()
			continue
		}
		if ch < '0' || ch > '9' {
			break
		}
		p.advance()
	}
	s := p.input[start:p.pos]
	if isDecimal {
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return nil, fmt.Errorf("sfv: invalid decimal: %w", err)
		}
		return f, nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("sfv: invalid integer: %w", err)
	}
	return n, nil
}

// Token represents an sf-token value.
type Token string

func (p *parser) parseToken() (Token, error) {
	start := p.pos
	ch, ok := p.peek()
	if !ok || (ch != '*' && !isAlpha(ch)) {
		return "", errors.New("sfv: invalid token start")
	}
	p.advance()
	for {
		ch, ok := p.peek()
		if !ok {
			break
		}
		if !isTChar(ch) && ch != ':' && ch != '/' {
			break
		}
		p.advance()
	}
	return Token(p.input[start:p.pos]), nil
}

func (p *parser) parseParameters() (Parameters, error) {
	params := NewParameters()
	for {
		ch, ok := p.peek()
		if !ok || ch != ';' {
			return params, nil
		}
		p.advance()
		p.skipSP()
		key, err := p.parseKey()
		if err != nil {
			return params, err
		}
		var val any = true
		ch, ok = p.peek()
		if ok && ch == '=' {
			p.advance()
			val, err = p.parseBareItem()
			if err != nil {
				return params, err
			}
		}
		params.Set(key, val)
	}
}

func (p *parser) parseKey() (string, error) {
	start := p.pos
	ch, ok := p.peek()
	if !ok {
		return "", errors.New("sfv: expected key")
	}
	if ch != '*' && !(ch >= 'a' && ch <= 'z') {
		return "", fmt.Errorf("sfv: invalid key start %q at pos %d", ch, p.pos)
	}
	p.advance()
	for {
		ch, ok := p.peek()
		if !ok {
			break
		}
		if !isKeyChar(ch) {
			break
		}
		p.advance()
	}
	return p.input[start:p.pos], nil
}

func (p *parser) parseInnerList() (InnerList, error) {
	if ch, _ := p.peek(); ch != '(' {
		return InnerList{}, errors.New("sfv: expected '('")
	}
	p.advance()
	var items []Item
	for {
		p.skipSP()
		ch, ok := p.peek()
		if !ok {
			return InnerList{}, errors.New("sfv: unterminated inner list")
		}
		if ch == ')' {
			p.advance()
			params, err := p.parseParameters()
			if err != nil {
				return InnerList{}, err
			}
			return InnerList{Items: items, Params: params}, nil
		}
		item, err := p.parseItem()
		if err != nil {
			return InnerList{}, err
		}
		items = append(items, item)
	}
}

// --- Serialization ---

// SerializeDictionary serializes a Dictionary to its string form.
func SerializeDictionary(d Dictionary) (string, error) {
	var b strings.Builder
	for i, key := range d.Keys {
		if i > 0 {
			b.WriteString(", ")
		}
		m := d.Values[key]
		b.WriteString(key)
		if m.IsInnerList {
			b.WriteString("=")
			s, err := serializeInnerList(m.InnerList)
			if err != nil {
				return "", err
			}
			b.WriteString(s)
		} else {
			if boolVal, ok := m.Item.Value.(bool); ok && boolVal {
				s, err := serializeParameters(m.Item.Params)
				if err != nil {
					return "", err
				}
				b.WriteString(s)
			} else {
				b.WriteString("=")
				s, err := serializeItem(m.Item)
				if err != nil {
					return "", err
				}
				b.WriteString(s)
			}
		}
	}
	return b.String(), nil
}

// SerializeItem serializes a single Item.
func SerializeItem(item Item) (string, error) {
	return serializeItem(item)
}

func serializeItem(item Item) (string, error) {
	var b strings.Builder
	s, err := serializeBareItem(item.Value)
	if err != nil {
		return "", err
	}
	b.WriteString(s)
	ps, err := serializeParameters(item.Params)
	if err != nil {
		return "", err
	}
	b.WriteString(ps)
	return b.String(), nil
}

func serializeBareItem(val any) (string, error) {
	switch v := val.(type) {
	case int64:
		return strconv.FormatInt(v, 10), nil
	case int:
		return strconv.Itoa(v), nil
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64), nil
	case string:
		return serializeString(v), nil
	case Token:
		return string(v), nil
	case bool:
		if v {
			return "?1", nil
		}
		return "?0", nil
	case ByteSequence:
		return ":" + base64.StdEncoding.EncodeToString(v) + ":", nil
	default:
		return "", fmt.Errorf("sfv: unsupported type %T", val)
	}
}

func serializeString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\\' || ch == '"' {
			b.WriteByte('\\')
		}
		b.WriteByte(ch)
	}
	b.WriteByte('"')
	return b.String()
}

func serializeParameters(params Parameters) (string, error) {
	var b strings.Builder
	for _, key := range params.Keys {
		b.WriteByte(';')
		b.WriteString(key)
		val := params.Values[key]
		if boolVal, ok := val.(bool); ok && boolVal {
			continue
		}
		b.WriteByte('=')
		s, err := serializeBareItem(val)
		if err != nil {
			return "", err
		}
		b.WriteString(s)
	}
	return b.String(), nil
}

func serializeInnerList(il InnerList) (string, error) {
	var b strings.Builder
	b.WriteByte('(')
	for i, item := range il.Items {
		if i > 0 {
			b.WriteByte(' ')
		}
		s, err := serializeItem(item)
		if err != nil {
			return "", err
		}
		b.WriteString(s)
	}
	b.WriteByte(')')
	ps, err := serializeParameters(il.Params)
	if err != nil {
		return "", err
	}
	b.WriteString(ps)
	return b.String(), nil
}

// --- Helpers ---

func isAlpha(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
}

func isTChar(ch byte) bool {
	return isAlpha(ch) || (ch >= '0' && ch <= '9') ||
		ch == '!' || ch == '#' || ch == '$' || ch == '%' || ch == '&' ||
		ch == '\'' || ch == '*' || ch == '+' || ch == '-' || ch == '.' ||
		ch == '^' || ch == '_' || ch == '`' || ch == '|' || ch == '~'
}

func isKeyChar(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
		ch == '_' || ch == '-' || ch == '.' || ch == '*'
}

func isAlphaLower(ch byte) bool {
	return ch >= 'a' && ch <= 'z'
}

// IsToken checks if a string value is a valid sf-token.
func IsToken(s string) bool {
	if len(s) == 0 {
		return false
	}
	if !isAlpha(s[0]) && s[0] != '*' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isTChar(s[i]) && s[i] != ':' && s[i] != '/' {
			return false
		}
	}
	return true
}

var _ = unicode.IsLetter // keep import for future use
