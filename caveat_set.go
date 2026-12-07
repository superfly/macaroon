package macaroon

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/superfly/macaroon/internal/merr"
	msgpack "github.com/vmihailenco/msgpack/v5"
)

// CaveatSet is how a set of caveats is serailized/encoded.
type CaveatSet struct {
	Caveats []Caveat
}

var (
	_ msgpack.CustomEncoder = (*CaveatSet)(nil)
	_ msgpack.CustomDecoder = (*CaveatSet)(nil)
	_ msgpack.Marshaler     = (*CaveatSet)(nil)
)

// Create a new CaveatSet comprised of the specified caveats.
func NewCaveatSet(caveats ...Caveat) *CaveatSet {
	return &CaveatSet{append([]Caveat{}, caveats...)}
}

// Decodes a set of serialized caveats.
func DecodeCaveats(buf []byte) (*CaveatSet, error) {
	cavs := new(CaveatSet)

	if err := unmarshalWire(buf, cavs); err != nil {
		return nil, err
	}

	return cavs, nil
}

// Clone creates a deep copy of the CaveatSet by serializing and re-parsing it.
func (c *CaveatSet) Clone() (*CaveatSet, error) {
	buf, err := c.MarshalMsgpack()
	if err != nil {
		return nil, err
	}

	return DecodeCaveats(buf)
}

// Validates that the caveat set permits the specified accesses.
func (c *CaveatSet) Validate(accesses ...Access) error {
	return Validate(c, accesses...)
}

// Helper for validating concretely-typed accesses.
func Validate[A Access](cs *CaveatSet, accesses ...A) error {
	var err error
	for _, access := range accesses {
		if ferr := access.Validate(); ferr != nil {
			err = merr.Append(err, ferr)
			continue
		}

		err = merr.Append(err, cs.validateAccess(access))
	}

	return err
}

func (c *CaveatSet) validateAccess(access Access) error {
	var err error
	for _, caveat := range c.Caveats {
		if IsAttestation(caveat) {
			continue
		}

		err = merr.Append(err, caveat.Prohibits(access))
	}

	return err
}

// GetCaveats gets any caveats of type T, including those nested within
// IfPresent caveats.
func GetCaveats[T Caveat](c *CaveatSet) (ret []T) {
	if c == nil {
		return nil
	}
	for _, cav := range c.Caveats {
		if typed, ok := cav.(T); ok {
			ret = append(ret, typed)
		}

		if wc, isWrapper := cav.(WrapperCaveat); isWrapper {
			wrapped := wc.Unwrap()
			if wrapped == nil || len(wrapped.Caveats) == 0 {
				continue
			}
			ret = append(ret, GetCaveats[T](wrapped)...)
		}
	}
	return ret
}

// Implements msgpack.Marshaler
func (c CaveatSet) MarshalMsgpack() ([]byte, error) {
	return encode(c)
}

// Implements msgpack.CustomEncoder
func (c CaveatSet) EncodeMsgpack(enc *msgpack.Encoder) error {
	if err := enc.EncodeArrayLen(len(c.Caveats) * 2); err != nil {
		return err
	}

	for _, cav := range c.Caveats {
		if err := enc.EncodeUint(uint64(cav.CaveatType())); err != nil {
			return err
		}

		if err := enc.Encode(cav); err != nil {
			return err
		}
	}

	return nil
}

// Implements msgpack.CustomDecoder
func (c *CaveatSet) DecodeMsgpack(dec *msgpack.Decoder) error {
	aLen, err := dec.DecodeArrayLen()
	if err != nil {
		return err
	}
	if aLen%2 != 0 {
		return errors.New("bad caveat container")
	}

	nCavs := aLen / 2

	// aLen is attacker-controlled, so it must not size the allocation.
	if c.Caveats == nil {
		c.Caveats = make([]Caveat, 0)
	}

	for i := 0; i < nCavs; i++ {
		t, err := dec.DecodeUint()
		if err != nil {
			return err
		}

		cav := typeToCaveat(CaveatType(t))
		if err := dec.Decode(cav); err != nil {
			return err
		}

		if err := validateDecodedCaveat(cav); err != nil {
			return err
		}

		c.Caveats = append(c.Caveats, cav)
	}

	return nil
}

func validateDecodedCaveat(cav Caveat) error {
	if cav == nil {
		return fmt.Errorf("%w: missing caveat body", ErrBadCaveat)
	}
	if wrapper, ok := cav.(WrapperCaveat); ok {
		wrapped := wrapper.Unwrap()
		if wrapped == nil || len(wrapped.Caveats) == 0 {
			return fmt.Errorf("%w: %s has empty nested caveat set", ErrBadCaveat, cav.Name())
		}
	}
	return nil
}

func (c CaveatSet) MarshalJSON() ([]byte, error) {
	var (
		jcavs = make([]jsonCaveat, len(c.Caveats))
		err   error
	)

	for i := range c.Caveats {
		ct := c.Caveats[i].CaveatType()
		cts := caveatTypeToString(ct)
		if cts == "" {
			return nil, fmt.Errorf("unregistered caveat type: %d", ct)
		}

		jcavs[i] = jsonCaveat{
			Type: cts,
		}

		if jcavs[i].Body, err = json.Marshal(c.Caveats[i]); err != nil {
			return nil, err
		}
	}

	return json.Marshal(jcavs)
}

func (c *CaveatSet) UnmarshalJSON(b []byte) error {
	jcavs := []jsonCaveat{}

	if err := json.Unmarshal(b, &jcavs); err != nil {
		return err
	}

	c.Caveats = make([]Caveat, len(jcavs))
	for i := range jcavs {
		t := caveatTypeFromString(jcavs[i].Type)

		cav := typeToCaveat(t)
		if err := json.Unmarshal(jcavs[i].Body, &cav); err != nil {
			return err
		}
		if err := validateDecodedCaveat(cav); err != nil {
			return err
		}
		c.Caveats[i] = cav
	}

	return nil
}

type jsonCaveat struct {
	Type string          `json:"type"`
	Body json.RawMessage `json:"body"`
}
