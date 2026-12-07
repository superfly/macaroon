package resset

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/alecthomas/assert/v2"
	"github.com/superfly/macaroon"
)

func TestIfPresent(t *testing.T) {
	cavs := []macaroon.Caveat{
		cavParent(ActionRead|ActionWrite|ActionCreate|ActionDelete, 123),
		&IfPresent{
			Ifs:  macaroon.NewCaveatSet(cavChild(ActionRead|ActionDelete|ActionControl, 234)),
			Else: ActionRead | ActionCreate,
		},
	}

	decoded, err := macaroon.NewCaveatSet(cavs...).Clone()
	assert.NoError(t, err)
	no := func(expected error, f Access) {
		t.Helper()
		err := decoded.Validate(f)
		assert.Error(t, err)
		assert.True(t, errors.Is(err, expected))
	}
	yes := func(f Access) {
		t.Helper()
		assert.NoError(t, decoded.Validate(f))
	}

	// failing before IfPresent
	no(ErrResourceUnspecified, &testAccess{ChildResource: ptr(uint64(234)), Action: ActionRead})                                       // no parent
	no(ErrUnauthorizedForResource, &testAccess{ParentResource: ptr(uint64(987)), ChildResource: ptr(uint64(234)), Action: ActionRead}) // bad parent

	// hit if block (success)
	yes(&testAccess{ParentResource: ptr(uint64(123)), ChildResource: ptr(uint64(234)), Action: ActionRead | ActionDelete})

	// hit if block (failure)
	no(ErrUnauthorizedForResource, &testAccess{ParentResource: ptr(uint64(123)), ChildResource: ptr(uint64(876)), Action: ActionRead})  // wrong child
	no(ErrUnauthorizedForAction, &testAccess{ParentResource: ptr(uint64(123)), ChildResource: ptr(uint64(234)), Action: ActionWrite})   // action disallowed by child caveat
	no(ErrUnauthorizedForAction, &testAccess{ParentResource: ptr(uint64(123)), ChildResource: ptr(uint64(234)), Action: ActionControl}) // action disallowed by parent caveat

	// hit else block (success)
	yes(&testAccess{ParentResource: ptr(uint64(123)), Action: ActionRead | ActionCreate})

	// hit else block (failure)
	no(ErrUnauthorizedForAction, &testAccess{ParentResource: ptr(uint64(123)), Action: ActionWrite})   // action allowed earlier, disallowed by else
	no(ErrUnauthorizedForAction, &testAccess{ParentResource: ptr(uint64(123)), Action: ActionControl}) // action only allowed by if
}

func TestIfPresentRejectsMissingNestedSet(t *testing.T) {
	for _, tc := range []struct {
		name    string
		wrapper *IfPresent
	}{
		{"direct", &IfPresent{}},
		{"nested", &IfPresent{Ifs: macaroon.NewCaveatSet(&IfPresent{})}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cs := macaroon.NewCaveatSet(tc.wrapper)
			data, err := json.Marshal(cs)
			assert.NoError(t, err)
			err = json.Unmarshal(data, new(macaroon.CaveatSet))
			assert.True(t, errors.Is(err, macaroon.ErrBadCaveat))
			decoded, err := cs.Clone()
			if decoded != nil || !errors.Is(err, macaroon.ErrBadCaveat) || !errors.Is(err, macaroon.ErrUnauthorized) {
				t.Fatalf("expected unauthorized bad caveat, got set %v, error %v", decoded, err)
			}
		})
	}
}

func TestIfPresentAllowsEmptyNestedSet(t *testing.T) {
	cs := macaroon.NewCaveatSet(&IfPresent{
		Ifs:  macaroon.NewCaveatSet(),
		Else: ActionRead,
	})

	decoded, err := cs.Clone()
	assert.NoError(t, err)
	assert.Equal(t, 0, len(macaroon.GetCaveats[*IfPresent](decoded)[0].Ifs.Caveats))
	assert.NoError(t, decoded.Validate(&testAccess{Action: ActionRead}))
	assert.True(t, errors.Is(decoded.Validate(&testAccess{Action: ActionWrite}), ErrUnauthorizedForAction))

	data, err := json.Marshal(cs)
	assert.NoError(t, err)
	decoded = new(macaroon.CaveatSet)
	assert.NoError(t, json.Unmarshal(data, decoded))
	assert.Equal(t, 0, len(macaroon.GetCaveats[*IfPresent](decoded)[0].Ifs.Caveats))
	assert.NoError(t, decoded.Validate(&testAccess{Action: ActionRead}))
	assert.True(t, errors.Is(decoded.Validate(&testAccess{Action: ActionWrite}), ErrUnauthorizedForAction))
}

func TestIfPresentRejectsNullBody(t *testing.T) {
	var decoded macaroon.CaveatSet
	err := json.Unmarshal([]byte(`[{"type":"IfPresent","body":null}]`), &decoded)
	assert.True(t, errors.Is(err, macaroon.ErrBadCaveat))
	assert.True(t, errors.Is(err, macaroon.ErrUnauthorized))
}

func FuzzCaveatSetDecodeAndTraverse(f *testing.F) {
	for _, cs := range []*macaroon.CaveatSet{
		macaroon.NewCaveatSet(&IfPresent{}),
		macaroon.NewCaveatSet(&IfPresent{Ifs: macaroon.NewCaveatSet()}),
		macaroon.NewCaveatSet(&IfPresent{Ifs: macaroon.NewCaveatSet(&IfPresent{})}),
		macaroon.NewCaveatSet(&IfPresent{Ifs: macaroon.NewCaveatSet(cavChild(ActionRead, 1))}),
	} {
		msgpackData, err := cs.MarshalMsgpack()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(uint8(0), msgpackData)

		jsonData, err := json.Marshal(cs)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(uint8(1), jsonData)
	}

	f.Fuzz(func(t *testing.T, encoding uint8, data []byte) {
		var (
			cs  *macaroon.CaveatSet
			err error
		)
		if encoding%2 == 0 {
			cs, err = macaroon.DecodeCaveats(data)
		} else {
			cs = new(macaroon.CaveatSet)
			err = json.Unmarshal(data, cs)
		}
		if err != nil {
			return
		}

		_ = macaroon.GetCaveats[*IfPresent](cs)
		_ = cs.Validate(&testAccess{Action: ActionRead})
	})
}
