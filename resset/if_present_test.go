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

	msgpackDecoded, err := cs.Clone()
	assert.NoError(t, err)

	data, err := json.Marshal(cs)
	assert.NoError(t, err)
	jsonDecoded := new(macaroon.CaveatSet)
	assert.NoError(t, json.Unmarshal(data, jsonDecoded))

	for _, decoded := range []*macaroon.CaveatSet{msgpackDecoded, jsonDecoded} {
		wrapper := decoded.Caveats[0].(*IfPresent)
		assert.NotZero(t, wrapper.Ifs)
		assert.Equal(t, 0, len(wrapper.Ifs.Caveats))
		assert.NoError(t, decoded.Validate(&testAccess{Action: ActionRead}))
		assert.True(t, errors.Is(decoded.Validate(&testAccess{Action: ActionWrite}), ErrUnauthorizedForAction))
	}
}

func TestIfPresentRejectsNullBody(t *testing.T) {
	var decoded macaroon.CaveatSet
	err := json.Unmarshal([]byte(`[{"type":"IfPresent","body":null}]`), &decoded)
	assert.True(t, errors.Is(err, macaroon.ErrBadCaveat))
	assert.True(t, errors.Is(err, macaroon.ErrUnauthorized))
}
