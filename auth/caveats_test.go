package auth

import (
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"testing"
	"time"

	"github.com/alecthomas/assert/v2"
	"github.com/superfly/macaroon"
)

func TestCaveatSerialization(t *testing.T) {
	cs := macaroon.NewCaveatSet(
		RequireUser(123),
		RequireOrganization(123),
		RequireGoogleHD("123"),
		RequireGitHubOrg(123),
		RequireWorkOSOrganization("org_123"),
		ptr(MaxValidity(60)),
		ptr(FlyioUserID(123)),
		ptr(GitHubUserID(123)),
		(*GoogleUserID)(new(big.Int).SetBytes([]byte{
			0xDE, 0xAD, 0xBE, 0xEF,
			0xDE, 0xAD, 0xBE, 0xEF,
			123,
		})),
	)

	b, err := json.Marshal(cs)
	assert.NoError(t, err)

	cs2 := macaroon.NewCaveatSet()
	err = json.Unmarshal(b, cs2)
	assert.NoError(t, err)
	assert.Equal(t, cs, cs2)

	b, err = cs.MarshalMsgpack()
	assert.NoError(t, err)
	cs2, err = macaroon.DecodeCaveats(b)
	assert.NoError(t, err)
	assert.Equal(t, cs, cs2)
}

func TestConfineWorkOSOrganization(t *testing.T) {
	// web writes this caveat by number, so the number is part of the wire format.
	assert.Equal(t, macaroon.CaveatType(33), CavConfineWorkOSOrganization)

	cav := RequireWorkOSOrganization("org_123")
	signedIn := func(orgIDs ...string) *DischargeRequest {
		dr := &DischargeRequest{}
		for _, id := range orgIDs {
			dr.WorkOS = append(dr.WorkOS, &WorkOSAuth{OrganizationID: id})
		}
		return dr
	}

	assert.NoError(t, cav.Prohibits(signedIn("org_456", "org_123")))

	// Only a discharge request can satisfy it.
	assert.True(t, errors.Is(cav.Prohibits(nil), macaroon.ErrInvalidAccess))

	// Signed in elsewhere, or not through WorkOS: the error is the caveat, so the
	// discharge service can tell which sign-in to ask for.
	for _, dr := range []*DischargeRequest{
		signedIn("org_456"),
		{WorkOS: []*WorkOSAuth{nil}},
		{Google: []*GoogleAuth{{HD: "org_123"}}},
	} {
		err := cav.Prohibits(dr)
		var got *ConfineWorkOSOrganization
		assert.True(t, errors.As(err, &got))
		assert.Equal(t, cav, got)
	}

	// A caveat naming no organization matches no sign-in, even one recorded
	// without an organization.
	assert.True(t, errors.Is(RequireWorkOSOrganization("").Prohibits(signedIn("")), macaroon.ErrBadCaveat))
	assert.True(t, errors.Is((*ConfineWorkOSOrganization)(nil).Prohibits(signedIn("org_123")), macaroon.ErrBadCaveat))
}

func TestMaxValidityProhibits(t *testing.T) {
	const maxSeconds = MaxValidity(math.MaxInt64 / time.Second)
	req := &DischargeRequest{Expiry: time.Now().Add(time.Minute)}
	assert.NoError(t, ptr(MaxValidity(60)).Prohibits(req))
	assert.NoError(t, ptr(maxSeconds).Prohibits(req))
	assert.True(t, errors.Is(ptr(MaxValidity(30)).Prohibits(req), macaroon.ErrUnauthorized))

	for _, seconds := range []MaxValidity{MaxValidity(time.Minute), maxSeconds + 1, math.MaxUint64} {
		err := macaroon.NewCaveatSet(&seconds).Validate(req)
		assert.True(t, errors.Is(err, macaroon.ErrBadCaveat), "MaxValidity(%d): %v", seconds, err)
		assert.Contains(t, err.Error(), "overflows time.Duration")
	}
}

func TestGetMaxValidity(t *testing.T) {
	const maxSeconds = MaxValidity(math.MaxInt64 / time.Second)
	for _, tc := range []struct {
		name    string
		limits  []MaxValidity
		want    time.Duration
		present bool
	}{
		{"absent", nil, math.MaxInt64, false},
		{"zero", []MaxValidity{0}, 0, true},
		{"shortest", []MaxValidity{120, 60, 90}, time.Minute, true},
		{"largest valid", []MaxValidity{maxSeconds}, time.Duration(maxSeconds) * time.Second, true},
		{"first overflow", []MaxValidity{maxSeconds + 1}, 0, true},
		{"legacy minute", []MaxValidity{MaxValidity(time.Minute)}, 0, true},
		{"overflow with valid limit", []MaxValidity{60, MaxValidity(time.Minute)}, 0, true},
		{"max uint64", []MaxValidity{math.MaxUint64}, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cs := macaroon.NewCaveatSet()
			for _, limit := range tc.limits {
				cs.Caveats = append(cs.Caveats, &limit)
			}
			got, ok := GetMaxValidity(cs)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.present, ok)
		})
	}
}

func ptr[T any](t T) *T {
	return &t
}
