package auth

import (
	"encoding/json"
	"errors"
	"math/big"
	"testing"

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

	// Signed in elsewhere, or not through WorkOS: the error is the caveat, so the
	// discharge service can tell which sign-in to ask for.
	for _, dr := range []*DischargeRequest{
		signedIn("org_456"),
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
}

func ptr[T any](t T) *T {
	return &t
}
