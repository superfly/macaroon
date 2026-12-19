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

func ptr[T any](t T) *T {
	return &t
}
