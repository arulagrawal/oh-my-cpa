package management

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"

	"gopkg.in/yaml.v3"
)

const clientKeyQuotaEndpoint = "/routing/client-key-quota"

type ClientKeyRouting struct {
	Secret      string                                `yaml:"secret-key" json:"secret-key"`
	Keys        map[string]ClientKeyRoutePolicy       `yaml:"keys" json:"keys"`
	Connections map[string]ClientKeyConnectionSharing `yaml:"connections,omitempty" json:"connections,omitempty"`
}

type ClientKeyRoutePolicy struct {
	Primary []string                    `yaml:"primary" json:"primary"`
	Shared  []ClientKeySharedConnection `yaml:"shared,omitempty" json:"shared,omitempty"`
}

type ClientKeySharedConnection struct {
	AuthIndex string `yaml:"auth_index" json:"auth_index"`
}

// ClientKeyConnectionSharing caps what all keys that do not own a connection may use of
// it together, as a percentage of each window. Nil leaves the gateway default.
type ClientKeyConnectionSharing struct {
	OthersFiveHour *int `yaml:"others_five_hour,omitempty" json:"others_five_hour,omitempty"`
	OthersWeekly   *int `yaml:"others_weekly,omitempty" json:"others_weekly,omitempty"`
}

// Defaults the gateway applies to a connection with no stored limit.
const (
	DefaultOthersFiveHourLimit = 50
	DefaultOthersWeeklyLimit   = 25
)

func (s ClientKeyConnectionSharing) Limits() (fiveHour, weekly int) {
	fiveHour, weekly = DefaultOthersFiveHourLimit, DefaultOthersWeeklyLimit
	if s.OthersFiveHour != nil {
		fiveHour = *s.OthersFiveHour
	}
	if s.OthersWeekly != nil {
		weekly = *s.OthersWeekly
	}
	return fiveHour, weekly
}

func ParseClientKeyRouting(raw string) (ClientKeyRouting, []string, error) {
	var document struct {
		Access struct {
			APIKeys []string         `yaml:"api-keys"`
			Routing ClientKeyRouting `yaml:"key-routing"`
		} `yaml:"access"`
	}
	if err := yaml.Unmarshal([]byte(raw), &document); err != nil {
		return ClientKeyRouting{}, nil, errors.New("invalid gateway routing configuration")
	}
	routing := document.Access.Routing
	if routing.Keys == nil {
		routing.Keys = make(map[string]ClientKeyRoutePolicy)
	}
	return routing, document.Access.APIKeys, nil
}

func (r ClientKeyRouting) Fingerprint(key string) string {
	mac := hmac.New(sha256.New, []byte(r.Secret))
	mac.Write([]byte(key))
	return hex.EncodeToString(mac.Sum(nil))
}

func (r ClientKeyRouting) SharedIndexes(keys []string) map[string]bool {
	indexes := make(map[string]bool)
	for _, key := range keys {
		for _, shared := range r.Keys[r.Fingerprint(key)].Shared {
			indexes[shared.AuthIndex] = true
		}
	}
	return indexes
}

// Owners maps each connection to the keys that hold it as a primary, as usage-record
// identities. Every other key counts as an "other" on that connection.
func (r ClientKeyRouting) Owners(keys []string, usageIdentity func(string) (string, error)) (map[string][]string, error) {
	owners := make(map[string][]string)
	for _, key := range keys {
		primary := r.Keys[r.Fingerprint(key)].Primary
		if len(primary) == 0 {
			continue
		}
		identity, err := usageIdentity(key)
		if err != nil {
			return nil, err
		}
		for _, index := range primary {
			owners[index] = append(owners[index], identity)
		}
	}
	return owners, nil
}

func (c *Client) SupportsClientKeyRouting(ctx context.Context) (bool, error) {
	var response struct {
		Supported bool `json:"supported"`
	}
	err := c.DoJSON(ctx, http.MethodGet, clientKeyQuotaEndpoint, &response)
	var httpErr *HTTPError
	if errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusNotFound {
		return false, nil
	}
	return response.Supported, err
}

type ClientKeyQuotaReading struct {
	ObservedAt        int64   `json:"observed_at"`
	FiveHourResetAt   int64   `json:"five_hour_reset_at"`
	WeeklyResetAt     int64   `json:"weekly_reset_at"`
	FiveHourRemaining float64 `json:"five_hour_remaining"`
	WeeklyRemaining   float64 `json:"weekly_remaining"`
	// OthersFiveHourUsed and OthersWeeklyUsed are the window percentages consumed by
	// traffic that is not the owners' own.
	OthersFiveHourUsed float64 `json:"others_five_hour_used"`
	OthersWeeklyUsed   float64 `json:"others_weekly_used"`
}

func (c *Client) ReplaceClientKeyQuota(ctx context.Context, readings map[string]ClientKeyQuotaReading) error {
	return c.doJSONBody(ctx, http.MethodPut, clientKeyQuotaEndpoint, readings, nil)
}

func (c *Client) ReplaceClientKeyRouting(ctx context.Context, routing ClientKeyRouting, expectedETag string) error {
	path := []string{"access", "key-routing"}
	stored, err := c.keepStoredConfigChecked(ctx, func(stored string) error {
		if storedConfigVersion(stored) != expectedETag {
			return ErrConfigChanged
		}
		return nil
	})
	if err != nil {
		return err
	}
	body, err := json.Marshal(routing)
	if err != nil {
		return err
	}
	version := expectedETag
	_, err = c.writeConfigAt(ctx, http.MethodPut, configPathEndpoint(path), body, "application/json", &version)
	scrubWriteRejection(err, stored, []ConfigChange{{Path: path, Value: map[string]any{"secret-key": routing.Secret}}})
	return err
}
