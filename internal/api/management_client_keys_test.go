package api

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/oh-my-cpa/oh-my-cpa/internal/cpa/management"
	"github.com/oh-my-cpa/oh-my-cpa/internal/repository"
	"github.com/oh-my-cpa/oh-my-cpa/internal/security"
)

// The caller keys leave the process masked unless the caller asks for the values,
// which is the same `include_keys=true` opt-in the provider list uses.
//
// The key page is the only reader that asks: it joins this list against the
// configuration document it edits, by the key text, because neither substitute
// identity works - a mask is not unique (it keeps a short head and tail, so two
// keys can share one) and an index moves when CPA's `api-keys` list is edited. Every
// other reader renders the mask and has no use for the value.
func TestManagementClientAPIKeysEndpoints(t *testing.T) {
	client, baseURL, state := startProviderTestServer(t)

	// 1. GET client API keys: the list reports the keys as masks by default. Asserted
	// on the raw body as well as the decoded field, because "no plaintext key in the
	// response" is a property of the whole payload, not of one field of it.
	resp, payload := getJSON(t, client, baseURL+"/omc/api/v1/management/api-keys")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get keys status = %d body %s", resp.StatusCode, payload)
	}
	if payloadStr := string(payload); strings.Contains(payloadStr, "sk-original-key-1") {
		t.Fatalf("the default key list must not carry a plaintext key: %s", payloadStr)
	}

	var res struct {
		Keys []ClientAPIKeyItemDTO `json:"keys"`
	}
	if err := json.Unmarshal(payload, &res); err != nil || len(res.Keys) != 2 {
		t.Fatalf("unexpected keys response: %s", payload)
	}
	if want := security.MaskSecret("sk-original-key-1"); res.Keys[0].Key != want {
		t.Fatalf("default key = %q, want the display mask %q", res.Keys[0].Key, want)
	}
	// The identity fields are computed from the value, not from what is displayed,
	// so masking the field must not change them.
	if res.Keys[0].Length != len("sk-original-key-1") || res.Keys[0].Fingerprint == "" {
		t.Fatalf("masking the display value must keep the identity: %#v", res.Keys[0])
	}

	// 2. GET with the opt-in: the page that edits the keys joins on the value.
	resp, payload = getJSON(t, client, baseURL+"/omc/api/v1/management/api-keys?include_keys=true")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get keys status = %d body %s", resp.StatusCode, payload)
	}
	if err := json.Unmarshal(payload, &res); err != nil {
		t.Fatalf("unexpected keys response: %s", payload)
	}
	if res.Keys[0].Key != "sk-original-key-1" {
		t.Fatalf("an opted-in key list must carry the value, got %q", res.Keys[0].Key)
	}

	// 3. POST client API key: the response names the row it added - the index the new
	// key occupies - and does not echo back a secret the requester just sent.
	createBody := `{"key":"sk-new-client-key-3333"}`
	resp, payload = doJSON(t, client, http.MethodPost, baseURL+"/omc/api/v1/management/api-keys", createBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create key status = %d body %s", resp.StatusCode, payload)
	}
	if payloadStr := string(payload); strings.Contains(payloadStr, "sk-new-client-key-3333") {
		t.Fatalf("the create response must not echo the key: %s", payloadStr)
	}
	// Decoded as well as scanned: the assertion above pins the absence of the secret,
	// this one pins what the response actually says, so a body that quietly dropped
	// the fields would not pass as "no echo".
	var created struct {
		Status string `json:"status"`
		Index  int    `json:"index"`
		Key    string `json:"key"`
	}
	if err := json.Unmarshal(payload, &created); err != nil {
		t.Fatalf("create response is not JSON: %s", payload)
	}
	wantKey := security.MaskSecret("sk-new-client-key-3333")
	if created.Index != 2 || created.Key != wantKey || created.Status != "ok" {
		t.Fatalf("create response = %+v, want status ok, index 2, key %q", created, wantKey)
	}

	state.mu.Lock()
	keyCount := len(state.clientKeys)
	lastInserted := state.clientKeys[keyCount-1]
	state.mu.Unlock()
	if keyCount != 3 || lastInserted != "sk-new-client-key-3333" {
		t.Fatalf("CPA clientKeys not updated properly: %#v", state.clientKeys)
	}

	// 4. DELETE client API key
	delResp, _ := doJSON(t, client, http.MethodDelete, baseURL+"/omc/api/v1/management/api-keys/0", "")
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("delete key status = %d", delResp.StatusCode)
	}

	state.mu.Lock()
	keyCountAfterDel := len(state.clientKeys)
	state.mu.Unlock()
	if keyCountAfterDel != 2 {
		t.Fatalf("expected 2 keys after delete, got %d", keyCountAfterDel)
	}
}

func TestManagementClientAPIKeyAcceptsMaxLengthAndDistinguishes413(t *testing.T) {
	client, baseURL, _ := startProviderTestServer(t)

	// An exact 8192-byte key is allowed by the length check and must not trip the
	// JSON body reader before validation runs.
	maxKey := "sk-" + strings.Repeat("k", 8192-3)
	createBody, _ := json.Marshal(map[string]string{"key": maxKey})
	resp, payload := doJSON(t, client, http.MethodPost, baseURL+"/omc/api/v1/management/api-keys", string(createBody))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("8192-byte key status = %d body %s, want 200", resp.StatusCode, payload)
	}

	// 8193 bytes must reach the field validator and return 400 (not 413 or malformed JSON).
	tooLongKey := "sk-" + strings.Repeat("k", 8193-3)
	tooLongBody, _ := json.Marshal(map[string]string{"key": tooLongKey})
	resp, payload = doJSON(t, client, http.MethodPost, baseURL+"/omc/api/v1/management/api-keys", string(tooLongBody))
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(payload), "exceeds maximum length") {
		t.Fatalf("8193-byte key status = %d body %s, want 400 exceeds maximum length", resp.StatusCode, payload)
	}

	// Exceeding the JSON body limit returns 413 request_too_large.
	oversized := `{"key":"` + strings.Repeat("z", managementClientKeyBodyLimit+64) + `"}`
	resp, payload = doJSON(t, client, http.MethodPost, baseURL+"/omc/api/v1/management/api-keys", oversized)
	if resp.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(string(payload), requestTooLargeCode) {
		t.Fatalf("oversized body status = %d body %s, want 413 request_too_large", resp.StatusCode, payload)
	}
}

func TestClientKeyRoutingValidatesPrimaryAndSharedConnections(t *testing.T) {
	connections := clientKeyRoutingConnections([]management.AuthFile{
		{AuthIndex: "claude", Provider: "claude", Name: "claude-leason"},
		{AuthIndex: "ambiguous", Provider: "claude", Name: "first"},
		{AuthIndex: "ambiguous", Provider: "claude", Name: "second"},
	})
	addClientKeyAPIConnections(connections, []ProviderItemDTO{
		{Name: "Claude API", Family: "claude", AuthIndexes: []string{"api"}},
	})
	policy := management.ClientKeyRoutePolicy{
		Primary: []string{"api"},
		Shared:  []management.ClientKeySharedConnection{{AuthIndex: "claude"}},
	}
	if !validClientKeyPolicy(policy, connections) {
		t.Fatal("an API connection can be primary and Claude OAuth can be shared")
	}
	policy.Shared[0] = management.ClientKeySharedConnection{AuthIndex: "api"}
	policy.Primary = []string{"claude"}
	if validClientKeyPolicy(policy, connections) {
		t.Fatal("accepted an API connection without OAuth quota as shared")
	}
	policy.Primary, policy.Shared = []string{"ambiguous"}, nil
	if validClientKeyPolicy(policy, connections) {
		t.Fatal("accepted an ambiguous connection")
	}
}

func TestClientKeyQuotaReadingUsesAccountWideClaudeWindows(t *testing.T) {
	snapshot := repository.QuotaSnapshotRecord{
		Provider: "claude", ObservedAtMS: 100,
		WindowsJSON: `[
			{"id":"five_hour","scope":"standard","remaining_percent":60,"reset_at_ms":200},
			{"id":"seven_day","scope":"standard","remaining_percent":80,"reset_at_ms":300},
			{"id":"seven_day_opus","scope":"model","remaining_percent":10,"reset_at_ms":400}
		]`,
	}
	reading, ok := clientKeyQuotaReading("claude", snapshot)
	if !ok || reading.FiveHourRemaining != 60 || reading.WeeklyRemaining != 80 ||
		reading.ObservedAt != 100 || reading.FiveHourResetAt != 200 || reading.WeeklyResetAt != 300 {
		t.Fatalf("unexpected reading: %+v, %v", reading, ok)
	}
	snapshot.WindowsJSON = `[{"id":"seven_day_opus","scope":"model","remaining_percent":90,"reset_at_ms":300}]`
	if _, ok := clientKeyQuotaReading("claude", snapshot); ok {
		t.Fatal("accepted quota without both account windows")
	}
}

func TestClientKeyRoutingRejectsRotatingScopedKey(t *testing.T) {
	routing := management.ClientKeyRouting{Secret: strings.Repeat("12", 32)}
	raw := "access:\n  api-keys: [scoped, unrestricted]\n  key-routing:\n    secret-key: " + routing.Secret +
		"\n    keys:\n      " + routing.Fingerprint("scoped") + ": { primary: [alpha] }\n"
	if err := checkClientKeyRotation(raw, "scoped"); !errors.Is(err, errClientKeyScoped) {
		t.Fatalf("scoped rotation = %v", err)
	}
	if err := checkClientKeyRotation(raw, "unrestricted"); err != nil {
		t.Fatalf("unrestricted rotation = %v", err)
	}
}

func TestClientKeyRoutingFacadeChecksRevisionAndWritesOnePolicy(t *testing.T) {
	const raw = "config-version: 8\naccess: {api-keys: [tenant-key]}\n"
	etag := fmt.Sprintf(`"%x"`, sha256.Sum256([]byte(raw)))
	var writes atomic.Int32
	var keyFingerprint string
	client, baseURL, _ := startDashboardTestServerStoring(t, raw, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v8/management/config.yaml":
			w.Header().Set("ETag", etag)
			_, _ = w.Write([]byte(raw))
		case "GET /v8/management/routing/client-key-quota":
			_, _ = w.Write([]byte(`{"supported":true}`))
		case "GET /v8/management/credentials":
			_, _ = w.Write([]byte(`{"files":[{"name":"claude-arul","auth_index":"arul","provider":"claude"},{"name":"claude-leason","auth_index":"leason","provider":"claude"}]}`))
		case "PUT /v8/management/config/access/key-routing":
			writes.Add(1)
			if r.Header.Get("If-Match") != etag {
				t.Error("routing write did not guard the exact backed-up file")
			}
			var rule management.ClientKeyRouting
			if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
				t.Error(err)
			}
			policy := rule.Keys[rule.Fingerprint("tenant-key")]
			if len(rule.Secret) != 64 || len(rule.Keys) != 1 || len(policy.Primary) != 1 || policy.Primary[0] != "arul" ||
				len(policy.Shared) != 1 || policy.Shared[0].AuthIndex != "leason" {
				t.Error("gateway received an incorrect routing policy")
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}, func(h *Handler) {
		var err error
		keyFingerprint, err = security.Fingerprint(h.cipher, "client-key", "tenant-key")
		if err != nil {
			t.Fatal(err)
		}
	})
	endpoint := baseURL + "/omc/api/v1/management/api-keys/0/routing"
	response, body := getJSON(t, client, endpoint)
	var current ClientKeyRoutingDTO
	if response.StatusCode != http.StatusOK || json.Unmarshal(body, &current) != nil ||
		!current.Supported || current.Revision == "" || len(current.Connections) != 2 || strings.Contains(string(body), "tenant-key") {
		t.Fatalf("read routing = %d %s", response.StatusCode, body)
	}
	for _, attempt := range []struct {
		revision string
		want     int
	}{
		{revision: "stale", want: http.StatusConflict},
		{revision: current.Revision, want: http.StatusNoContent},
	} {
		body := fmt.Sprintf(`{"revision":%q,"fingerprint":%q,"is_scoped":true,"policy":{"primary":["arul"],"shared":[{"auth_index":"leason"}]}}`, attempt.revision, keyFingerprint)
		response, received := doJSON(t, client, http.MethodPut, endpoint, body)
		if response.StatusCode != attempt.want {
			t.Fatalf("save returned %d, want %d: %s", response.StatusCode, attempt.want, received)
		}
	}
	if writes.Load() != 1 {
		t.Fatalf("gateway writes = %d, want 1", writes.Load())
	}
}

func TestApplyBorrowedUsageSplitsOnlyBorrowingKeys(t *testing.T) {
	dtos := []ClientKeyUsageDTO{{KeyFingerprint: "borrower", TotalTokens: 100}, {KeyFingerprint: "owner", TotalTokens: 50}}
	connections := []repository.ClientKeyConnectionUsage{
		{KeyFingerprint: "borrower", AuthIndex: "own", Requests: 3, TotalTokens: 70},
		{KeyFingerprint: "borrower", AuthIndex: "shared", Requests: 1, TotalTokens: 30},
		{KeyFingerprint: "owner", AuthIndex: "shared", Requests: 9, TotalTokens: 50},
	}
	applyBorrowedUsage(dtos, connections, map[string]map[string]bool{"borrower": {"shared": true}})
	if dtos[0].BorrowedTokens == nil || *dtos[0].BorrowedTokens != 30 || *dtos[0].BorrowedRequests != 1 {
		t.Fatalf("borrower split = %+v", dtos[0])
	}
	if dtos[1].BorrowedTokens != nil {
		t.Fatalf("a key that borrows nothing carries a split: %+v", dtos[1])
	}
}

func TestConnectionSharingReadsDefaultsAndWritesOneLimit(t *testing.T) {
	const raw = "config-version: 8\naccess: {api-keys: [tenant-key]}\n"
	etag := fmt.Sprintf(`"%x"`, sha256.Sum256([]byte(raw)))
	var writes atomic.Int32
	client, baseURL, _ := startDashboardTestServerStoring(t, raw, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v8/management/config.yaml":
			w.Header().Set("ETag", etag)
			_, _ = w.Write([]byte(raw))
		case "GET /v8/management/routing/client-key-quota":
			_, _ = w.Write([]byte(`{"supported":true}`))
		case "GET /v8/management/credentials":
			_, _ = w.Write([]byte(`{"files":[{"name":"claude-arul","auth_index":"arul","provider":"claude"},{"name":"claude-leason","auth_index":"leason","provider":"claude"}]}`))
		case "PUT /v8/management/config/access/key-routing":
			writes.Add(1)
			var rule management.ClientKeyRouting
			if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
				t.Error(err)
			}
			limits := rule.Connections["leason"]
			if len(rule.Connections) != 1 || limits.OthersFiveHour == nil || *limits.OthersFiveHour != 30 ||
				limits.OthersWeekly == nil || *limits.OthersWeekly != 10 {
				t.Errorf("gateway received connections %+v", rule.Connections)
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	endpoint := baseURL + "/omc/api/v1/management/connection-sharing"
	response, body := getJSON(t, client, endpoint)
	var list ConnectionSharingListDTO
	if response.StatusCode != http.StatusOK || json.Unmarshal(body, &list) != nil || !list.Supported || len(list.Connections) != 2 ||
		list.Connections[0].OthersFiveHour != 50 || list.Connections[0].OthersWeekly != 25 {
		t.Fatalf("read sharing = %d %s", response.StatusCode, body)
	}
	for _, attempt := range []struct {
		revision, body string
		want           int
	}{
		{"stale", `{"revision":"stale","others_five_hour":30,"others_weekly":10}`, http.StatusConflict},
		{list.Revision, `{"revision":"` + list.Revision + `","others_five_hour":101,"others_weekly":10}`, http.StatusBadRequest},
		{list.Revision, `{"revision":"` + list.Revision + `","others_five_hour":30,"others_weekly":10}`, http.StatusNoContent},
	} {
		response, received := doJSON(t, client, http.MethodPut, endpoint+"/leason", attempt.body)
		if response.StatusCode != attempt.want {
			t.Fatalf("save %q returned %d, want %d: %s", attempt.body, response.StatusCode, attempt.want, received)
		}
	}
	if response, _ := doJSON(t, client, http.MethodPut, endpoint+"/missing", `{"revision":"`+list.Revision+`","others_five_hour":30,"others_weekly":10}`); response.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown connection returned %d", response.StatusCode)
	}
	if writes.Load() != 1 {
		t.Fatalf("gateway writes = %d, want 1", writes.Load())
	}
}
