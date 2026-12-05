package api

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/oh-my-cpa/oh-my-cpa/internal/cpa/configyaml"
	"github.com/oh-my-cpa/oh-my-cpa/internal/cpa/management"
	"github.com/oh-my-cpa/oh-my-cpa/internal/quota"
	"github.com/oh-my-cpa/oh-my-cpa/internal/security"
)

type ClientKeyRoutingConnectionDTO struct {
	AuthIndex string `json:"auth_index"`
	Name      string `json:"name"`
	Provider  string `json:"provider"`
	CanShare  bool   `json:"can_share"`
}

type ClientKeyRoutingDTO struct {
	Supported   bool                             `json:"supported"`
	Revision    string                           `json:"revision,omitempty"`
	Policy      *management.ClientKeyRoutePolicy `json:"policy"`
	Connections []ClientKeyRoutingConnectionDTO  `json:"connections,omitempty"`
}

type ClientKeyRoutingUpdateDTO struct {
	Revision    string                           `json:"revision"`
	Fingerprint string                           `json:"fingerprint"`
	Policy      *management.ClientKeyRoutePolicy `json:"policy"`
	IsScoped    *bool                            `json:"is_scoped"`
}

func canShareClientKeyConnection(file management.AuthFile) bool {
	return !file.RuntimeOnly && quota.DetectProvider(file.Type, file.Provider) == "claude" && quota.CapabilitiesForFile(file).AutoPauseSupported
}

func clientKeyRoutingConnections(files []management.AuthFile) map[string]ClientKeyRoutingConnectionDTO {
	connections := make(map[string]ClientKeyRoutingConnectionDTO)
	claims := make(map[string]int)
	for _, file := range files {
		index := file.AuthIndex
		if index == "" {
			continue
		}
		claims[index]++
		name := file.Label
		if name == "" {
			name = file.Name
		}
		connections[index] = ClientKeyRoutingConnectionDTO{AuthIndex: index, Name: name, Provider: file.Provider, CanShare: canShareClientKeyConnection(file)}
	}
	for index, count := range claims {
		if count != 1 {
			delete(connections, index)
		}
	}
	return connections
}

func addClientKeyAPIConnections(connections map[string]ClientKeyRoutingConnectionDTO, providers []ProviderItemDTO) {
	for _, provider := range providers {
		for _, index := range provider.AuthIndexes {
			if index != "" {
				connections[index] = ClientKeyRoutingConnectionDTO{AuthIndex: index, Name: provider.Name, Provider: provider.Family}
			}
		}
	}
}

func clientKeyRoutingKey(w http.ResponseWriter, request *http.Request, keys []string) (string, bool) {
	index, err := strconv.Atoi(chi.URLParam(request, "index"))
	if err != nil || index < 0 || index >= len(keys) {
		writeError(w, http.StatusNotFound, "client API key not found")
		return "", false
	}
	return strings.TrimSpace(keys[index]), true
}

// @Summary Read client API key routing
// @Description Read a key's upstream connection policy and available connection identities.
// @Tags ClientKeys
// @Produce json
// @Security CookieAuth
// @Param index path int true "Client API key position"
// @Success 200 {object} ClientKeyRoutingDTO
// @Failure 401 {object} ErrorResponseDTO
// @Failure 404 {object} ErrorResponseDTO
// @Failure 502 {object} ErrorResponseDTO
// @Router /v1/management/api-keys/{index}/routing [get]
func (h *Handler) getClientKeyRouting(w http.ResponseWriter, request *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	client, ok := h.managementClientOrError(w, request)
	if !ok {
		return
	}
	ctx := request.Context()
	supported, err := client.SupportsClientKeyRouting(ctx)
	if err != nil {
		writeCPAFacadeError(w, err)
		return
	}
	if !supported {
		writeJSON(w, http.StatusOK, ClientKeyRoutingDTO{})
		return
	}

	raw, err := client.ConfigYAML(ctx)
	if err != nil {
		writeCPAFacadeError(w, err)
		return
	}
	routing, keys, err := management.ParseClientKeyRouting(raw)
	if err != nil {
		writeCPAFacadeError(w, err)
		return
	}
	key, ok := clientKeyRoutingKey(w, request, keys)
	if !ok {
		return
	}
	files, err := client.AuthFiles(ctx)
	if err != nil {
		writeCPAFacadeError(w, err)
		return
	}
	response := ClientKeyRoutingDTO{Supported: true, Revision: configyaml.ComputeRevision(raw)}
	if policy, found := routing.Keys[routing.Fingerprint(key)]; found {
		response.Policy = &policy
	}
	connections := clientKeyRoutingConnections(files.Files)
	names, err := h.repo.ListCredentialDisplayNames(ctx, defaultInstanceID())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read credential names")
		return
	}
	for _, file := range files.Files {
		connection, exists := connections[file.AuthIndex]
		if !exists {
			continue
		}
		if stored, isNamed := names[file.Name]; isNamed {
			connection.Name = stored.DisplayName
		}
		connections[file.AuthIndex] = connection
	}
	addClientKeyAPIConnections(connections, h.readProviderItems(ctx, client))
	for _, connection := range connections {
		response.Connections = append(response.Connections, connection)
	}
	slices.SortFunc(response.Connections, func(a, b ClientKeyRoutingConnectionDTO) int {
		if order := strings.Compare(a.Name, b.Name); order != 0 {
			return order
		}
		return strings.Compare(a.AuthIndex, b.AuthIndex)
	})
	writeJSON(w, http.StatusOK, response)
}

// @Summary Set client API key routing
// @Description Save per-key primary connections and shared Claude quota reserves. A null policy restores unrestricted routing.
// @Tags ClientKeys
// @Accept json
// @Produce json
// @Security CookieAuth
// @Param index path int true "Client API key position"
// @Param body body ClientKeyRoutingUpdateDTO true "Revision, key fingerprint and routing policy"
// @Success 204
// @Failure 400 {object} ErrorResponseDTO
// @Failure 401 {object} ErrorResponseDTO
// @Failure 404 {object} ErrorResponseDTO
// @Failure 409 {object} ErrorResponseDTO
// @Failure 500 {object} ErrorResponseDTO
// @Failure 502 {object} ErrorResponseDTO
// @Router /v1/management/api-keys/{index}/routing [put]
func (h *Handler) putClientKeyRouting(w http.ResponseWriter, request *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var update ClientKeyRoutingUpdateDTO
	if err := decodeManagementJSON(w, request, 32<<10, &update); err != nil {
		return
	}
	if update.IsScoped == nil || *update.IsScoped != (update.Policy != nil) {
		writeError(w, http.StatusBadRequest, "routing mode and policy are required")
		return
	}
	if update.Revision == "" {
		writeMissingRevision(w)
		return
	}
	client, ok := h.managementClientOrError(w, request)
	if !ok {
		return
	}
	ctx := request.Context()
	supported, err := client.SupportsClientKeyRouting(ctx)
	if err != nil {
		writeCPAFacadeError(w, err)
		return
	}
	if !supported {
		writeError(w, http.StatusConflict, "gateway does not support client key routing")
		return
	}
	if update.Policy != nil {
		files, readErr := client.AuthFiles(ctx)
		if readErr != nil {
			writeCPAFacadeError(w, readErr)
			return
		}
		connections := clientKeyRoutingConnections(files.Files)
		addClientKeyAPIConnections(connections, h.readProviderItems(ctx, client))
		if !validClientKeyPolicy(*update.Policy, connections) {
			writeError(w, http.StatusBadRequest, "invalid upstream connection routing policy")
			return
		}
	}
	if err = h.providerWrites.acquire(ctx); err != nil {
		writeProviderWriteError(w, err)
		return
	}
	defer h.providerWrites.release()
	h.configMu.Lock()
	defer h.configMu.Unlock()

	if err := h.flushCoordinatorWithinGate(ctx); err != nil {
		writeCPAFacadeError(w, err)
		return
	}
	raw, meta, err := client.ConfigYAMLWithMeta(ctx)
	if err != nil {
		writeCPAFacadeError(w, err)
		return
	}
	if configyaml.ComputeRevision(raw) != update.Revision || !management.IsStrongETag(meta.Header.Get("ETag")) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "gateway configuration changed", "code": "config_conflict"})
		return
	}
	routing, keys, err := management.ParseClientKeyRouting(raw)
	if err != nil {
		writeCPAFacadeError(w, err)
		return
	}
	key, ok := clientKeyRoutingKey(w, request, keys)
	if !ok {
		return
	}
	if fp, err := security.Fingerprint(h.cipher, "client-key", key); err != nil || update.Fingerprint != fp {
		writeError(w, http.StatusConflict, "client API key changed")
		return
	}

	if update.Policy != nil {
		if routing.Secret == "" {
			var secret [32]byte
			if _, err := rand.Read(secret[:]); err != nil {
				writeError(w, http.StatusInternalServerError, "could not initialize routing")
				return
			}
			routing.Secret = hex.EncodeToString(secret[:])
		}
		routing.Keys[routing.Fingerprint(key)] = *update.Policy
	} else {
		delete(routing.Keys, routing.Fingerprint(key))
	}
	path := []string{"access", "key-routing"}
	detail := map[string]any{"paths": []string{strings.Join(path, ".")}, "revision": update.Revision}
	if err := h.recordAudit(request, "client_key.routing", "config", update.Fingerprint, "attempt", detail); err != nil {
		writeError(w, http.StatusInternalServerError, "audit log failure; routing save aborted")
		return
	}
	err = client.ReplaceClientKeyRouting(ctx, routing, meta.Header.Get("ETag"))
	if err != nil {
		_ = h.recordAudit(request, "client_key.routing", "config", update.Fingerprint, "failure", detail)
		if errors.Is(err, management.ErrConfigChanged) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "gateway configuration changed", "code": "config_conflict"})
			return
		}
		writeCPAFacadeError(w, err)
		return
	}
	h.afterConfigWrite()
	_ = h.recordAudit(request, "client_key.routing", "config", update.Fingerprint, "success", detail)
	w.WriteHeader(http.StatusNoContent)
}

func validClientKeyPolicy(policy management.ClientKeyRoutePolicy, connections map[string]ClientKeyRoutingConnectionDTO) bool {
	if len(policy.Primary) == 0 || len(policy.Primary)+len(policy.Shared) > 64 {
		return false
	}
	seen := make(map[string]bool)
	for _, index := range policy.Primary {
		if connections[index].AuthIndex == "" || seen[index] {
			return false
		}
		seen[index] = true
	}
	for _, shared := range policy.Shared {
		if !connections[shared.AuthIndex].CanShare || seen[shared.AuthIndex] ||
			shared.FiveHourRemaining < 0 || shared.FiveHourRemaining > 100 ||
			shared.WeeklyRemaining < 0 || shared.WeeklyRemaining > 100 ||
			!validClientKeyLimit(shared.FiveHourLimit) || !validClientKeyLimit(shared.WeeklyLimit) {
			return false
		}
		seen[shared.AuthIndex] = true
	}
	return true
}

func validClientKeyLimit(limit *int) bool {
	return limit == nil || (*limit >= 0 && *limit <= 100)
}

func checkClientKeyRotation(raw, key string) error {
	routing, _, err := management.ParseClientKeyRouting(raw)
	if err != nil {
		return err
	}
	if _, scoped := routing.Keys[routing.Fingerprint(strings.TrimSpace(key))]; scoped {
		return errClientKeyScoped
	}
	return nil
}
