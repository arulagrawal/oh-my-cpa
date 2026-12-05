package api

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/oh-my-cpa/oh-my-cpa/internal/cpa/configyaml"
	"github.com/oh-my-cpa/oh-my-cpa/internal/cpa/management"
)

// ConnectionSharingDTO is how much of a connection's windows keys that do not own it
// may use in total.
type ConnectionSharingDTO struct {
	AuthIndex      string `json:"auth_index"`
	OthersFiveHour int    `json:"others_five_hour"`
	OthersWeekly   int    `json:"others_weekly"`
}

type ConnectionSharingListDTO struct {
	Supported   bool                   `json:"supported"`
	Revision    string                 `json:"revision,omitempty"`
	Connections []ConnectionSharingDTO `json:"connections,omitempty"`
}

type ConnectionSharingUpdateDTO struct {
	Revision       string `json:"revision"`
	OthersFiveHour *int   `json:"others_five_hour"`
	OthersWeekly   *int   `json:"others_weekly"`
}

func validSharingLimit(limit *int) bool {
	return limit != nil && *limit >= 0 && *limit <= 100
}

// @Summary List connection sharing limits
// @Description Read how much of each shareable Claude connection's 5-hour and weekly windows keys that do not own it may use in total.
// @Tags ClientKeys
// @Produce json
// @Security CookieAuth
// @Success 200 {object} ConnectionSharingListDTO
// @Failure 401 {object} ErrorResponseDTO
// @Failure 502 {object} ErrorResponseDTO
// @Router /v1/management/connection-sharing [get]
func (h *Handler) listConnectionSharing(w http.ResponseWriter, request *http.Request) {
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
		writeJSON(w, http.StatusOK, ConnectionSharingListDTO{})
		return
	}
	raw, err := client.ConfigYAML(ctx)
	if err != nil {
		writeCPAFacadeError(w, err)
		return
	}
	routing, _, err := management.ParseClientKeyRouting(raw)
	if err != nil {
		writeCPAFacadeError(w, err)
		return
	}
	files, err := client.AuthFiles(ctx)
	if err != nil {
		writeCPAFacadeError(w, err)
		return
	}
	response := ConnectionSharingListDTO{Supported: true, Revision: configyaml.ComputeRevision(raw)}
	for index, connection := range clientKeyRoutingConnections(files.Files) {
		if !connection.CanShare {
			continue
		}
		fiveHour, weekly := routing.Connections[index].Limits()
		response.Connections = append(response.Connections, ConnectionSharingDTO{AuthIndex: index, OthersFiveHour: fiveHour, OthersWeekly: weekly})
	}
	slices.SortFunc(response.Connections, func(a, b ConnectionSharingDTO) int { return strings.Compare(a.AuthIndex, b.AuthIndex) })
	writeJSON(w, http.StatusOK, response)
}

// @Summary Set connection sharing limits
// @Description Save how much of a Claude connection's 5-hour and weekly windows keys that do not own it may use in total.
// @Tags ClientKeys
// @Accept json
// @Produce json
// @Security CookieAuth
// @Param auth_index path string true "Connection auth index"
// @Param body body ConnectionSharingUpdateDTO true "Revision and limits"
// @Success 204
// @Failure 400 {object} ErrorResponseDTO
// @Failure 401 {object} ErrorResponseDTO
// @Failure 404 {object} ErrorResponseDTO
// @Failure 409 {object} ErrorResponseDTO
// @Failure 500 {object} ErrorResponseDTO
// @Failure 502 {object} ErrorResponseDTO
// @Router /v1/management/connection-sharing/{auth_index} [put]
func (h *Handler) putConnectionSharing(w http.ResponseWriter, request *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	authIndex := strings.TrimSpace(chi.URLParam(request, "auth_index"))
	var update ConnectionSharingUpdateDTO
	if err := decodeManagementJSON(w, request, 4<<10, &update); err != nil {
		return
	}
	if authIndex == "" || !validSharingLimit(update.OthersFiveHour) || !validSharingLimit(update.OthersWeekly) {
		writeError(w, http.StatusBadRequest, "limits must be between 0 and 100 percent")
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
	files, err := client.AuthFiles(ctx)
	if err != nil {
		writeCPAFacadeError(w, err)
		return
	}
	if !clientKeyRoutingConnections(files.Files)[authIndex].CanShare {
		writeError(w, http.StatusNotFound, "shareable connection not found")
		return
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
	routing, _, err := management.ParseClientKeyRouting(raw)
	if err != nil {
		writeCPAFacadeError(w, err)
		return
	}
	if routing.Connections == nil {
		routing.Connections = make(map[string]management.ClientKeyConnectionSharing)
	}
	routing.Connections[authIndex] = management.ClientKeyConnectionSharing{OthersFiveHour: update.OthersFiveHour, OthersWeekly: update.OthersWeekly}

	target := "connection_sharing:" + authIndex
	detail := map[string]any{"paths": []string{"access.key-routing.connections"}, "revision": update.Revision}
	if err := h.recordAudit(request, "client_key.connection_sharing", "config", target, "attempt", detail); err != nil {
		writeError(w, http.StatusInternalServerError, "audit log failure; sharing save aborted")
		return
	}
	err = client.ReplaceClientKeyRouting(ctx, routing, meta.Header.Get("ETag"))
	if err != nil {
		_ = h.recordAudit(request, "client_key.connection_sharing", "config", target, "failure", detail)
		if errors.Is(err, management.ErrConfigChanged) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "gateway configuration changed", "code": "config_conflict"})
			return
		}
		writeCPAFacadeError(w, err)
		return
	}
	h.afterConfigWrite()
	_ = h.recordAudit(request, "client_key.connection_sharing", "config", target, "success", detail)
	w.WriteHeader(http.StatusNoContent)
}
