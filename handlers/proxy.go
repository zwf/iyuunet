package handlers

import (
	"chinaport-proxy/client"
	"chinaport-proxy/protocol"
	"chinaport-proxy/utils"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// ProxyHandler handles HTTP to WebSocket proxy requests
type ProxyHandler struct {
	ukeyClient     *client.UKeyClient
	password       string
	webhookService interface {
		NotifyOperationFailure(ctx context.Context, method string, errors []string)
		SendAudit(ctx context.Context, requestID, method string, request, response interface{}, success bool, errorMsg string, durationMs int64)
	}
}

// NewProxyHandler creates a new proxy handler
func NewProxyHandler(ukeyClient *client.UKeyClient, password string) *ProxyHandler {
	return &ProxyHandler{
		ukeyClient: ukeyClient,
		password:   password,
	}
}

// SetWebhookService sets the webhook service for notifications
func (h *ProxyHandler) SetWebhookService(ws interface {
	NotifyOperationFailure(ctx context.Context, method string, errors []string)
	SendAudit(ctx context.Context, requestID, method string, request, response interface{}, success bool, errorMsg string, durationMs int64)
}) {
	h.webhookService = ws
}

// RPCRequest represents the incoming RPC request format
type RPCRequest struct {
	Method string          `json:"_method" binding:"required"`
	Args   json.RawMessage `json:"args"`
}

// HandleRPC handles RPC requests
func (h *ProxyHandler) HandleRPC(c *gin.Context) {
	// Track request start time for audit
	startTime := time.Now()

	// Generate request ID
	requestID := uuid.New().String()

	// Create logger with request ID
	logger := slog.With("request_id", requestID)

	// Add request ID to response header
	c.Header("X-Request-ID", requestID)

	var req RPCRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		logger.Warn("Invalid request format", "error", err)
		errorResp := gin.H{
			"error": "Invalid request format: " + err.Error(),
		}

		// Send audit webhook for failed request
		if h.webhookService != nil {
			duration := time.Since(startTime).Milliseconds()
			h.webhookService.SendAudit(context.Background(), requestID, "", nil, errorResp, false, err.Error(), duration)
		}

		c.JSON(http.StatusBadRequest, errorResp)
		return
	}

	logger.Info("Received RPC request", "method", req.Method)

	// Log request args in verbose mode (with password masked)
	if slog.Default().Enabled(nil, slog.LevelDebug) && len(req.Args) > 0 {
		logger.Debug("Request args", "args", utils.MaskPassword(string(req.Args)))
	}

	// Parse args and add password
	var args interface{}
	if len(req.Args) > 0 && string(req.Args) != "null" {
		// Check if args is an object
		var argsMap map[string]interface{}
		if err := json.Unmarshal(req.Args, &argsMap); err == nil {
			// Always set the password from config
			argsMap["passwd"] = h.password
			args = argsMap
			logger.Debug("Added password to args")
		} else {
			// If args is not an object, use as is
			json.Unmarshal(req.Args, &args)
			logger.Debug("Args is not an object, using as is")
		}
	} else {
		// No args provided, create object with password
		args = map[string]interface{}{"passwd": h.password}
		logger.Debug("No args provided, created with password")
	}

	// Call UKey with request context
	logger.Debug("Calling UKey", "method", req.Method)
	resp, err := h.ukeyClient.CallWithRequestID(protocol.Method(req.Method), args, requestID)
	if err != nil {
		logger.Warn("UKey communication error", "error", err, "method", req.Method)
		errorResp := gin.H{
			"error": "UKey communication error: " + err.Error(),
		}

		// Send audit webhook for failed communication
		if h.webhookService != nil {
			duration := time.Since(startTime).Milliseconds()
			h.webhookService.SendAudit(context.Background(), requestID, req.Method, args, errorResp, false, err.Error(), duration)
		}

		c.JSON(http.StatusServiceUnavailable, errorResp)
		return
	}

	// Log response in verbose mode
	if slog.Default().Enabled(nil, slog.LevelDebug) {
		respJSON, _ := json.Marshal(resp)
		logger.Debug("Response data", "response", utils.MaskPassword(string(respJSON)))
	}

	// Remove _id from response (client doesn't need internal request ID)
	cleanResp := gin.H{
		"_method": resp.Method,
		"_status": resp.Status,
		"_args":   resp.Args,
	}

	// Calculate request duration
	duration := time.Since(startTime).Milliseconds()

	// Check if the UKey operation was successful
	if !resp.Args.Result {
		logger.Warn("UKey operation failed", "method", req.Method, "errors", resp.Args.Error)

		// Send failure webhook notification if configured
		if h.webhookService != nil {
			go h.webhookService.NotifyOperationFailure(context.Background(), string(req.Method), resp.Args.Error)
			// Also send audit webhook
			h.webhookService.SendAudit(context.Background(), requestID, req.Method, args, cleanResp, false,
				fmt.Sprintf("UKey operation failed: %v", resp.Args.Error), duration)
		}

		// Return 400 Bad Request for UKey operation failures
		// (could be wrong method, wrong password, hardware issues, etc.)
		c.JSON(http.StatusBadRequest, cleanResp)
	} else {
		logger.Info("Request completed successfully", "method", req.Method)

		// Send audit webhook for successful request
		if h.webhookService != nil {
			h.webhookService.SendAudit(context.Background(), requestID, req.Method, args, cleanResp, true, "", duration)
		}

		c.JSON(http.StatusOK, cleanResp)
	}
}
