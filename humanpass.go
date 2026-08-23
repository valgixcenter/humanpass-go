package humanpass

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	DefaultBaseURL   = "https://humanpass.valgix.com"
	defaultTimeout   = 5 * time.Second
	maxResponseBytes = 64 * 1024
)

var (
	secretPattern   = regexp.MustCompile(`^hp_secret_(?:live|test)_[A-Za-z0-9_-]{16,}$`)
	responsePattern = regexp.MustCompile(`^hp_response_[A-Za-z0-9._~-]{16,}$`)
	hostnamePattern = regexp.MustCompile(`^(?i:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?i:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$`)
)

type HTTPClient interface {
	Do(*http.Request) (*http.Response, error)
}

type Options struct {
	BaseURL    string
	Timeout    time.Duration
	HTTPClient HTTPClient
}

type VerifyInput struct {
	Response         string
	RemoteIP         string
	IdempotencyKey   string
	ExpectedAction   string
	ExpectedHostname string
}

type Result struct {
	Success            bool     `json:"success"`
	ChallengeTimestamp string   `json:"challenge_ts,omitempty"`
	Hostname           string   `json:"hostname,omitempty"`
	Action             string   `json:"action,omitempty"`
	Sitekey            string   `json:"sitekey,omitempty"`
	Environment        string   `json:"environment,omitempty"`
	VerificationID     string   `json:"verification_id,omitempty"`
	ErrorCodes         []string `json:"error_codes,omitempty"`
	RequestID          string   `json:"request_id,omitempty"`
}

type requestPayload struct {
	Response       string `json:"response"`
	RemoteIP       string `json:"remoteip,omitempty"`
	IdempotencyKey string `json:"idempotency_key,omitempty"`
}

type ConfigurationError struct {
	Message   string
	RequestID string
}

func (e *ConfigurationError) Error() string { return e.Message }

type TransportError struct {
	Message   string
	RequestID string
}

func (e *TransportError) Error() string { return e.Message }

type APIError struct {
	Message   string
	RequestID string
	Status    int
	Code      string
}

func (e *APIError) Error() string { return e.Message }

type Client struct {
	baseURL    string
	secret     string
	httpClient HTTPClient
}

func New(secret string, options *Options) (*Client, error) {
	if !secretPattern.MatchString(secret) {
		return nil, &ConfigurationError{Message: "HumanPass secret has an invalid format."}
	}
	baseURL := DefaultBaseURL
	timeout := defaultTimeout
	var httpClient HTTPClient
	if options != nil {
		if options.BaseURL != "" {
			baseURL = options.BaseURL
		}
		if options.Timeout != 0 {
			timeout = options.Timeout
		}
		httpClient = options.HTTPClient
	}
	if timeout < 100*time.Millisecond {
		return nil, &ConfigurationError{Message: "HumanPass timeout must be at least 100ms."}
	}
	normalized, err := normalizeBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: timeout}
	}
	return &Client{baseURL: normalized, secret: secret, httpClient: httpClient}, nil
}

func normalizeBaseURL(value string) (string, error) {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Hostname() == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return "", &ConfigurationError{Message: "HumanPass base URL must be a valid HTTP URL."}
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", &ConfigurationError{Message: "HumanPass base URL is not allowed."}
	}
	if parsed.Scheme == "http" && !isLoopback(parsed.Hostname()) {
		return "", &ConfigurationError{Message: "HumanPass base URL must use HTTPS outside local development."}
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	return parsed.String(), nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func normalizeHostname(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	normalized := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	if len(normalized) > 253 || !hostnamePattern.MatchString(normalized) {
		return "", &ConfigurationError{Message: "expected hostname must be valid and omit the port."}
	}
	return normalized, nil
}

func (client *Client) Verify(ctx context.Context, input VerifyInput) (Result, error) {
	if !responsePattern.MatchString(input.Response) {
		return Result{Success: false, ErrorCodes: []string{"invalid_input_response"}}, nil
	}
	expectedHostname, err := normalizeHostname(input.ExpectedHostname)
	if err != nil {
		return Result{}, err
	}
	body, err := json.Marshal(requestPayload{
		Response:       input.Response,
		RemoteIP:       input.RemoteIP,
		IdempotencyKey: input.IdempotencyKey,
	})
	if err != nil {
		return Result{}, &TransportError{Message: "HumanPass verification request failed."}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, client.baseURL+"/v1/siteverify", bytes.NewReader(body))
	if err != nil {
		return Result{}, &ConfigurationError{Message: "HumanPass base URL is not allowed."}
	}
	request.Header.Set("Authorization", "Bearer "+client.secret)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "valgix-humanpass-go/0.1.0")

	response, err := client.httpClient.Do(request)
	if err != nil {
		return Result{}, &TransportError{Message: "HumanPass verification request failed."}
	}
	defer response.Body.Close()
	requestID := response.Header.Get("X-Request-ID")
	limited := io.LimitReader(response.Body, maxResponseBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return Result{}, &TransportError{Message: "HumanPass verification request failed.", RequestID: requestID}
	}
	if len(raw) > maxResponseBytes {
		return Result{}, &APIError{Message: "HumanPass returned an invalid response.", RequestID: requestID, Status: response.StatusCode}
	}
	var result Result
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil || !validResult(result) {
		return Result{}, &APIError{Message: "HumanPass returned an invalid response.", RequestID: requestID, Status: response.StatusCode}
	}
	if !result.Success {
		return result, nil
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return Result{}, &APIError{Message: "HumanPass returned an unexpected response.", RequestID: requestID, Status: response.StatusCode}
	}
	if input.ExpectedAction != "" && result.Action != input.ExpectedAction {
		return Result{Success: false, ErrorCodes: []string{"action_mismatch"}, RequestID: requestID}, nil
	}
	if expectedHostname != "" && strings.TrimSuffix(strings.ToLower(result.Hostname), ".") != expectedHostname {
		return Result{Success: false, ErrorCodes: []string{"hostname_mismatch"}, RequestID: requestID}, nil
	}
	return result, nil
}

func validResult(result Result) bool {
	if result.Success {
		return result.ChallengeTimestamp != "" && result.Hostname != "" && result.Action != "" &&
			result.Sitekey != "" && (result.Environment == "live" || result.Environment == "test") &&
			result.VerificationID != "" && len(result.ErrorCodes) == 0
	}
	if len(result.ErrorCodes) == 0 {
		return false
	}
	for _, code := range result.ErrorCodes {
		if !validErrorCode(code) {
			return false
		}
	}
	return true
}

func validErrorCode(code string) bool {
	switch code {
	case "missing_input_response", "invalid_input_response", "timeout_or_duplicate", "invalid_secret",
		"site_disabled", "action_mismatch", "hostname_mismatch", "invalid_idempotency_key",
		"rate_limited", "service_unavailable":
		return true
	default:
		return false
	}
}

func IsConfigurationError(err error) bool {
	var target *ConfigurationError
	return errors.As(err, &target)
}

func IsTransportError(err error) bool {
	var target *TransportError
	return errors.As(err, &target)
}

func (e *APIError) Unwrap() error { return nil }

func (e *APIError) String() string { return fmt.Sprintf("%s (status %d)", e.Message, e.Status) }
