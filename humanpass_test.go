package humanpass

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

const (
	testSecret = "hp_secret_live_1234567890abcdefgh"
	testToken  = "hp_response_1234567890abcdefgh"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (fn roundTrip) Do(request *http.Request) (*http.Response, error) { return fn(request) }

func jsonResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"X-Request-ID": []string{"11111111-1111-4111-8111-111111111111"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

const successJSON = `{"success":true,"challenge_ts":"2026-08-22T12:00:00.000Z","hostname":"example.com","action":"signup","sitekey":"hp_site_live_1234567890abcdefgh","environment":"live","verification_id":"hpv_1234567890abcdefgh"}`

func TestVerifySendsSecretOnlyInAuthorizationHeader(t *testing.T) {
	client, err := New(testSecret, &Options{HTTPClient: roundTrip(func(request *http.Request) (*http.Response, error) {
		if got := request.Header.Get("Authorization"); got != "Bearer "+testSecret {
			t.Fatalf("unexpected authorization header")
		}
		body, _ := io.ReadAll(request.Body)
		if strings.Contains(string(body), testSecret) {
			t.Fatalf("secret leaked into request body")
		}
		return jsonResponse(http.StatusOK, successJSON), nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.Verify(context.Background(), VerifyInput{Response: testToken})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Success {
		t.Fatalf("expected success")
	}
}

func TestVerifyReturnsActionMismatch(t *testing.T) {
	client, err := New(testSecret, &Options{HTTPClient: roundTrip(func(*http.Request) (*http.Response, error) {
		return jsonResponse(http.StatusOK, successJSON), nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.Verify(context.Background(), VerifyInput{Response: testToken, ExpectedAction: "checkout"})
	if err != nil {
		t.Fatal(err)
	}
	if result.Success || len(result.ErrorCodes) != 1 || result.ErrorCodes[0] != "action_mismatch" {
		t.Fatalf("unexpected result: %#v", result)
	}
}

func TestNewRejectsInsecureRemoteBaseURL(t *testing.T) {
	_, err := New(testSecret, &Options{BaseURL: "http://example.com"})
	if !IsConfigurationError(err) {
		t.Fatalf("expected configuration error, got %v", err)
	}
	if err == nil || err.Error() == "" {
		t.Fatalf("expected a standard Go error message")
	}
}

func TestVerifyRejectsOversizedResponse(t *testing.T) {
	client, err := New(testSecret, &Options{HTTPClient: roundTrip(func(*http.Request) (*http.Response, error) {
		return jsonResponse(http.StatusOK, `{"padding":"`+strings.Repeat("x", 70*1024)+`"}`), nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Verify(context.Background(), VerifyInput{Response: testToken})
	var apiError *APIError
	if !errors.As(err, &apiError) {
		t.Fatalf("expected API error, got %v", err)
	}
}
