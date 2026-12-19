package sendified_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	sendified "sendified.com/go"
)

func sign(ts int64, payload []byte, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(fmt.Sprintf("%d.", ts)))
	mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

func TestEmailsSend(t *testing.T) {
	var gotAuth, gotIdem string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/emails" {
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		gotAuth = r.Header.Get("Authorization")
		gotIdem = r.Header.Get("Idempotency-Key")
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Fatal(err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"eml_123","status":"sent","providerId":"ses-99"}`))
	}))
	defer srv.Close()

	client := sendified.New("sf_live_testkey", sendified.WithBaseURL(srv.URL+"/"), sendified.WithHTTPClient(srv.Client()))
	res, err := client.Emails.Send(context.Background(), sendified.EmailRequest{
		From:           "hello@example.com",
		To:             []string{"user@example.com"},
		Subject:        "Welcome",
		Text:           "Hello!",
		IdempotencyKey: "idem-email-1",
		Attachments: []sendified.EmailAttachment{{
			Filename:    "note.txt",
			Content:     []byte("binary\x00data"),
			ContentType: "text/plain",
		}},
	})
	if err != nil {
		t.Fatalf("Emails.Send: %v", err)
	}
	if gotAuth != "Bearer sf_live_testkey" || gotIdem != "idem-email-1" {
		t.Fatalf("unexpected headers auth=%q idem=%q", gotAuth, gotIdem)
	}
	if _, leaked := gotBody["IdempotencyKey"]; leaked {
		t.Fatalf("IdempotencyKey leaked into body")
	}
	atts := gotBody["attachments"].([]any)
	att := atts[0].(map[string]any)
	wantB64 := base64.StdEncoding.EncodeToString([]byte("binary\x00data"))
	if att["content"] != wantB64 || att["filename"] != "note.txt" || att["contentType"] != "text/plain" {
		t.Fatalf("unexpected attachment payload: %#v", att)
	}
	if res.ID != "eml_123" || res.Status != "sent" || res.ProviderID != "ses-99" {
		t.Fatalf("unexpected response: %#v", res)
	}
}

func TestPushSendAndErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		switch body["token"] {
		case "tok-ok":
			if r.Header.Get("Idempotency-Key") != "idem-push-1" {
				t.Fatalf("missing idempotency key")
			}
			_, _ = w.Write([]byte(`{"id":"psh_1","status":"delivered","providerId":"apns-1"}`))
		case "tok-gone":
			w.WriteHeader(http.StatusGone)
			_, _ = w.Write([]byte(`{"id":"psh_2","error":"invalid_token","reason":"Unregistered"}`))
		case "tok-rl":
			w.Header().Set("Retry-After", "42")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate_limited","reason":"slow down"}`))
		case "tok-suppressed":
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"id":"eml_3","error":"recipient_suppressed","suppressed":["bad@example.com"]}`))
		}
	}))
	defer srv.Close()

	client := sendified.New("sf_test_key", sendified.WithBaseURL(srv.URL))
	badge := 3
	sandbox := true
	res, err := client.Push.Send(context.Background(), sendified.PushRequest{
		App:            "emlir",
		Platform:       "apns",
		Token:          "tok-ok",
		Sandbox:        &sandbox,
		Alert:          &sendified.PushAlert{Title: "Hi", Body: "World"},
		Badge:          &badge,
		IdempotencyKey: "idem-push-1",
	})
	if err != nil || res.ID != "psh_1" || res.Status != "delivered" || res.ProviderID != "apns-1" {
		t.Fatalf("push 200 failed: res=%#v err=%v", res, err)
	}

	_, err = client.Push.Send(context.Background(), sendified.PushRequest{Platform: "apns", Token: "tok-gone"})
	var apiErr *sendified.APIError
	if !errors.As(err, &apiErr) || !apiErr.IsInvalidToken() || apiErr.Code != "invalid_token" || apiErr.Reason != "Unregistered" || apiErr.ID != "psh_2" {
		t.Fatalf("expected 410 invalid_token APIError, got %#v", err)
	}

	_, err = client.Push.Send(context.Background(), sendified.PushRequest{Platform: "fcm", Token: "tok-rl"})
	if !errors.As(err, &apiErr) || apiErr.Status != 429 || apiErr.RetryAfter != 42 || apiErr.IsInvalidToken() {
		t.Fatalf("expected 429 with RetryAfter=42, got %#v", err)
	}

	_, err = client.Push.Send(context.Background(), sendified.PushRequest{Platform: "fcm", Token: "tok-suppressed"})
	if !errors.As(err, &apiErr) || apiErr.Status != 422 || len(apiErr.Suppressed) != 1 || apiErr.Suppressed[0] != "bad@example.com" {
		t.Fatalf("expected 422 with suppressed list, got %#v", err)
	}
}

func TestMessagesGet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/messages/eml_abc" {
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"message":{"id":"eml_abc","orgId":"org_1","environment":"live","channel":"email","sender":"a@b.com","recipientRef":"c@d.com","status":"sent","createdAt":100,"updatedAt":101},"events":[{"id":"evt_1","messageId":"eml_abc","orgId":"org_1","eventType":"accepted","createdAt":101}]}`))
	}))
	defer srv.Close()

	client := sendified.New("sf_live_key", sendified.WithBaseURL(srv.URL))
	detail, err := client.Messages.Get(context.Background(), "eml_abc")
	if err != nil {
		t.Fatalf("Messages.Get: %v", err)
	}
	if detail.Message.ID != "eml_abc" || detail.Message.Status != "sent" || len(detail.Events) != 1 || detail.Events[0].EventType != "accepted" {
		t.Fatalf("unexpected detail: %#v", detail)
	}
}

func TestVerifyWebhook(t *testing.T) {
	payload := []byte(`{"id":"evt_1","type":"email.delivered"}`)
	secret := "whsec_live_secret"
	now := time.Unix(1700000300, 0)
	ts := int64(1700000200)

	goodHeader := fmt.Sprintf("t=%d,v1=%s", ts, sign(ts, payload, secret))
	if err := sendified.VerifyWebhookAt(payload, goodHeader, secret, 0, now); err != nil {
		t.Fatalf("valid signature failed: %v", err)
	}

	rotatedHeader := fmt.Sprintf("t=%d,v1=%s,v1=%s", ts, sign(ts, payload, "whsec_old"), sign(ts, payload, secret))
	if err := sendified.VerifyWebhookAt(payload, rotatedHeader, secret, 300*time.Second, now); err != nil {
		t.Fatalf("rotated multi-v1 signature failed: %v", err)
	}

	if err := sendified.VerifyWebhookAt([]byte(`{"id":"evt_1","type":"tampered"}`), goodHeader, secret, 0, now); !errors.Is(err, sendified.ErrInvalidWebhookSignature) {
		t.Fatalf("tampered body: want ErrInvalidWebhookSignature, got %v", err)
	}

	expiredNow := time.Unix(ts+301, 0)
	if err := sendified.VerifyWebhookAt(payload, goodHeader, secret, 0, expiredNow); !errors.Is(err, sendified.ErrWebhookTimestampExpired) {
		t.Fatalf("expired timestamp: want ErrWebhookTimestampExpired, got %v", err)
	}

	// Negative tolerance disables the replay window.
	if err := sendified.VerifyWebhookAt(payload, goodHeader, secret, -1, expiredNow); err != nil {
		t.Fatalf("disabled tolerance failed: %v", err)
	}

	// Live clock helper smoke check.
	liveTS := time.Now().Unix()
	liveHeader := fmt.Sprintf("t=%d,v1=%s", liveTS, sign(liveTS, payload, secret))
	if err := sendified.VerifyWebhook(payload, liveHeader, secret, 0); err != nil {
		t.Fatalf("VerifyWebhook live failed: %v", err)
	}
}
