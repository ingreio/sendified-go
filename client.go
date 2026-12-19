package sendified

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const DefaultBaseURL = "https://api.sendified.com"

type Client struct {
	apiKey, baseURL string
	http            *http.Client
	Emails          *EmailsService
	Push            *PushService
	Messages        *MessagesService
}
type Option func(*Client)
type EmailsService struct{ c *Client }
type PushService struct{ c *Client }
type MessagesService struct{ c *Client }

func WithBaseURL(raw string) Option {
	return func(c *Client) { c.baseURL = cmp.Or(strings.TrimRight(raw, "/"), c.baseURL) }
}
func WithHTTPClient(hc *http.Client) Option { return func(c *Client) { c.http = cmp.Or(hc, c.http) } }

// New constructs a Sendified client using http.DefaultClient (callers control deadlines via context or WithHTTPClient).
func New(apiKey string, opts ...Option) *Client {
	c := &Client{apiKey: apiKey, baseURL: DefaultBaseURL, http: http.DefaultClient}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	c.Emails, c.Push, c.Messages = &EmailsService{c}, &PushService{c}, &MessagesService{c}
	return c
}

type EmailAttachment struct {
	Filename    string `json:"filename"`
	Content     []byte `json:"content"`
	ContentType string `json:"contentType,omitempty"`
}
type EmailRequest struct {
	From           string            `json:"from"`
	To             []string          `json:"to"`
	CC             []string          `json:"cc,omitempty"`
	BCC            []string          `json:"bcc,omitempty"`
	ReplyTo        []string          `json:"replyTo,omitempty"`
	Subject        string            `json:"subject"`
	Text           string            `json:"text,omitempty"`
	HTML           string            `json:"html,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	Attachments    []EmailAttachment `json:"attachments,omitempty"`
	IdempotencyKey string            `json:"-"`
}
type SendResponse struct {
	ID         string `json:"id"`
	Status     string `json:"status"`
	ProviderID string `json:"providerId,omitempty"`
}
type EmailResponse = SendResponse
type PushResponse = SendResponse
type PushAlert struct {
	Title    string `json:"title"`
	Subtitle string `json:"subtitle,omitempty"`
	Body     string `json:"body"`
}
type PushRequest struct {
	App            string     `json:"app,omitempty"`
	Platform       string     `json:"platform"`
	Token          string     `json:"token"`
	Sandbox        *bool      `json:"sandbox,omitempty"`
	Alert          *PushAlert `json:"alert,omitempty"`
	Badge          *int       `json:"badge,omitempty"`
	Refresh        bool       `json:"refresh,omitempty"`
	Category       string     `json:"category,omitempty"`
	ThreadID       string     `json:"threadId,omitempty"`
	CollapseID     string     `json:"collapseId,omitempty"`
	Data           any        `json:"data,omitempty"`
	IdempotencyKey string     `json:"-"`
}
type Message struct {
	ID                string `json:"id"`
	OrgID             string `json:"orgId"`
	AppID             string `json:"appId,omitempty"`
	Environment       string `json:"environment"`
	Channel           string `json:"channel"`
	IdempotencyKey    string `json:"idempotencyKey,omitempty"`
	Sender            string `json:"sender"`
	RecipientRef      string `json:"recipientRef"`
	Subject           string `json:"subject,omitempty"`
	SandboxBodyJSON   string `json:"sandboxBodyJson,omitempty"`
	ProviderMessageID string `json:"providerMessageId,omitempty"`
	Status            string `json:"status"`
	ErrorCode         string `json:"errorCode,omitempty"`
	CreatedAt         int64  `json:"createdAt"`
	UpdatedAt         int64  `json:"updatedAt"`
}
type MessageEvent struct {
	ID              string `json:"id"`
	MessageID       string `json:"messageId"`
	OrgID           string `json:"orgId"`
	EventType       string `json:"eventType"`
	ProviderEventID string `json:"providerEventId,omitempty"`
	DetailJSON      string `json:"detailJson,omitempty"`
	CreatedAt       int64  `json:"createdAt"`
}
type MessageDetail struct {
	Message Message        `json:"message"`
	Events  []MessageEvent `json:"events"`
}
type APIError struct {
	Status     int      `json:"-"`
	Code       string   `json:"error"`
	Reason     string   `json:"reason,omitempty"`
	ID         string   `json:"id,omitempty"`
	Suppressed []string `json:"suppressed,omitempty"`
	RetryAfter int      `json:"retryAfter,omitempty"`
}

func (e *APIError) Error() string {
	return strings.TrimSpace(fmt.Sprintf("sendified: HTTP %d %s %s", e.Status, e.Code, e.Reason))
}
func (e *APIError) IsInvalidToken() bool { return e != nil && e.Status == http.StatusGone }

func (s *EmailsService) Send(ctx context.Context, req EmailRequest) (*EmailResponse, error) {
	return doJSON[EmailResponse](ctx, s.c, http.MethodPost, "/v1/emails", req.IdempotencyKey, req)
}
func (s *PushService) Send(ctx context.Context, req PushRequest) (*PushResponse, error) {
	return doJSON[PushResponse](ctx, s.c, http.MethodPost, "/v1/push", req.IdempotencyKey, req)
}
func (s *MessagesService) Get(ctx context.Context, id string) (*MessageDetail, error) {
	return doJSON[MessageDetail](ctx, s.c, http.MethodGet, "/v1/messages/"+url.PathEscape(id), "", nil)
}

func doJSON[T any](ctx context.Context, c *Client, method, path, idemKey string, body any) (*T, error) {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if idemKey != "" {
		req.Header.Set("Idempotency-Key", idemKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{Status: resp.StatusCode}
		_ = json.Unmarshal(raw, apiErr)
		if v, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil {
			apiErr.RetryAfter = v
		}
		return nil, apiErr
	}
	var out T
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, err
		}
	}
	return &out, nil
}
