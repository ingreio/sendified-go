package sendified

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
)

// DefaultWebhookTolerance bounds webhook timestamp skew. Without a replay
// window, captured signed requests can be replayed indefinitely; 300s tolerates
// normal clock skew and retries. Pass a custom duration (or < 0 to disable).
const DefaultWebhookTolerance = 300 * time.Second

var (
	ErrInvalidWebhookSignature = errors.New("sendified: invalid webhook signature")
	ErrWebhookTimestampExpired = errors.New("sendified: webhook timestamp outside tolerance")
)

func VerifyWebhook(payload []byte, signatureHeader, secret string, tolerance time.Duration) error {
	return VerifyWebhookAt(payload, signatureHeader, secret, tolerance, time.Now())
}

func VerifyWebhookAt(payload []byte, signatureHeader, secret string, tolerance time.Duration, now time.Time) error {
	if secret == "" || signatureHeader == "" {
		return ErrInvalidWebhookSignature
	}
	tsRaw, ts := "", int64(0)
	var sigs [][]byte
	for part := range strings.SplitSeq(signatureHeader, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		if k == "t" {
			parsed, err := strconv.ParseInt(v, 10, 64)
			if err != nil || (tsRaw != "" && tsRaw != v) {
				return ErrInvalidWebhookSignature
			}
			tsRaw, ts = v, parsed
		} else if k == "v1" {
			if decoded, err := hex.DecodeString(v); err == nil && len(decoded) == sha256.Size {
				sigs = append(sigs, decoded)
			}
		}
	}
	if tsRaw == "" || len(sigs) == 0 {
		return ErrInvalidWebhookSignature
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(tsRaw + "."))
	mac.Write(payload)
	expected := mac.Sum(nil)
	if !slices.ContainsFunc(sigs, func(sig []byte) bool { return hmac.Equal(sig, expected) }) {
		return ErrInvalidWebhookSignature
	}
	if tol := cmp.Or(tolerance, DefaultWebhookTolerance); tol > 0 && now.Sub(time.Unix(ts, 0)).Abs() > tol {
		return ErrWebhookTimestampExpired
	}
	return nil
}
