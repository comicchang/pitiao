package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	initDataMaxAge     = 5 * time.Minute
	initDataFutureSkew = 1 * time.Minute
)

type tgWebAppUser struct {
	ID        int64  `json:"id"`
	FirstName string `json:"first_name"`
	Username  string `json:"username"`
}

func randomToken(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func constantTimeEqual(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// verifyTelegramInitData validates Telegram Mini App window.Telegram.WebApp.initData
// per https://core.telegram.org/bots/webapps#validating-data-received-via-the-mini-app.
func verifyTelegramInitData(initData, botToken string, allowedUserID int64, now time.Time) (*tgWebAppUser, error) {
	if strings.TrimSpace(initData) == "" {
		return nil, errors.New("missing Telegram initData (please open inside Telegram)")
	}
	vals, err := url.ParseQuery(initData)
	if err != nil {
		return nil, fmt.Errorf("invalid initData query: %w", err)
	}
	gotHash := vals.Get("hash")
	if len(gotHash) != 64 {
		return nil, errors.New("missing or malformed initData hash")
	}
	gotHashBytes, err := hex.DecodeString(gotHash)
	if err != nil {
		return nil, errors.New("invalid initData hash hex")
	}

	keys := make([]string, 0, len(vals))
	for k := range vals {
		if k == "hash" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		lines = append(lines, k+"="+vals.Get(k))
	}
	dataCheckString := strings.Join(lines, "\n")

	secretMAC := hmac.New(sha256.New, []byte("WebAppData"))
	secretMAC.Write([]byte(botToken))
	secretKey := secretMAC.Sum(nil)

	checkMAC := hmac.New(sha256.New, secretKey)
	checkMAC.Write([]byte(dataCheckString))
	expectedHash := checkMAC.Sum(nil)

	if !hmac.Equal(expectedHash, gotHashBytes) {
		return nil, errors.New("Telegram initData signature mismatch")
	}

	authDateSec, err := strconv.ParseInt(vals.Get("auth_date"), 10, 64)
	if err != nil || authDateSec <= 0 {
		return nil, errors.New("invalid initData auth_date")
	}
	authTime := time.Unix(authDateSec, 0)
	if now.Sub(authTime) > initDataMaxAge {
		return nil, errors.New("Telegram initData expired; reopen from chat")
	}
	if authTime.Sub(now) > initDataFutureSkew {
		return nil, errors.New("Telegram initData auth_date in future")
	}

	userRaw := vals.Get("user")
	if userRaw == "" {
		return nil, errors.New("missing user in initData")
	}
	var user tgWebAppUser
	if err := json.Unmarshal([]byte(userRaw), &user); err != nil {
		return nil, fmt.Errorf("invalid user json: %w", err)
	}
	if user.ID != allowedUserID {
		return nil, fmt.Errorf("unauthorized Telegram user_id=%d", user.ID)
	}
	return &user, nil
}
