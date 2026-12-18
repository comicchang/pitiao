package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type tgUpdateResponse struct {
	OK     bool       `json:"ok"`
	Result []tgUpdate `json:"result"`
}

type tgUpdate struct {
	UpdateID      int64            `json:"update_id"`
	CallbackQuery *tgCallbackQuery `json:"callback_query,omitempty"`
	Message       *tgMessage       `json:"message,omitempty"`
}

type tgUser struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
}

type tgCallbackQuery struct {
	ID      string     `json:"id"`
	Data    string     `json:"data"`
	From    tgUser     `json:"from"`
	Message *tgMessage `json:"message,omitempty"`
}

type tgMessage struct {
	MessageID  int64  `json:"message_id"`
	Text       string `json:"text"`
	From       tgUser `json:"from"`
	SenderChat *struct {
		ID int64 `json:"id"`
	} `json:"sender_chat,omitempty"`
	Chat struct {
		ID int64 `json:"id"`
	} `json:"chat"`
}

type tgSendResp struct {
	OK     bool `json:"ok"`
	Result struct {
		MessageID int64 `json:"message_id"`
	} `json:"result"`
}

type tgClient struct {
	token       string
	baseURL     string
	chatID      int64
	threadID    int64
	userID      int64
	publicBase  string
	botUsername string
	pollHTTP    *http.Client
	apiHTTP     *http.Client
}

func newTGClient(token string, chatID, userID int64, publicBase string) *tgClient {
	return &tgClient{
		token:      token,
		baseURL:    "https://api.telegram.org/bot" + token,
		chatID:     chatID,
		userID:     userID,
		publicBase: strings.TrimRight(publicBase, "/"),
		pollHTTP:   &http.Client{Timeout: 35 * time.Second},
		apiHTTP:    &http.Client{Timeout: 15 * time.Second},
	}
}

func (c *tgClient) fetchBotUsername() string {
	if c == nil {
		return ""
	}
	if c.botUsername != "" {
		return c.botUsername
	}
	raw, err := c.postJSON("/getMe", map[string]any{})
	if err != nil {
		return ""
	}
	var parsed struct {
		OK     bool `json:"ok"`
		Result struct {
			Username string `json:"username"`
		} `json:"result"`
	}
	if json.Unmarshal(raw, &parsed) == nil && parsed.OK && parsed.Result.Username != "" {
		c.botUsername = parsed.Result.Username
	}
	return c.botUsername
}

func (c *tgClient) isGroupChat() bool {
	return c != nil && c.chatID < 0
}

// sanitizeError strips *url.Error URLs and redacts the bot token so credentials
// can never leak into logs or RPC HTTP error responses.
func (c *tgClient) sanitizeError(op string, err error) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		msg := ue.Err.Error()
		if c != nil && c.token != "" {
			msg = strings.ReplaceAll(msg, c.token, "[REDACTED]")
		}
		return fmt.Errorf("telegram %s failed: %s", op, msg)
	}
	msg := err.Error()
	if c != nil && c.token != "" {
		msg = strings.ReplaceAll(msg, c.token, "[REDACTED]")
	}
	return fmt.Errorf("telegram %s failed: %s", op, msg)
}

func (c *tgClient) miniAppURL(req *approvalReq) string {
	return fmt.Sprintf("%s/app?id=%s&t=%s",
		c.publicBase,
		url.QueryEscape(req.ID),
		url.QueryEscape(req.Token),
	)
}

func formatBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

func formatRequestHTML(req *approvalReq, statusLine string) string {
	var b strings.Builder
	switch req.Kind {
	case kindSSHSign:
		if s := req.SSHSpec; s != nil {
			b.WriteString("<b>🔐 PiTiao · SSH Agent 签名审批</b>\n")
			b.WriteString(fmt.Sprintf("批条单: <code>%s</code> · 来源: <code>%s</code>\n\n",
				html.EscapeString(req.ID), html.EscapeString(s.Requester)))
			b.WriteString(fmt.Sprintf("• SSH 用户: <code>%s</code> (%s)\n",
				html.EscapeString(s.SSHUser), html.EscapeString(s.Service)))
			b.WriteString(fmt.Sprintf("• 算法/指纹: <code>%s</code>\n  <code>%s</code>\n",
				html.EscapeString(s.Algorithm), html.EscapeString(s.Fingerprint)))
			if s.Context != "" {
				b.WriteString(fmt.Sprintf("• 上下文: <code>%s</code>\n", html.EscapeString(s.Context)))
			}
		}
	case kindGPGSign:
		if g := req.GPGSpec; g != nil {
			shortHash := g.SHA256
			if len(shortHash) > 16 {
				shortHash = shortHash[:16]
			}
			b.WriteString("<b>✍️ PiTiao · 远程 GPG 签名审批</b>\n")
			b.WriteString(fmt.Sprintf("批条单: <code>%s</code> · 来源: <code>%s</code>\n\n",
				html.EscapeString(req.ID), html.EscapeString(g.Requester)))
			b.WriteString(fmt.Sprintf("• 对象: <code>%s</code> (%s, %s)\n",
				html.EscapeString(g.Label), html.EscapeString(g.Mode), formatBytes(int64(g.Size))))
			b.WriteString(fmt.Sprintf("• SHA256: <code>%s…</code>\n", html.EscapeString(shortHash)))
			b.WriteString(fmt.Sprintf("• 原因: %s\n", html.EscapeString(g.Reason)))
		}
	case kindRepoPublish:
		b.WriteString("<b>📦 PiTiao · Arch Repo 签名发布审批</b>\n")
		b.WriteString(fmt.Sprintf("批条单: <code>%s</code> · 来源: <code>%s</code>\n\n",
			html.EscapeString(req.ID), html.EscapeString(req.Requester)))
		for _, p := range req.Packages {
			shortHash := p.SHA256
			if len(shortHash) > 12 {
				shortHash = shortHash[:12]
			}
			b.WriteString(fmt.Sprintf("• <code>%s</code> (%s, %s)\n  sha256: <code>%s…</code>\n",
				html.EscapeString(p.Filename),
				html.EscapeString(p.Arch),
				formatBytes(p.Size),
				html.EscapeString(shortHash)))
		}
	}
	b.WriteString("\n")
	b.WriteString(statusLine)
	return b.String()
}

func (c *tgClient) sendApprovalCard(req *approvalReq) (int64, error) {
	if c == nil {
		return 0, nil
	}
	ttlSec := int(time.Until(req.Deadline).Seconds())
	if ttlSec < 0 {
		ttlSec = 0
	}
	status := fmt.Sprintf("⏳ 请在 %d 秒内点击下方按钮批条（密码直连宿主机 HTTPS，不经 Telegram Bot）", ttlSec)
	btnLabel := "🔓 打开批条页（输入 GPG 密码）"

	var openBtn map[string]any
	if c.isGroupChat() {
		// Telegram Bot API forbids web_app inline buttons in group chats (BUTTON_TYPE_INVALID).
		// Open the HTTPS approval URL directly (zero DM jump, no BotFather Main Mini App required).
		openBtn = map[string]any{
			"text": btnLabel,
			"url":  c.miniAppURL(req),
		}
	} else {
		openBtn = map[string]any{
			"text":    btnLabel,
			"web_app": map[string]any{"url": c.miniAppURL(req)},
		}
	}
	rows := []any{}
	if openBtn != nil {
		rows = append(rows, []any{openBtn})
	}
	rows = append(rows, []any{
		map[string]any{
			"text":          "❌ 拒绝",
			"callback_data": "deny:" + req.ID,
		},
	})
	payload := map[string]any{
		"chat_id":    c.chatID,
		"parse_mode": "HTML",
		"text":       formatRequestHTML(req, status),
		"reply_markup": map[string]any{
			"inline_keyboard": rows,
		},
	}
	if c.isGroupChat() && c.threadID > 0 {
		payload["message_thread_id"] = c.threadID
	}
	raw, err := c.postJSON("/sendMessage", payload)
	if err != nil {
		return 0, err
	}
	var parsed tgSendResp
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return 0, c.sanitizeError("sendMessage", err)
	}
	if !parsed.OK || parsed.Result.MessageID == 0 {
		return 0, errors.New("telegram sendMessage returned invalid message_id")
	}
	return parsed.Result.MessageID, nil
}

// sendDMWebAppCard sends a private-chat message with a genuine Telegram Mini App web_app button
// (used when the primary approval card was posted in a group chat).
func (c *tgClient) sendDMWebAppCard(req *approvalReq) (int64, error) {
	if c == nil || c.userID <= 0 {
		return 0, nil
	}
	ttlSec := int(time.Until(req.Deadline).Seconds())
	if ttlSec < 0 {
		ttlSec = 0
	}
	status := fmt.Sprintf("⏳ 请在 %d 秒内点击下方按钮打开 Mini App（密码直连宿主机 HTTPS）", ttlSec)
	payload := map[string]any{
		"chat_id":    c.userID,
		"parse_mode": "HTML",
		"text":       formatRequestHTML(req, status),
		"reply_markup": map[string]any{
			"inline_keyboard": []any{
				[]any{
					map[string]any{
						"text":    "🔓 打开批条页（输入 GPG 密码）",
						"web_app": map[string]any{"url": c.miniAppURL(req)},
					},
				},
				[]any{
					map[string]any{
						"text":          "❌ 拒绝",
						"callback_data": "deny:" + req.ID,
					},
				},
			},
		},
	}
	raw, err := c.postJSON("/sendMessage", payload)
	if err != nil {
		return 0, err
	}
	var parsed tgSendResp
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return 0, c.sanitizeError("sendMessage", err)
	}
	if !parsed.OK || parsed.Result.MessageID == 0 {
		return 0, errors.New("telegram sendMessage (DM) returned invalid message_id")
	}
	return parsed.Result.MessageID, nil
}

func (c *tgClient) updateCardStatus(req *approvalReq, statusLine string) {
	c.updateCardStatusWithMarkup(req, statusLine, nil)
}

func (c *tgClient) updateCardStatusWithMarkup(req *approvalReq, statusLine string, markup map[string]any) {
	if c == nil {
		return
	}
	_, _, _, _, msgID := req.snapshot()
	if msgID > 0 {
		payload := map[string]any{
			"chat_id":    c.chatID,
			"message_id": msgID,
			"parse_mode": "HTML",
			"text":       formatRequestHTML(req, statusLine),
		}
		if markup != nil {
			payload["reply_markup"] = markup
		}
		_, _ = c.postJSON("/editMessageText", payload)
	}
	if c.isGroupChat() && c.userID > 0 {
		if dmID := req.getDMMessageID(); dmID > 0 {
			payload := map[string]any{
				"chat_id":    c.userID,
				"message_id": dmID,
				"parse_mode": "HTML",
				"text":       formatRequestHTML(req, statusLine),
			}
			if markup != nil {
				payload["reply_markup"] = markup
			}
			_, _ = c.postJSON("/editMessageText", payload)
		}
	}
}

// retryMarkup returns an inline keyboard with a single "retry" button.
func retryMarkup(reqID string) map[string]any {
	return map[string]any{
		"inline_keyboard": [][]any{{
			map[string]any{"text": "🔄 重试", "callback_data": "retry:" + reqID},
		}},
	}
}

func (c *tgClient) sendTextTo(chatID, threadID int64, htmlText string) error {
	if c == nil {
		return nil
	}
	payload := map[string]any{
		"chat_id":    chatID,
		"parse_mode": "HTML",
		"text":       htmlText,
	}
	if chatID < 0 && threadID > 0 {
		payload["message_thread_id"] = threadID
	}
	_, err := c.postJSON("/sendMessage", payload)
	return err
}

func (c *tgClient) sendText(htmlText string) error {
	if c == nil {
		return nil
	}
	return c.sendTextTo(c.chatID, c.threadID, htmlText)
}

func (c *tgClient) answerCallback(cbID, text string, alert bool) {
	if c == nil {
		return
	}
	_, _ = c.postJSON("/answerCallbackQuery", map[string]any{
		"callback_query_id": cbID,
		"text":              text,
		"show_alert":        alert,
	})
}

func (c *tgClient) getUpdates(ctx context.Context, offset int64) ([]tgUpdate, int64, error) {
	u := fmt.Sprintf("%s/getUpdates?timeout=25&offset=%d", c.baseURL, offset)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, offset, c.sanitizeError("getUpdates", err)
	}
	resp, err := c.pollHTTP.Do(req)
	if err != nil {
		return nil, offset, c.sanitizeError("getUpdates", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, offset, c.sanitizeError("getUpdates", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, offset, fmt.Errorf("telegram getUpdates http %d", resp.StatusCode)
	}
	var parsed tgUpdateResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, offset, c.sanitizeError("getUpdates", err)
	}
	if !parsed.OK {
		return nil, offset, errors.New("telegram returned ok=false")
	}
	next := offset
	for _, upd := range parsed.Result {
		if upd.UpdateID >= next {
			next = upd.UpdateID + 1
		}
	}
	return parsed.Result, next, nil
}

func (c *tgClient) postJSON(path string, payload map[string]any) ([]byte, error) {
	b, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	resp, err := c.apiHTTP.Post(c.baseURL+path, "application/json", bytes.NewReader(b))
	if err != nil {
		return nil, c.sanitizeError(path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, c.sanitizeError(path, err)
	}
	if resp.StatusCode != http.StatusOK {
		safeBody := strings.TrimSpace(string(body))
		if c.token != "" {
			safeBody = strings.ReplaceAll(safeBody, c.token, "[REDACTED]")
		}
		return nil, fmt.Errorf("telegram %s http %d: %s", path, resp.StatusCode, safeBody)
	}
	return body, nil
}
