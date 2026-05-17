// WebSocket bridge for SSH keyboard-interactive prompts.
//
// When the factory dials an ssh-mode target, the server may need to
// ask the user one or more prompts (verification codes, MFA tokens,
// passwords). The SSH backend hangs that exchange off a PromptChannel
// (see sshbackend.go). This file's WSPromptBridge wires the
// PromptChannel up to a single websocket connection — typically
// originated from the operator's browser or the CLI over UDS.
//
// Frame protocol (text frames, JSON):
//   server → client: {"type":"prompt", "prompt": <AuthPrompt>}
//   server → client: {"type":"info",   "message": "..."}
//   server → client: {"type":"done",   "ok": true|false, "error": "..."}
//   client → server: {"type":"answer", "answer": <AuthResponse>}
package factory

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/gorilla/websocket"
	"github.com/rs/zerolog"
)

// promptUpgrader is the gorilla/websocket Upgrader used by
// WSPromptBridge. We don't validate Origin here — the caller is
// expected to gate the upgrade behind authentication (admin role
// over HTTPS, or admin-by-UID over UDS).
var promptUpgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1024,
	CheckOrigin:     func(*http.Request) bool { return true },
}

// PromptWSHandler returns an http.Handler that upgrades to a websocket
// and proxies SSH keyboard-interactive prompts to the caller. The
// PromptChannel is provided by the SSH backend; one bridge serves
// one channel.
func PromptWSHandler(pc *PromptChannel, logger zerolog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if pc == nil {
			http.Error(w, "no SSH session in progress", http.StatusGone)
			return
		}
		ws, err := promptUpgrader.Upgrade(w, r, nil)
		if err != nil {
			logger.Warn().Err(err).Msg("ws upgrade")
			return
		}
		defer func() { _ = ws.Close() }()
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()

		errCh := make(chan error, 2)
		// Reader: client → server.
		go func() {
			for {
				_, data, err := ws.ReadMessage()
				if err != nil {
					errCh <- err
					return
				}
				var msg wsMsg
				if err := json.Unmarshal(data, &msg); err != nil {
					errCh <- err
					return
				}
				if msg.Type == "answer" && msg.Answer != nil {
					select {
					case pc.Answers <- *msg.Answer:
					case <-ctx.Done():
						return
					}
				}
			}
		}()
		// Writer: server → client (prompts from the SSH callback).
		go func() {
			for {
				select {
				case <-ctx.Done():
					errCh <- ctx.Err()
					return
				case p := <-pc.Prompts:
					out, _ := json.Marshal(wsMsg{Type: "prompt", Prompt: &p})
					if err := ws.WriteMessage(websocket.TextMessage, out); err != nil {
						errCh <- err
						return
					}
				}
			}
		}()
		err = <-errCh
		if err != nil && !errors.Is(err, context.Canceled) {
			logger.Debug().Err(err).Msg("prompt ws closed")
		}
	})
}

type wsMsg struct {
	Type    string        `json:"type"`
	Prompt  *AuthPrompt   `json:"prompt,omitempty"`
	Answer  *AuthResponse `json:"answer,omitempty"`
	Message string        `json:"message,omitempty"`
	OK      bool          `json:"ok,omitempty"`
	Error   string        `json:"error,omitempty"`
}
