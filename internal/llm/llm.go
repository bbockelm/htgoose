// Package llm hosts the embedded chat-assistant proxy. The Go server
// streams text from Anthropic's Messages API back to the Next.js UI
// in the wire format the Vercel AI SDK ("ai" / "@ai-sdk/react")
// consumes — server-sent events whose `data:` payloads are AI-SDK v6
// UIMessageChunk objects.
//
// This is intentionally a minimal text-only implementation:
//   - No tool calls, no streaming of structured input/output yet.
//   - One model, one provider (Anthropic) — mirrors golang-htcondor's
//     chat handler so the operator surface is identical.
//
// The provider key is loaded from a file path operators set via the
// HTGOOSE_LLM_API_KEY_FILE config knob. With no key file (or a key
// file that's empty or unreadable), Engine.Enabled returns false and
// the HTTP handlers report 503 — the UI uses that to hide the panel.
package llm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"
)

const (
	anthropicAPIVersion = "2023-06-01"
	defaultMaxTokens    = 4096
	requestTimeout      = 120 * time.Second
)

// Options configures the engine at startup. Empty APIKeyFile = disabled.
type Options struct {
	APIKeyFile       string
	InstructionsFile string
	APIURL           string
	Model            string
	Logger           zerolog.Logger
}

// Engine is the long-lived chat backend. Thread-safe; the daemon
// constructs one and mounts its HTTP handler.
type Engine struct {
	opts Options

	mu             sync.Mutex
	cachedKey      string
	cachedKeyAt    time.Time
	cachedInstrs   string
	cachedInstrsAt time.Time
}

func New(opts Options) *Engine {
	if opts.APIURL == "" {
		opts.APIURL = "https://api.anthropic.com/v1/messages"
	}
	if opts.Model == "" {
		opts.Model = "claude-sonnet-4-6"
	}
	return &Engine{opts: opts}
}

// Enabled reports whether the key file is present and non-empty. The
// check is cached for 5s so the /info endpoint can be polled cheaply.
func (e *Engine) Enabled() (bool, string) {
	if e == nil || e.opts.APIKeyFile == "" {
		return false, "HTGOOSE_LLM_API_KEY_FILE is not set"
	}
	if _, err := e.readKey(); err != nil {
		return false, err.Error()
	}
	return true, ""
}

func (e *Engine) readKey() (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if time.Since(e.cachedKeyAt) < 5*time.Second && e.cachedKey != "" {
		return e.cachedKey, nil
	}
	b, err := os.ReadFile(e.opts.APIKeyFile)
	if err != nil {
		return "", fmt.Errorf("read API key file: %w", err)
	}
	k := strings.TrimSpace(string(b))
	if k == "" {
		return "", errors.New("API key file is empty")
	}
	e.cachedKey = k
	e.cachedKeyAt = time.Now()
	return k, nil
}

func (e *Engine) systemPrompt() string {
	const base = `You are htgoose's group-configuration assistant. You help the operator define htgoose "groups" — pairings of HTCondor schedds (job pressure sources) with factories (glidein resource supplies).

When the user asks about constraints, suggest HTCondor classad expressions. Common useful constraints:
  - JobStatus == 1       (idle jobs, the typical pressure signal)
  - JobUniverse == 5     (vanilla)
  - RequestCpus >= 4 && RequestMemory >= 8192

Be concise; prefer short code blocks over long prose. If asked something off-topic, gently redirect.`
	if e == nil || e.opts.InstructionsFile == "" {
		return base
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if time.Since(e.cachedInstrsAt) >= 30*time.Second || e.cachedInstrs == "" {
		if b, err := os.ReadFile(e.opts.InstructionsFile); err == nil {
			e.cachedInstrs = strings.TrimSpace(string(b))
			e.cachedInstrsAt = time.Now()
		}
	}
	if e.cachedInstrs == "" {
		return base
	}
	return base + "\n\nOperator addendum:\n" + e.cachedInstrs
}

// HandleInfo answers GET /api/v1/chat/info with the enabled state.
func (e *Engine) HandleInfo(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	ok, reason := e.Enabled()
	if !ok {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{"enabled": false, "reason": reason})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"enabled": true,
		"model":   e.opts.Model,
	})
}

// chatRequest matches the AI SDK v4 useChat hook body, which sends
// `{messages: [{id, role, content}, ...], …}` plus extra fields we
// ignore (id, data, etc.). We're lenient on unknown fields.
type uiMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}
type chatRequest struct {
	Messages []uiMessage `json:"messages"`
}

// Anthropic Messages API request.
type anthropicRequest struct {
	Model     string         `json:"model"`
	MaxTokens int            `json:"max_tokens"`
	System    string         `json:"system,omitempty"`
	Stream    bool           `json:"stream"`
	Messages  []anthropicMsg `json:"messages"`
}
type anthropicMsg struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// HandlePost answers POST /api/v1/chat with a plain-text streaming
// response. The Vercel AI SDK's `useChat` hook with `streamProtocol:
// "text"` consumes this directly — each text chunk is appended to the
// in-flight assistant message. Keeping the wire format trivial means
// no AI-SDK-version coupling on the Go side.
func (e *Engine) HandlePost(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ok, reason := e.Enabled()
	if !ok {
		http.Error(w, "chat disabled: "+reason, http.StatusServiceUnavailable)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "read body: "+err.Error(), http.StatusBadRequest)
		return
	}
	var req chatRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	if len(req.Messages) == 0 {
		http.Error(w, "messages required", http.StatusBadRequest)
		return
	}

	key, err := e.readKey()
	if err != nil {
		http.Error(w, "API key unavailable", http.StatusServiceUnavailable)
		return
	}

	upstream := buildAnthropicRequest(req, e.opts.Model, e.systemPrompt())
	upBody, err := json.Marshal(upstream)
	if err != nil {
		http.Error(w, "marshal upstream req", http.StatusInternalServerError)
		return
	}

	upCtx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	upReq, _ := http.NewRequestWithContext(upCtx, http.MethodPost, e.opts.APIURL, bytes.NewReader(upBody))
	upReq.Header.Set("Content-Type", "application/json")
	upReq.Header.Set("anthropic-version", anthropicAPIVersion)
	upReq.Header.Set("x-api-key", key)

	upResp, err := http.DefaultClient.Do(upReq)
	if err != nil {
		e.opts.Logger.Warn().Err(err).Msg("anthropic request failed")
		http.Error(w, "upstream LLM failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer func() { _ = upResp.Body.Close() }()

	if upResp.StatusCode != http.StatusOK {
		errBody, _ := io.ReadAll(io.LimitReader(upResp.Body, 4096))
		e.opts.Logger.Warn().Int("status", upResp.StatusCode).Bytes("body", errBody).Msg("anthropic non-200")
		http.Error(w, "upstream LLM returned "+upResp.Status, http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("X-Accel-Buffering", "no")
	flusher, _ := w.(http.Flusher)
	flush := func() {
		if flusher != nil {
			flusher.Flush()
		}
	}

	scanner := bufio.NewScanner(upResp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		payload := strings.TrimPrefix(line, "data: ")
		if payload == "" || payload == "[DONE]" {
			continue
		}
		var evt struct {
			Type  string `json:"type"`
			Delta struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"delta"`
		}
		if err := json.Unmarshal([]byte(payload), &evt); err != nil {
			continue
		}
		if evt.Type == "content_block_delta" && evt.Delta.Type == "text_delta" && evt.Delta.Text != "" {
			_, _ = w.Write([]byte(evt.Delta.Text))
			flush()
		}
	}
	if err := scanner.Err(); err != nil {
		e.opts.Logger.Warn().Err(err).Msg("scan upstream stream")
	}
}

func buildAnthropicRequest(req chatRequest, model, system string) anthropicRequest {
	out := anthropicRequest{
		Model:     model,
		MaxTokens: defaultMaxTokens,
		System:    system,
		Stream:    true,
	}
	for _, m := range req.Messages {
		role := m.Role
		if role != "user" && role != "assistant" {
			continue
		}
		if strings.TrimSpace(m.Content) == "" {
			continue
		}
		out.Messages = append(out.Messages, anthropicMsg{Role: role, Content: m.Content})
	}
	return out
}
