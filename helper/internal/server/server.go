// Package server talks to a Prathap server. Every connection starts here; the server never
// connects to this computer.
package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrUnpaired means the server no longer knows this computer.
var ErrUnpaired = errors.New("not paired")

// Failure is an error code sent by the server.
type Failure struct {
	Status int
	Code   string
}

func (f *Failure) Error() string { return fmt.Sprintf("%s (%d)", f.Code, f.Status) }

// Request is one signature the owner asked for in the browser.
type Request struct {
	ID          string `json:"id"`
	Document    string `json:"document"`
	Code        string `json:"code"`
	Data        []byte `json:"data"`
	Digest      string `json:"digest"`
	Certificate string `json:"certificate"`
	Action      string `json:"action"`
	Reason      string `json:"reason"`
}

// Certificate is the public half of a key on the security key.
type Certificate struct {
	Slot string `json:"slot"`
	DER  []byte `json:"certificate"`
}

// Client holds one pairing.
type Client struct {
	base  string
	token string
	http  *http.Client
}

// CleanURL accepts what a person would paste and insists on an encrypted connection, except
// to this very computer.
func CleanURL(text string) (string, error) {
	text = strings.TrimSpace(text)
	if !strings.Contains(text, "://") {
		text = "https://" + text
	}
	parts, err := url.Parse(text)
	if err != nil || parts.Host == "" || parts.User != nil {
		return "", errors.New("not a web address")
	}
	host := parts.Hostname()
	ip := net.ParseIP(host)
	local := host == "localhost" || (ip != nil && ip.IsLoopback())
	if parts.Scheme != "https" && (parts.Scheme != "http" || !local) {
		return "", errors.New("the address must start with https://")
	}
	return parts.Scheme + "://" + parts.Host, nil
}

// New makes a client. authority holds extra PEM certificates to trust, or nil.
func New(base, token string, authority []byte) (*Client, error) {
	base, err := CleanURL(base)
	if err != nil {
		return nil, err
	}
	settings := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(authority) > 0 {
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(authority) {
			return nil, errors.New("no certificate in the authority file")
		}
		settings.RootCAs = pool
	}
	return &Client{
		base:  base,
		token: token,
		http: &http.Client{
			Transport: &http.Transport{
				Proxy:               http.ProxyFromEnvironment,
				TLSClientConfig:     settings,
				TLSHandshakeTimeout: 15 * time.Second,
				ForceAttemptHTTP2:   true,
			},
			// The token must not follow a redirect to another address.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (c *Client) call(ctx context.Context, wait time.Duration, method, path string, body, into any) error {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	var payload io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		payload = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, c.base+"/api/helper/"+path, payload)
	if err != nil {
		return err
	}
	request.Header.Set("X-Prathap", "1")
	request.Header.Set("User-Agent", "prathap-key")
	if payload != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		request.Header.Set("Authorization", "Bearer "+c.token)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusOK {
		failure := &Failure{Status: response.StatusCode, Code: "http_error"}
		_ = json.Unmarshal(answer, &struct {
			Code *string `json:"code"`
		}{&failure.Code})
		if failure.Code == "device_unknown" {
			return ErrUnpaired
		}
		return failure
	}
	if into == nil {
		return nil
	}
	return json.Unmarshal(answer, into)
}

// Pair trades a one-time code for a token that only this computer holds.
func (c *Client) Pair(ctx context.Context, code, name string) (string, error) {
	var made struct {
		Token string `json:"token"`
	}
	err := c.call(ctx, 30*time.Second, "POST", "pair", map[string]string{"code": code, "name": name}, &made)
	if err == nil && made.Token == "" {
		err = errors.New("no token in the answer")
	}
	return made.Token, err
}

// Publish tells the server which certificates can sign here.
func (c *Client) Publish(ctx context.Context, certificates []Certificate) error {
	return c.call(ctx, 30*time.Second, "PUT", "certificates", map[string]any{"items": certificates}, nil)
}

// Next waits for work. It returns nil after a quiet spell.
func (c *Client) Next(ctx context.Context) (*Request, error) {
	var answer struct {
		Request *Request `json:"request"`
	}
	err := c.call(ctx, 60*time.Second, "GET", "next", nil, &answer)
	return answer.Request, err
}

// Sign sends a finished signature.
func (c *Client) Sign(ctx context.Context, id string, signature []byte) error {
	return c.answer(ctx, id, map[string]any{"signature": signature})
}

// Refuse sends the reason why there is no signature.
func (c *Client) Refuse(ctx context.Context, id, reason string) error {
	return c.answer(ctx, id, map[string]any{"error": reason})
}

func (c *Client) answer(ctx context.Context, id string, body map[string]any) error {
	return c.call(ctx, 30*time.Second, "POST", "requests/"+url.PathEscape(id), body, nil)
}
