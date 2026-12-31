package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCleanURL(t *testing.T) {
	good := map[string]string{
		"sign.example.com":           "https://sign.example.com",
		" https://sign.example.com/": "https://sign.example.com",
		"https://10.0.0.5:8443/x?y":  "https://10.0.0.5:8443",
		"http://localhost:8000":      "http://localhost:8000",
		"http://127.0.0.1:8000/":     "http://127.0.0.1:8000",
	}
	for given, wanted := range good {
		if got, err := CleanURL(given); err != nil || got != wanted {
			t.Errorf("%q gave %q, %v", given, got, err)
		}
	}
	for _, given := range []string{"", "http://sign.example.com", "ftp://x", "https://me:pw@x", "http://localhost.example.com", "https://"} {
		if got, err := CleanURL(given); err == nil {
			t.Errorf("%q was accepted as %q", given, got)
		}
	}
}

func TestTokenDoesNotFollowRedirects(t *testing.T) {
	stolen := false
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		stolen = r.Header.Get("Authorization") != ""
	}))
	defer other.Close()
	site := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer site.Close()
	client, err := New(site.URL, "secret", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Next(context.Background()); err == nil || stolen {
		t.Fatalf("followed a redirect: %v, token sent: %v", err, stolen)
	}
}

func TestUnpaired(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":"device_unknown","params":{}}`))
	}))
	defer site.Close()
	client, _ := New(site.URL, "old", nil)
	if _, err := client.Next(context.Background()); !errors.Is(err, ErrUnpaired) {
		t.Fatalf("got %v", err)
	}
}
