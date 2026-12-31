// Command prathap-key lets a Prathap server ask for signatures from a YubiKey plugged into
// this computer. The PIN and the private key never leave it: the server gets the public
// certificate and, once the owner has agreed, one signature at a time.
package main

import (
	"bufio"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"

	"prathap.local/helper/internal/key"
	"prathap.local/helper/internal/request"
	"prathap.local/helper/internal/server"
)

var version = "dev"

// signer is the part of a security key this program needs; tests use one made of software.
type signer interface {
	Readers() ([]string, error)
	List() ([]key.Entry, error)
	Sign(certificate *x509.Certificate, hash crypto.Hash, digest, data []byte, pin string) ([]byte, error)
}

type app struct {
	client *server.Client
	key    signer
	askPIN func(prompt string) (string, error)

	mu      sync.Mutex // one user of the key at a time
	entries []key.Entry
}

func main() {
	var (
		address   = flag.String("server", "", "site address, for example https://sign.example.com")
		code      = flag.String("code", "", "pairing code")
		reader    = flag.String("reader", "", "use card readers whose name contains this, instead of YubiKeys")
		authority = flag.String("ca", "", "PEM file with an extra certificate authority to trust for the site")
		language  = flag.String("lang", "", "th or en")
		forget    = flag.Bool("forget", false, "remove the pairing from this computer")
		shown     = flag.Bool("version", false, "print the version")
	)
	flag.Parse()
	setLanguage(*language)
	if *shown {
		fmt.Println("prathap-key", version)
		return
	}
	err := run(*address, *code, *reader, *authority, *forget)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		if term.IsTerminal(int(os.Stdin.Fd())) {
			// Started with a double click, the window would vanish with the message.
			fmt.Fprintln(os.Stderr, say("press_enter"))
			_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
		}
		os.Exit(1)
	}
}

func run(address, code, reader, authority string, forget bool) error {
	if forget {
		if err := forgetPairing(); err != nil {
			return err
		}
		fmt.Println(say("forgot"))
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	fmt.Println(say("title"), version)
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return errors.New(say("no_terminal"))
	}
	if state, err := term.GetState(int(os.Stdin.Fd())); err == nil {
		go func() {
			<-ctx.Done()
			// A PIN prompt cannot be interrupted, and it has switched off the terminal's echo.
			time.Sleep(500 * time.Millisecond)
			_ = term.Restore(int(os.Stdin.Fd()), state)
			os.Exit(130)
		}()
	}
	saved := loadPairing()
	if saved == nil || address != "" || code != "" {
		var err error
		if saved, err = pair(ctx, address, code, authority); err != nil {
			return err
		}
	}
	client, err := server.New(saved.Server, saved.Token, []byte(saved.Authority))
	if err != nil {
		return err
	}
	helper := &app{client: client, key: key.Cards{Filter: reader}, askPIN: readPIN}
	err = helper.serve(ctx)
	if errors.Is(err, server.ErrUnpaired) {
		_ = forgetPairing()
		return errors.New(say("unpaired"))
	}
	return err
}

func pair(ctx context.Context, address, code, authority string) (*pairing, error) {
	input := bufio.NewReader(os.Stdin)
	ask := func(given, prompt string) (string, error) {
		if given != "" {
			return given, nil
		}
		fmt.Print(say(prompt))
		line, err := input.ReadString('\n')
		return strings.TrimSpace(line), err
	}
	address, err := ask(address, "ask_server")
	if err != nil {
		return nil, err
	}
	address, err = server.CleanURL(address)
	if err != nil {
		return nil, errors.New(say("bad_server"))
	}
	made := &pairing{Server: address}
	if authority != "" {
		pem, err := os.ReadFile(authority)
		if err != nil {
			return nil, err
		}
		made.Authority = string(pem)
	}
	if code, err = ask(code, "ask_code"); err != nil {
		return nil, err
	}
	client, err := server.New(address, "", []byte(made.Authority))
	if err != nil {
		return nil, err
	}
	name, _ := os.Hostname()
	if name == "" {
		name = "computer"
	}
	made.Token, err = client.Pair(ctx, code, name)
	var failure *server.Failure
	if errors.As(err, &failure) && failure.Code == "pairing_code_wrong" {
		return nil, errors.New(say("bad_code"))
	}
	if err != nil {
		return nil, errors.New(say("pair_failed", err))
	}
	if err := made.save(); err != nil {
		return nil, errors.New(say("save_failed", err))
	}
	fmt.Println(say("paired", made.Server))
	return made, nil
}

func readPIN(prompt string) (string, error) {
	fmt.Print(prompt)
	defer fmt.Println()
	pin, err := term.ReadPassword(int(os.Stdin.Fd()))
	return strings.TrimSpace(string(pin)), err
}

func (a *app) serve(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go a.watch(ctx)
	offline := false
	pause := time.Second
	for {
		asked, err := a.client.Next(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, server.ErrUnpaired) {
			return err
		}
		if err != nil {
			if !offline {
				fmt.Println(say("offline", err))
			}
			offline = true
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(pause):
			}
			pause = min(pause*2, 30*time.Second)
			continue
		}
		if offline {
			fmt.Println(say("online"))
		}
		offline, pause = false, time.Second
		if asked != nil {
			a.handle(ctx, asked)
		}
	}
}

// watch notices keys being plugged in and tells the server about their certificates.
func (a *app) watch(ctx context.Context) {
	last := "never looked"
	for {
		if a.mu.TryLock() {
			now := a.refresh(ctx, last)
			a.mu.Unlock()
			last = now
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

// retry never equals a list of readers, so the next round looks again.
const retry = "retry"

func (a *app) refresh(ctx context.Context, last string) string {
	readers, err := a.key.Readers()
	now := strings.Join(readers, "\n")
	if err != nil {
		now = "error " + err.Error()
	}
	if now == last {
		return now
	}
	if err != nil {
		fmt.Println(say("no_service", err))
		return now
	}
	if len(readers) == 0 {
		fmt.Println(say("no_key"))
		return now
	}
	entries, err := a.key.List()
	if err != nil {
		if last != retry {
			fmt.Println(say("no_key"))
		}
		return retry
	}
	if len(entries) == 0 {
		fmt.Println(say("no_certs"))
		return now
	}
	items := make([]server.Certificate, len(entries))
	for i, entry := range entries {
		items[i] = server.Certificate{Slot: entry.Slot, DER: entry.Certificate.Raw}
	}
	if err := a.client.Publish(ctx, items); err != nil {
		return retry
	}
	a.entries = entries
	fmt.Println(say("found"))
	for _, entry := range entries {
		fmt.Printf("  %s  %s  (%s)\n", entry.Slot, plain(entry.Certificate.Subject.CommonName),
			entry.Certificate.NotAfter.Local().Format("2006-01-02"))
	}
	fmt.Println(say("ready"))
	return now
}

func (a *app) handle(ctx context.Context, asked *server.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	signature, problem := a.decide(asked)
	var err error
	if problem != "" {
		err = a.client.Refuse(ctx, asked.ID, problem)
	} else {
		err = a.client.Sign(ctx, asked.ID, signature)
	}
	switch {
	case err != nil:
		fmt.Println(say("too_late"))
	case problem == "":
		fmt.Println(say("done"))
	}
	fmt.Println()
}

// decide returns a signature, or the code of the reason why there is none.
func (a *app) decide(asked *server.Request) ([]byte, string) {
	var certificate *x509.Certificate
	for _, entry := range a.entries {
		sum := sha256.Sum256(entry.Certificate.Raw)
		if hex.EncodeToString(sum[:]) == asked.Certificate {
			certificate = entry.Certificate
		}
	}
	if certificate == nil {
		fmt.Println(say("missing"))
		return nil, "helper_no_key"
	}
	hash, err := request.Hash(asked.Digest)
	if err == nil {
		err = request.Check(asked.Data, hash, certificate)
	}
	if err != nil {
		fmt.Println(say("refused", err))
		return nil, "helper_refused"
	}

	heading := "ask_sign"
	if asked.Action == "certify" {
		heading = "ask_certify"
	}
	fmt.Printf("\a\n== %s ==\n", say(heading))
	line := func(label, value string) {
		if value = plain(value); value != "" {
			fmt.Printf("  %s: %s\n", say(label), value)
		}
	}
	line("document", asked.Document)
	line("code", asked.Code)
	line("reason", asked.Reason)
	line("certificate", certificate.Subject.CommonName)
	fmt.Println(say("compare"))

	digest := request.Sum(hash, asked.Data)
	for {
		pin, err := a.askPIN(say("pin"))
		if err != nil || pin == "" {
			fmt.Println(say("declined"))
			return nil, "helper_declined"
		}
		fmt.Println(say("touch"))
		signature, err := a.key.Sign(certificate, hash, digest, asked.Data, pin)
		var wrong *key.WrongPIN
		switch {
		case err == nil:
			return signature, ""
		case errors.As(err, &wrong):
			fmt.Println(say("wrong_pin", wrong.Left))
			if wrong.Left <= 1 {
				fmt.Println(say("last_try"))
				return nil, "helper_pin"
			}
		case errors.Is(err, key.ErrBlocked):
			fmt.Println(say("blocked"))
			return nil, "helper_pin"
		case errors.Is(err, key.ErrNotFound):
			fmt.Println(say("missing"))
			return nil, "helper_no_key"
		default:
			fmt.Println(say("sign_failed", err))
			return nil, "helper_failed"
		}
	}
}
