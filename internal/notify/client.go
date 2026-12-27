package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

const (
	dialTimeout = 10 * time.Second
	sendTimeout = 30 * time.Second
	maxAnswer   = 1 << 16
)

// closed are networks that netip does not already call private or local.
var closed = func() []netip.Prefix {
	var result []netip.Prefix
	for _, text := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/32", "2001:db8::/32", "2002::/16", "fec0::/10",
	} {
		result = append(result, netip.MustParsePrefix(text))
	}
	return result
}()

// public reports whether an address belongs to the Internet. Local, private,
// and metadata addresses do not, and neither do those that only wrap one.
func public(address netip.Addr) bool {
	address = address.Unmap().WithZone("")
	if !address.IsGlobalUnicast() || address.IsPrivate() {
		return false
	}
	for _, network := range closed {
		if network.Contains(address) {
			return false
		}
	}
	return true
}

// Allowed lists the internal targets that the operator of KubeHunt permits.
type Allowed struct {
	hosts    []string
	networks []netip.Prefix
}

// ParseAllowed reads host names, addresses, and networks.
func ParseAllowed(items []string) (Allowed, error) {
	var allowed Allowed
	for _, item := range items {
		item = strings.ToLower(strings.TrimSpace(item))
		if network, err := netip.ParsePrefix(item); err == nil {
			allowed.networks = append(allowed.networks, network.Masked())
		} else if address, err := netip.ParseAddr(item); err == nil {
			allowed.networks = append(allowed.networks, netip.PrefixFrom(address, address.BitLen()))
		} else if item == "" || strings.ContainsAny(item, "/:* ") {
			return Allowed{}, fmt.Errorf("%q is not a host name, an address, or a network such as 10.1.0.0/16", item)
		} else {
			allowed.hosts = append(allowed.hosts, item)
		}
	}
	return allowed, nil
}

func (allowed Allowed) host(name string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	for _, item := range allowed.hosts {
		if item == name {
			return true
		}
	}
	return false
}

// ErrInternal means that a target is not on the Internet and not allowed.
var ErrInternal = errors.New("the target has a local or private address, and the operator of KubeHunt did not allow it with --notify-internal")

// dialer checks the address of the connection itself, after the name was
// resolved. A name that changes its address between two lookups cannot pass.
func (sender *Sender) dialer(host string) *net.Dialer {
	allowed := sender.Allowed
	trusted := allowed.host(host)
	return &net.Dialer{Timeout: dialTimeout, Resolver: sender.resolver, Control: func(_, address string, _ syscall.RawConn) error {
		target, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		if trusted || public(target.Addr()) {
			return nil
		}
		for _, network := range allowed.networks {
			if network.Contains(target.Addr().Unmap().WithZone("")) {
				return nil
			}
		}
		return ErrInternal
	}}
}

// link checks the address of a target.
func link(text string) (*url.URL, error) {
	// The address can hold a token, so no error repeats it.
	address, err := url.Parse(text)
	if err != nil || address.Host == "" || address.Hostname() == "" {
		return nil, errors.New("the address of the target is not a complete URL")
	}
	if address.Scheme != "https" {
		return nil, errors.New("the address of the target must start with https://")
	}
	if address.User != nil {
		return nil, errors.New("the address of the target must not contain a password")
	}
	return address, nil
}

// post sends JSON. It follows no redirect, because the next address would be
// chosen by the target, and uses no proxy, because a proxy would hide the
// address that is checked.
func (sender *Sender) post(ctx context.Context, target string, body []byte, headers map[string]string) error {
	address, err := link(target)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, address.String(), bytes.NewReader(body))
	if err != nil {
		return errors.New("the address of the target is not valid")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "KubeHunt")
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	transport := &http.Transport{DialContext: sender.dialer(address.Hostname()).DialContext, TLSClientConfig: sender.tls(address.Hostname()), ForceAttemptHTTP2: true, DisableKeepAlives: true}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return reason(err)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxAnswer))
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return fmt.Errorf("the target answered with status %d", response.StatusCode)
	}
	return nil
}

func (sender *Sender) tls(host string) *tls.Config {
	config := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	if sender.Roots != nil {
		config.RootCAs = sender.Roots
	}
	return config
}

// reason removes the address from an error, because it can hold a token.
func reason(err error) error {
	if errors.Is(err, ErrInternal) {
		return ErrInternal
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("the target did not answer in time")
	}
	var failed *url.Error
	if errors.As(err, &failed) {
		err = failed.Err
	}
	return fmt.Errorf("the target cannot be reached: %w", err)
}
