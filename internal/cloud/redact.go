package cloud

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
)

var (
	urlWithQuery = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^\s?"'<>]+)\?[^\s"'<>]*`)
	eksToken     = regexp.MustCompile(`k8s-aws-v1\.[A-Za-z0-9._~+/=-]+`)
	signatureKV  = regexp.MustCompile(`X-Amz-Signature=[0-9a-fA-F]+`)
)

// SanitizeError converts err to a string safe for logs, database persistence,
// and UI banners: presigned query strings, EKS bearer tokens, and signatures are
// stripped so replayable credentials never persist in SQLite.
func SanitizeError(err error) string {
	if err == nil {
		return ""
	}
	text := unwrapText(err)
	return SanitizeText(text)
}

func unwrapText(err error) string {
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr != nil {
		u := urlErr.URL
		if parsed, parseErr := url.Parse(u); parseErr == nil {
			parsed.RawQuery, parsed.Fragment, parsed.User = "", "", nil
			u = parsed.String()
		} else if at := strings.IndexByte(u, '?'); at >= 0 {
			u = u[:at]
		}
		return urlErr.Op + " " + u + ": " + SanitizeText(urlErr.Err.Error())
	}
	return err.Error()
}

// SanitizeText strips query strings on URLs and known credential token formats.
func SanitizeText(text string) string {
	text = urlWithQuery.ReplaceAllString(text, `$1`)
	text = eksToken.ReplaceAllString(text, "k8s-aws-v1.[redacted]")
	text = signatureKV.ReplaceAllString(text, "X-Amz-Signature=[redacted]")
	return text
}

// RedactSecrets removes every registered secret value (length >= 6) from text.
func RedactSecrets(text string, secrets ...string) string {
	for _, secret := range secrets {
		if len(secret) >= 6 {
			text = strings.ReplaceAll(text, secret, "[redacted]")
		}
	}
	return SanitizeText(text)
}
