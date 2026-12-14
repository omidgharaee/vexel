package web

import (
	"regexp"
	"strings"
	"testing"
)

func TestEmbeddedAssetsIncludeAllCoreFiles(t *testing.T) {
	required := []string{
		"index.html",
		"styles.css",
		"theme-init.js",
		"i18n.js",
		"app.js",
		"configs.js",
	}
	for _, name := range required {
		data, err := Assets.ReadFile(name)
		if err != nil {
			t.Fatalf("missing embedded asset %q: %v", name, err)
		}
		if len(data) == 0 {
			t.Fatalf("embedded asset %q is empty", name)
		}
	}
}

func TestFrontendStrictCSPAndNoTokenInURL(t *testing.T) {
	htmlBytes, err := Assets.ReadFile("index.html")
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	html := string(htmlBytes)

	// Verify every <script> tag in index.html has a src="..." attribute (no inline script blocks).
	scriptTagRe := regexp.MustCompile(`(?i)<script\b[^>]*>`)
	for _, tag := range scriptTagRe.FindAllString(html, -1) {
		if !strings.Contains(strings.ToLower(tag), "src=") {
			t.Fatalf("inline <script> found in index.html violating strict CSP: %s", tag)
		}
	}

	// Verify no inline onerror= handlers or ?token= URL auth leak across frontend files.
	for _, fname := range []string{"index.html", "app.js", "configs.js"} {
		b, err := Assets.ReadFile(fname)
		if err != nil {
			t.Fatalf("read %s: %v", fname, err)
		}
		text := string(b)
		if strings.Contains(strings.ToLower(text), "onerror=") {
			t.Fatalf("inline onerror= attribute found in %s (violates strict CSP)", fname)
		}
		if strings.Contains(text, "token: SESSION_TOKEN") || strings.Contains(text, "?token=") {
			t.Fatalf("query-string token leakage found in %s", fname)
		}
	}
}

func TestI18nEnFaKeyParity(t *testing.T) {
	raw, err := Assets.ReadFile("i18n.js")
	if err != nil {
		t.Fatalf("read i18n.js: %v", err)
	}
	text := string(raw)
	faIdx := strings.Index(text, "fa: {")
	endIdx := strings.Index(text, "function normalizeLang")
	if faIdx < 0 || endIdx < 0 || faIdx >= endIdx {
		t.Fatalf("unexpected i18n.js structure")
	}
	enBlock := text[:faIdx]
	faBlock := text[faIdx:endIdx]

	keyRe := regexp.MustCompile(`'([a-z0-9_]+\.[a-z0-9_.]+)'\s*:`)
	extract := func(block string) map[string]bool {
		m := make(map[string]bool)
		for _, sub := range keyRe.FindAllStringSubmatch(block, -1) {
			m[sub[1]] = true
		}
		return m
	}
	enKeys := extract(enBlock)
	faKeys := extract(faBlock)
	if len(enKeys) < 200 {
		t.Fatalf("unexpectedly small i18n key count: %d", len(enKeys))
	}
	for k := range enKeys {
		if !faKeys[k] {
			t.Errorf("i18n key %q present in 'en' but missing in 'fa'", k)
		}
	}
	for k := range faKeys {
		if !enKeys[k] {
			t.Errorf("i18n key %q present in 'fa' but missing in 'en'", k)
		}
	}
}
