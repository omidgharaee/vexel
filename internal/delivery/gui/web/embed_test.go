package web

import "testing"

func TestEmbeddedAssetsIncludeAllCoreFiles(t *testing.T) {
	required := []string{
		"index.html",
		"styles.css",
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
