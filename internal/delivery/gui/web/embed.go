package web

import "embed"

// Assets holds all static frontend files compiled into the portable executable.
//
//go:embed index.html styles.css i18n.js app.js configs.js fonts
var Assets embed.FS
