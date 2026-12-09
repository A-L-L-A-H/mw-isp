package web

import "embed"

// DistFS embeds the compiled React NOC web console.
//
//go:embed all:dist
var DistFS embed.FS
