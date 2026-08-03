// Package migrations embeds the versioned SQL schema so every binary can run the
// migrator without shipping loose files next to the container image.
package migrations

import "embed"

// FS holds every migration file. Names sort lexicographically into apply order.
//
//go:embed *.sql
var FS embed.FS
