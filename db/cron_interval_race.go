//go:build race

package db

import "time"

// Delay the ticker under the race detector so short-lived stores close before
// PocketBase's Cron.Start timer fires (avoids its Cron.Stop data race).
const defaultCronInterval = 365 * 24 * time.Hour
