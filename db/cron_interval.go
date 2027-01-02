//go:build !race

package db

import "time"

// Zero keeps PocketBase's default one-minute cron tick cadence.
const defaultCronInterval time.Duration = 0
