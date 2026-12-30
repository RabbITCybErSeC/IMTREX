// Package archivestore provides optional encrypted object storage for task archives.
package archivestore

import (
	"context"
	"errors"
	"io"
)

// Store is the minimal object-store boundary used by task archives.
type Store interface {
	Put(ctx context.Context, key string, reader io.Reader, size int64) error
	Get(ctx context.Context, key string) (io.ReadCloser, error)
	Delete(ctx context.Context, key string) error
	Exists(ctx context.Context, key string) (bool, error)
}

// S3Config configures the S3-compatible archive backend.
type S3Config struct {
	Endpoint  string
	Region    string
	Bucket    string
	Prefix    string
	AccessKey string
	SecretKey string
}

// ObjectMeta describes one stored object returned by an S3 HEAD request.
type ObjectMeta struct {
	Key  string
	Size int64
	ETag string
}

var ErrObjectNotFound = errors.New("archive store object not found")
