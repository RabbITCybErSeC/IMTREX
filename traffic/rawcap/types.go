package rawcap

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	EnvSOCKS5Enabled         = "IMTREX_SOCKS5_ENABLED"
	EnvSOCKS5UDPEnabled      = "IMTREX_SOCKS5_UDP_ENABLED"
	EnvSOCKS5Addr            = "IMTREX_SOCKS5_ADDR"
	EnvTransparentTCPEnabled = "IMTREX_TRANSPARENT_TCP_ENABLED"
	EnvTransparentTCPAddr    = "IMTREX_TRANSPARENT_TCP_ADDR"

	DefaultSOCKS5Addr         = "127.0.0.1:1080"
	DefaultTransparentTCPAddr = "127.0.0.1:1081"
	DefaultMaxCaptureBytes    = 1 << 20
	DefaultMaxDatagramBytes   = 65535
	DefaultMaxConcurrent      = 64
	DefaultHandshakeTimeout   = 10 * time.Second
	DefaultIdleTimeout        = 30 * time.Second
	DefaultMaxUDPAssociations = 16
	DefaultMaxUDPDatagrams    = 512
	DefaultMaxUDPBytes        = 1 << 20
	maxPreviewBytes           = 512
	maxSOCKS5PacketSize       = 65535
)

var (
	ErrUnsupported  = errors.New("raw capture is not supported on this platform")
	ErrTargetDenied = errors.New("target denied by capture policy")
)

type RawTCPStream struct {
	ID          string
	TS          int64
	TaskID      string
	Src         string
	Dst         string
	BytesUp     int64
	BytesDown   int64
	PreviewUp   string
	PreviewDown string
	BlobRef     string
}

type RawUDPDatagram struct {
	ID      string
	TS      int64
	TaskID  string
	Src     string
	Dst     string
	Size    int
	Preview string
	BlobRef string
}

type Config struct {
	RecordingEnabled      bool
	TaskID                string
	SOCKS5Enabled         bool
	SOCKS5UDPEnabled      bool
	SOCKS5Addr            string
	TransparentTCPEnabled bool
	TransparentTCPAddr    string
	PaceToken             string
	MaxCaptureBytes       int64
	MaxDatagramBytes      int
	MaxConcurrent         int
	HandshakeTimeout      time.Duration
	IdleTimeout           time.Duration
	MaxUDPAssociations    int
	MaxUDPDatagrams       int
	MaxUDPBytes           int64
	Policy                func(ctx context.Context, network, address string) error
	DialContext           func(ctx context.Context, network, address string) (net.Conn, error)
	AcquireEgress         func(ctx context.Context, address string) (func(), error)
}

type Store struct {
	DB      *sql.DB
	BlobDir string
	mu      sync.Mutex
	seq     atomic.Int64
}

type Server struct {
	config              Config
	store               *Store
	ctx                 context.Context
	cancel              context.CancelFunc
	waitGroup           sync.WaitGroup
	slots               chan struct{}
	udpSlots            chan struct{}
	closeOnce           sync.Once
	socksListener       net.Listener
	transparentListener net.Listener
}
