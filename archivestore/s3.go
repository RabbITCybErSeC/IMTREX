package archivestore

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"time"
)

const (
	archiveEncryptionMagic = "IMTRX001"
	archiveNoncePrefixSize = 8
	archiveHeaderSize      = len(archiveEncryptionMagic) + archiveNoncePrefixSize + 8
	archiveChunkSize       = 64 * 1024
	archiveEncryptionLabel = "imtrex task archive encryption key v1"
	s3Algorithm            = "AWS4-HMAC-SHA256"
	s3Service              = "s3"
	s3TimeFormat           = "20060102T150405Z"
	maxArchivePlainSize    = int64(1<<63 - 1)
)

// S3Store stores encrypted archive objects in an S3-compatible bucket using
// stdlib HTTP with AWS SigV4 request signing.
type S3Store struct {
	config        S3Config
	baseURL       *url.URL
	prefix        string
	client        *http.Client
	encryptionKey []byte
}

type countingWriter struct {
	writer  io.Writer
	written int64
}

type decryptReader struct {
	body       io.ReadCloser
	aead       cipher.AEAD
	header     []byte
	prefix     [archiveNoncePrefixSize]byte
	remaining  int64
	chunkIndex uint32
	pending    []byte
	checkedEnd bool
}

// NewS3Store builds an encrypted S3 archive store. The encryption key is derived
// from IMTREX_SECRET_KEY, which must be set whenever S3 archive storage is enabled.
func NewS3Store(config S3Config) (*S3Store, error) {
	config.Bucket = strings.TrimSpace(config.Bucket)
	if config.Bucket == "" {
		return nil, errors.New("S3 archive bucket is required")
	}
	config.Region = strings.TrimSpace(config.Region)
	if config.Region == "" {
		config.Region = "us-east-1"
	}
	config.Endpoint = strings.TrimSpace(config.Endpoint)
	if config.Endpoint == "" {
		config.Endpoint = "https://s3." + config.Region + ".amazonaws.com"
	}
	baseURL, err := url.Parse(config.Endpoint)
	if err != nil || baseURL.Scheme == "" || baseURL.Host == "" {
		return nil, fmt.Errorf("invalid S3 endpoint %q", config.Endpoint)
	}
	if baseURL.Scheme != "http" && baseURL.Scheme != "https" {
		return nil, fmt.Errorf("S3 endpoint must use http or https: %q", config.Endpoint)
	}
	config.AccessKey = strings.TrimSpace(config.AccessKey)
	config.SecretKey = strings.TrimSpace(config.SecretKey)
	if config.AccessKey == "" || config.SecretKey == "" {
		return nil, errors.New("S3 archive access key and secret key are required")
	}
	encryptionKey, err := deriveArchiveEncryptionKey(os.Getenv("IMTREX_SECRET_KEY"))
	if err != nil {
		return nil, err
	}
	return &S3Store{
		config:        config,
		baseURL:       baseURL,
		prefix:        strings.Trim(strings.TrimSpace(config.Prefix), "/"),
		client:        &http.Client{},
		encryptionKey: encryptionKey,
	}, nil
}

// Put encrypts the archive stream and uploads the ciphertext object.
func (store *S3Store) Put(ctx context.Context, key string, reader io.Reader, size int64) error {
	if size < 0 || size > maxArchivePlainSize {
		return errors.New("archive size is out of range")
	}
	temporary, err := os.CreateTemp("", "imtrex-archive-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() {
		_ = temporary.Close()
		_ = os.Remove(temporaryPath)
	}()
	hasher := sha256.New()
	counter := &countingWriter{writer: io.MultiWriter(temporary, hasher)}
	if err := encryptArchiveStream(counter, reader, size, store.encryptionKey); err != nil {
		return err
	}
	if _, err := temporary.Seek(0, io.SeekStart); err != nil {
		return err
	}
	payloadHash := hex.EncodeToString(hasher.Sum(nil))
	response, err := store.doRequest(ctx, http.MethodPut, key, temporary, counter.written, payloadHash)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return s3ResponseError("PUT", key, response)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	return nil
}

// Get downloads an object and returns a streaming decryption reader. Tampered
// ciphertext, a wrong key, truncation, or trailing bytes fail closed.
func (store *S3Store) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	response, err := store.doRequest(ctx, http.MethodGet, key, nil, 0, sha256Hex(nil))
	if err != nil {
		return nil, err
	}
	if response.StatusCode == http.StatusNotFound {
		_ = response.Body.Close()
		return nil, ErrObjectNotFound
	}
	if response.StatusCode != http.StatusOK {
		defer response.Body.Close()
		return nil, s3ResponseError("GET", key, response)
	}
	header := make([]byte, archiveHeaderSize)
	if _, err := io.ReadFull(response.Body, header); err != nil {
		_ = response.Body.Close()
		return nil, fmt.Errorf("read encrypted archive header: %w", err)
	}
	if string(header[:len(archiveEncryptionMagic)]) != archiveEncryptionMagic {
		_ = response.Body.Close()
		return nil, errors.New("encrypted archive header is invalid")
	}
	aead, err := newArchiveCipher(store.encryptionKey)
	if err != nil {
		_ = response.Body.Close()
		return nil, err
	}
	plainSize := binary.BigEndian.Uint64(header[len(archiveEncryptionMagic)+archiveNoncePrefixSize:])
	if plainSize > uint64(maxArchivePlainSize) {
		_ = response.Body.Close()
		return nil, errors.New("encrypted archive size is invalid")
	}
	var prefix [archiveNoncePrefixSize]byte
	copy(prefix[:], header[len(archiveEncryptionMagic):])
	return &decryptReader{
		body:      response.Body,
		aead:      aead,
		header:    header,
		prefix:    prefix,
		remaining: int64(plainSize),
	}, nil
}

// Head fetches object metadata without reading the object body.
func (store *S3Store) Head(ctx context.Context, key string) (ObjectMeta, error) {
	response, err := store.doRequest(ctx, http.MethodHead, key, nil, 0, sha256Hex(nil))
	if err != nil {
		return ObjectMeta{}, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return ObjectMeta{}, ErrObjectNotFound
	}
	if response.StatusCode != http.StatusOK {
		return ObjectMeta{}, s3ResponseError("HEAD", key, response)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	size := response.ContentLength
	if size < 0 {
		size = 0
	}
	return ObjectMeta{
		Key:  key,
		Size: size,
		ETag: strings.Trim(response.Header.Get("ETag"), `"`),
	}, nil
}

// Exists reports whether the object currently exists in the bucket.
func (store *S3Store) Exists(ctx context.Context, key string) (bool, error) {
	_, err := store.Head(ctx, key)
	if errors.Is(err, ErrObjectNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// Delete removes the object. A missing object is treated as already deleted.
func (store *S3Store) Delete(ctx context.Context, key string) error {
	response, err := store.doRequest(ctx, http.MethodDelete, key, nil, 0, sha256Hex(nil))
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return nil
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return s3ResponseError("DELETE", key, response)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	return nil
}

func (store *S3Store) doRequest(ctx context.Context, method, key string, body io.Reader, bodySize int64, payloadHash string) (*http.Response, error) {
	target, err := store.objectURL(key)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, method, target.String(), body)
	if err != nil {
		return nil, err
	}
	if body != nil {
		request.ContentLength = bodySize
	}
	if method == http.MethodPut {
		request.Header.Set("Content-Type", "application/octet-stream")
	}
	store.signRequest(request, method, payloadHash, time.Now().UTC())
	return store.client.Do(request)
}

func (store *S3Store) objectURL(key string) (*url.URL, error) {
	if strings.TrimSpace(key) == "" {
		return nil, errors.New("archive object key is empty")
	}
	keyPath := key
	if store.prefix != "" {
		keyPath = store.prefix + "/" + key
	}
	for _, segment := range strings.Split(keyPath, "/") {
		if segment == "" || segment == "." || segment == ".." || strings.Contains(segment, "\\") {
			return nil, fmt.Errorf("invalid archive object key %q", key)
		}
	}
	target := *store.baseURL
	target.Path = path.Join(target.Path, store.config.Bucket, keyPath)
	if !strings.HasPrefix(target.Path, "/") {
		target.Path = "/" + target.Path
	}
	target.RawPath = ""
	target.RawQuery = ""
	target.Fragment = ""
	return &target, nil
}

func (store *S3Store) signRequest(request *http.Request, method, payloadHash string, now time.Time) {
	amzDate := now.Format(s3TimeFormat)
	date := now.Format("20060102")
	canonicalURI := request.URL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonicalHeaders := "host:" + request.URL.Host + "\n" +
		"x-amz-content-sha256:" + payloadHash + "\n" +
		"x-amz-date:" + amzDate + "\n"
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	canonicalRequest := method + "\n" +
		canonicalURI + "\n" +
		request.URL.RawQuery + "\n" +
		canonicalHeaders + "\n" +
		signedHeaders + "\n" +
		payloadHash
	scope := date + "/" + store.config.Region + "/" + s3Service + "/aws4_request"
	stringToSign := s3Algorithm + "\n" +
		amzDate + "\n" +
		scope + "\n" +
		sha256Hex([]byte(canonicalRequest))
	signingKey := deriveSigV4SigningKey(store.config.SecretKey, date, store.config.Region)
	signature := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))
	request.Header.Set("X-Amz-Date", amzDate)
	request.Header.Set("X-Amz-Content-Sha256", payloadHash)
	request.Header.Set("Authorization", fmt.Sprintf(
		"%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		s3Algorithm, store.config.AccessKey, scope, signedHeaders, signature,
	))
}

func (rewriter *countingWriter) Write(data []byte) (int, error) {
	written, err := rewriter.writer.Write(data)
	rewriter.written += int64(written)
	return written, err
}

func (reader *decryptReader) Read(destination []byte) (int, error) {
	for len(reader.pending) == 0 {
		if reader.remaining == 0 {
			if !reader.checkedEnd {
				reader.checkedEnd = true
				var trailing [1]byte
				if _, err := io.ReadFull(reader.body, trailing[:]); err == nil {
					return 0, errors.New("encrypted archive has trailing data")
				} else if !errors.Is(err, io.EOF) {
					return 0, err
				}
			}
			return 0, io.EOF
		}
		chunkSize := int64(archiveChunkSize)
		if reader.remaining < chunkSize {
			chunkSize = reader.remaining
		}
		sealed := make([]byte, int(chunkSize)+reader.aead.Overhead())
		if _, err := io.ReadFull(reader.body, sealed); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, fmt.Errorf("read encrypted archive chunk %d: %w", reader.chunkIndex, err)
		}
		plaintext, err := reader.aead.Open(
			nil,
			archiveChunkNonce(reader.prefix[:], reader.chunkIndex),
			sealed,
			archiveChunkAAD(reader.header, reader.chunkIndex),
		)
		if err != nil {
			return 0, fmt.Errorf("decrypt archive chunk %d: %w", reader.chunkIndex, err)
		}
		reader.pending = plaintext
		reader.remaining -= chunkSize
		reader.chunkIndex++
	}
	written := copy(destination, reader.pending)
	reader.pending = reader.pending[written:]
	return written, nil
}

func (reader *decryptReader) Close() error {
	return reader.body.Close()
}

func encryptArchiveStream(destination io.Writer, source io.Reader, size int64, key []byte) error {
	aead, err := newArchiveCipher(key)
	if err != nil {
		return err
	}
	prefix := make([]byte, archiveNoncePrefixSize)
	if _, err := rand.Read(prefix); err != nil {
		return fmt.Errorf("generate archive nonce prefix: %w", err)
	}
	header := make([]byte, archiveHeaderSize)
	copy(header, archiveEncryptionMagic)
	copy(header[len(archiveEncryptionMagic):], prefix)
	binary.BigEndian.PutUint64(header[len(archiveEncryptionMagic)+archiveNoncePrefixSize:], uint64(size))
	if _, err := destination.Write(header); err != nil {
		return err
	}
	buffer := make([]byte, archiveChunkSize)
	remaining := size
	var chunkIndex uint32
	for remaining > 0 {
		readSize := int64(archiveChunkSize)
		if remaining < readSize {
			readSize = remaining
		}
		if _, err := io.ReadFull(source, buffer[:readSize]); err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return fmt.Errorf("read archive payload: %w", err)
		}
		sealed := aead.Seal(
			nil,
			archiveChunkNonce(prefix, chunkIndex),
			buffer[:readSize],
			archiveChunkAAD(header, chunkIndex),
		)
		if _, err := destination.Write(sealed); err != nil {
			return err
		}
		remaining -= readSize
		chunkIndex++
	}
	var extra [1]byte
	if read, err := source.Read(extra[:]); read > 0 {
		return errors.New("archive payload is larger than its declared size")
	} else if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("read archive payload: %w", err)
	}
	return nil
}

func archiveChunkNonce(prefix []byte, chunkIndex uint32) []byte {
	nonce := make([]byte, 12)
	copy(nonce[:archiveNoncePrefixSize], prefix)
	binary.BigEndian.PutUint32(nonce[archiveNoncePrefixSize:], chunkIndex)
	return nonce
}

func archiveChunkAAD(header []byte, chunkIndex uint32) []byte {
	aad := make([]byte, 0, len(header)+4)
	aad = append(aad, header...)
	var index [4]byte
	binary.BigEndian.PutUint32(index[:], chunkIndex)
	return append(aad, index[:]...)
}

func newArchiveCipher(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create archive cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create archive GCM: %w", err)
	}
	return aead, nil
}

func deriveArchiveEncryptionKey(secret string) ([]byte, error) {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return nil, errors.New("IMTREX_SECRET_KEY is required for encrypted S3 archive storage")
	}
	return hmacSHA256([]byte(secret), []byte(archiveEncryptionLabel)), nil
}

func deriveSigV4SigningKey(secretKey, date, region string) []byte {
	dateKey := hmacSHA256([]byte("AWS4"+secretKey), []byte(date))
	regionKey := hmacSHA256(dateKey, []byte(region))
	serviceKey := hmacSHA256(regionKey, []byte(s3Service))
	return hmacSHA256(serviceKey, []byte("aws4_request"))
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

func sha256Hex(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func s3ResponseError(operation, key string, response *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(response.Body, 4<<10))
	detail := strings.TrimSpace(string(body))
	if detail == "" {
		return fmt.Errorf("S3 %s %s: %s", operation, key, response.Status)
	}
	return fmt.Errorf("S3 %s %s: %s: %s", operation, key, response.Status, detail)
}
