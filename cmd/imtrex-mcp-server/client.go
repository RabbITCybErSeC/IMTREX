package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxResponseBytes = 64 << 20

func newAPIClient(baseURL string, token string) (*apiClient, error) {
	parsedURL, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return nil, fmt.Errorf("parse URL: %w", err)
	}
	if parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
		return nil, fmt.Errorf("URL scheme must be http or https")
	}
	if parsedURL.Host == "" {
		return nil, fmt.Errorf("URL host is required")
	}
	if parsedURL.RawQuery != "" || parsedURL.Fragment != "" {
		return nil, fmt.Errorf("URL must not include a query or fragment")
	}
	return &apiClient{
		baseURL:    strings.TrimRight(parsedURL.String(), "/"),
		token:      token,
		httpClient: &http.Client{Timeout: 60 * time.Second},
	}, nil
}

func (client *apiClient) get(path string, query url.Values) (string, error) {
	return client.request(http.MethodGet, path, query, nil)
}

func (client *apiClient) post(path string, payload any) (string, error) {
	return client.request(http.MethodPost, path, nil, payload)
}

func (client *apiClient) request(method string, path string, query url.Values, payload any) (string, error) {
	requestURL := client.baseURL + path
	if len(query) > 0 {
		requestURL += "?" + query.Encode()
	}
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return "", fmt.Errorf("encode request body: %w", err)
		}
		body = bytes.NewReader(encoded)
	}
	request, err := http.NewRequest(method, requestURL, body)
	if err != nil {
		return "", fmt.Errorf("build request: %w", err)
	}
	request.Header.Set("Authorization", "Bearer "+client.token)
	request.Header.Set("Accept", "application/json, text/markdown")
	if payload != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.httpClient.Do(request)
	if err != nil {
		return "", fmt.Errorf("IMTREX request failed: %w", err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return "", fmt.Errorf("read IMTREX response: %w", err)
	}
	if len(data) > maxResponseBytes {
		return "", fmt.Errorf("IMTREX response exceeds %d bytes", maxResponseBytes)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return "", fmt.Errorf("IMTREX API returned %d: %s", response.StatusCode, apiErrorMessage(data, response.Status))
	}
	return string(data), nil
}

func apiErrorMessage(body []byte, statusText string) string {
	var payload struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &payload) == nil && strings.TrimSpace(payload.Error) != "" {
		return strings.TrimSpace(payload.Error)
	}
	message := strings.TrimSpace(string(body))
	if message == "" {
		return statusText
	}
	runes := []rune(message)
	if len(runes) > 512 {
		return string(runes[:512]) + "..."
	}
	return message
}
