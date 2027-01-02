package db

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

func IPKey(ip string) string { return strings.TrimSpace(ip) }

func PortKey(ipID string, proto string, port int) string {
	return ipID + "|" + strings.ToLower(proto) + "|" + strconv.Itoa(port)
}

func ServiceKey(portID, svcName string) string {
	return portID + "|" + strings.ToLower(svcName)
}

func SiteKey(scheme, host string, port int) string {
	return strings.ToLower(scheme) + "|" + strings.ToLower(host) + "|" + strconv.Itoa(port)
}

func EndpointKey(siteID, method, urlTemplate string) string {
	return siteID + "|" + strings.ToUpper(method) + "|" + urlTemplate
}

func ParameterKey(endpointID, location, name string) string {
	return endpointID + "|" + strings.ToLower(location) + "|" + name
}

func NormalizeParamName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

func TechKey(name, version string) string {
	return strings.ToLower(name) + "|" + version
}

var (
	reNumeric = regexp.MustCompile(`^\d+$`)
	reUUID    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reHex     = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	reLong    = regexp.MustCompile(`^[A-Za-z0-9_-]{24,}$`)
)

func TemplatePath(path string) string {
	if path == "" {
		return "/"
	}
	segments := strings.Split(path, "/")
	for index, segment := range segments {
		switch {
		case segment == "":
			continue
		case reNumeric.MatchString(segment):
			segments[index] = "{id}"
		case reUUID.MatchString(segment):
			segments[index] = "{uuid}"
		case reHex.MatchString(segment):
			segments[index] = "{hex}"
		case reLong.MatchString(segment):
			segments[index] = "{token}"
		}
	}
	return strings.Join(segments, "/")
}

func SplitURL(raw, method string) (scheme, host string, port int, urlTemplate string, params []string, err error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", "", 0, "", nil, err
	}
	scheme = strings.ToLower(parsed.Scheme)
	host = strings.ToLower(parsed.Hostname())
	port = defaultPort(scheme, parsed.Port())
	urlTemplate = TemplatePath(parsed.EscapedPath())
	for key := range parsed.Query() {
		params = append(params, key)
	}
	return scheme, host, port, urlTemplate, params, nil
}
