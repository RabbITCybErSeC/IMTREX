package knowledge

type Entry struct {
	ID       string   `json:"id"`
	Source   string   `json:"source"`
	Title    string   `json:"title"`
	Summary  string   `json:"summary"`
	URL      string   `json:"url"`
	Keywords []string `json:"keywords,omitempty"`
}

type SourceMeta struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	UpstreamURL string `json:"upstream_url"`
	License     string `json:"license"`
	LicenseURL  string `json:"license_url"`
	Retrieved   string `json:"retrieved"`
}

type SearchOptions struct {
	Query  string `json:"query"`
	Source string `json:"source"`
	Limit  int    `json:"limit"`
}

type QueryResult struct {
	Query   string       `json:"query"`
	Source  string       `json:"source,omitempty"`
	Match   string       `json:"match"`
	Count   int          `json:"count"`
	Results []Entry      `json:"results"`
	Sources []SourceMeta `json:"sources,omitempty"`
}

type Index struct {
	sources []SourceMeta
	entries []Entry
	byID    map[string]int
}
