package testutil

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
)

func fixturesBase() string {
	_, file, _, _ := runtime.Caller(0)
	// packages/go-sdk/testutil/fixtures.go -> repo root
	return filepath.Join(filepath.Dir(file), "..", "..", "..", "docs", "fixtures")
}

// FixturesRootFor mengembalikan path absolut ke docs/fixtures/<version>.
func FixturesRootFor(version string) string {
	return filepath.Join(fixturesBase(), version)
}

// FixturesRoot mengembalikan path absolut ke docs/fixtures/v3 (kompatibilitas).
func FixturesRoot() string {
	return FixturesRootFor("v3")
}

func LoadJSON(path string, out interface{}) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

func ListJSONFilesIn(root, subdir string) ([]string, error) {
	dir := filepath.Join(root, subdir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && filepath.Ext(e.Name()) == ".json" {
			files = append(files, filepath.Join(dir, e.Name()))
		}
	}
	return files, nil
}

func ListJSONFiles(subdir string) ([]string, error) {
	return ListJSONFilesIn(FixturesRoot(), subdir)
}
