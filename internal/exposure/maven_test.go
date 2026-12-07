package exposure

import (
	"testing"

	"github.com/perplexityai/bumblebee/internal/model"
)

func TestMavenCaseAndCatalogCompatibility(t *testing.T) {
	for _, version := range []string{"0.3.0"} {
		c, err := Parse([]byte(`{"schema_version":"` + version + `","entries":[{"id":"test","ecosystem":"maven","package":"Org.Example:Demo","versions":["1.0"]}]}`))
		if err != nil {
			t.Fatal(err)
		}
		for name, want := range map[string]bool{"Org.Example:Demo": true, "org.example:demo": false} {
			r := model.Record{Ecosystem: "maven", NormalizedName: name, Version: "1.0"}
			if got := len(c.MatchAll(r)) > 0; got != want {
				t.Errorf("%s/%s=%v", version, name, got)
			}
			r.Version = "2.0"
			if len(c.MatchAll(r)) != 0 {
				t.Fatal("wrong version matched")
			}
		}
	}
	for _, version := range []string{"0.2.0", "0.3.0"} {
		if _, err := Parse([]byte(`{"schema_version":"` + version + `","entries":[{"id":"test","ecosystem":"npm","package":"a-b","versions":["*"]}]}`)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOldCatalogExactVersionsRemainSupported(t *testing.T) {
	for _, version := range []string{"0.1.0", "0.2.0"} {
		c, err := Parse([]byte(`{"schema_version":"` + version + `","entries":[{"id":"old","ecosystem":"npm","package":"a-b","versions":["1"]}]}`))
		if err != nil {
			t.Fatal(err)
		}
		if len(c.MatchAll(model.Record{Ecosystem: "npm", NormalizedName: "a-b", Version: "1"})) != 1 {
			t.Fatal("old catalog stopped matching")
		}
	}
}
