package main

import (
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestCRSSummaryUsesActualScoreWithoutPayload(t *testing.T) {
	waf, err := crsObserver()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ name, path, body, content, family string }{
		{"sql", "http://app.test/api/demo/validation-probe?q=1%27%20UNION%20SELECT%20password%20FROM%20users--", "", "", "SQLI"},
		{"xss", "http://app.test/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "", "", "XSS"},
		{"traversal", "http://app.test/api/products?q=..%2F..%2Fetc%2Fpasswd", "", "", "TRAVERSAL"},
		{"json", "http://app.test/api/products", `{"q":"<script>alert(1)</script>"}`, "application/json", "XSS"},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", test.path, strings.NewReader(test.body))
			if test.content != "" {
				r.Header.Set("Content-Type", test.content)
			}
			result, err := observeCRS(waf, r, netip.MustParseAddr("8.8.8.8"), []byte(test.body))
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, f := range result.Families {
				if f == test.family {
					found = true
				}
			}
			if !found || !result.Complete || result.Score < 5 {
				t.Fatalf("unexpected result: %+v", result)
			}
			seen := map[int]bool{}
			for _, id := range result.RuleIDs {
				if seen[id] || id >= 949000 {
					t.Fatal("duplicate/evaluator ID")
				}
				seen[id] = true
			}
			raw, _ := json.Marshal(result)
			if strings.Contains(string(raw), "password FROM") || strings.Contains(string(raw), "<script>") {
				t.Fatal("payload leak")
			}
		})
	}
	benign := httptest.NewRequest("GET", "http://app.test/api/products?q=O%27Reilly", nil)
	result, err := observeCRS(waf, benign, netip.MustParseAddr("8.8.8.8"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.Score >= 5 {
		t.Fatalf("apostrophe alone scored as attack: %+v", result)
	}
}
