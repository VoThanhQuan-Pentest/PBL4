package main

import (
	"errors"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"sync"

	"github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
)

var observerOnce sync.Once
var observer coraza.WAF
var observerError error

func crsObserver() (coraza.WAF, error) {
	observerOnce.Do(func() {
		observer, observerError = coraza.NewWAF(coraza.NewWAFConfig().
			WithRootFS(coreruleset.FS).
			WithDirectives("Include @coraza.conf-recommended\n" +
				"Include @crs-setup.conf.example\n" +
				"Include @owasp_crs/*.conf\n" +
				"SecRuleEngine DetectionOnly\n" +
				"SecAuditEngine Off\n").
			WithErrorCallback(func(types.MatchedRule) {}))
	})
	return observer, observerError
}

type crsSummary struct {
	RuleIDs  []int    `json:"rule_ids"`
	Families []string `json:"families"`
	Score    int      `json:"anomaly_score"`
	Complete bool     `json:"complete"`
	Engine   string   `json:"engine"`
}

func observeCRS(waf coraza.WAF, request *http.Request, ip netip.Addr, body []byte) (*crsSummary, error) {
	if waf == nil {
		return nil, errors.New("CRS observer unavailable")
	}
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection(ip.String(), 0, "", 0)
	tx.ProcessURI(request.URL.RequestURI(), request.Method, request.Proto)
	for name, values := range request.Header {
		for _, value := range values {
			tx.AddRequestHeader(name, value)
		}
	}
	tx.AddRequestHeader("Host", request.Host)
	tx.SetServerName(request.Host)
	tx.ProcessRequestHeaders()
	if len(body) > 0 {
		if _, _, err := tx.WriteRequestBody(body); err != nil {
			return nil, err
		}
	}
	if _, err := tx.ProcessRequestBody(); err != nil {
		return nil, err
	}
	summary := &crsSummary{Complete: true, Engine: "coraza-3.8.1/crs-4.25.0", RuleIDs: []int{}, Families: []string{}}
	seen := map[int]bool{}
	families := map[string]bool{}
	for _, item := range tx.MatchedRules() {
		id := item.Rule().ID()
		family := ""
		switch {
		case id >= 942100 && id < 943000:
			family = "SQLI"
		case id >= 941100 && id < 942000:
			family = "XSS"
		case id >= 930100 && id < 931000:
			family = "TRAVERSAL"
		}
		if family == "" || seen[id] {
			continue
		}
		seen[id] = true
		families[family] = true
		if len(summary.RuleIDs) < 16 {
			summary.RuleIDs = append(summary.RuleIDs, id)
		} else {
			summary.Complete = false
		}
	}
	if state, ok := tx.(plugintypes.TransactionState); ok {
		values := state.Variables().TX().Get("inbound_anomaly_score_pl1")
		if len(values) == 1 {
			score, err := strconv.Atoi(values[0])
			if err == nil && score >= 0 && score <= 100000 {
				summary.Score = score
			} else {
				summary.Complete = false
			}
		} else {
			summary.Complete = false
		}
		for _, value := range []string{state.Variables().RequestBodyError().Get(), state.Variables().RequestBodyProcessorError().Get(), state.Variables().InboundDataError().Get(), state.Variables().UrlencodedError().Get(), state.Variables().MultipartStrictError().Get()} {
			if value != "" && value != "0" {
				summary.Complete = false
			}
		}
	} else {
		summary.Complete = false
	}
	for family := range families {
		summary.Families = append(summary.Families, family)
	}
	sort.Ints(summary.RuleIDs)
	sort.Strings(summary.Families)
	return summary, nil
}
