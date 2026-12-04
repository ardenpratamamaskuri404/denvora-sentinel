// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/rules"
)

var inlineIgnoreRe = regexp.MustCompile(`(?i)(?:#|//)\s*dvs:ignore\s+([A-Za-z0-9_-]+)\s+reason="([^"]+)"`)

// ParseInlineIgnore extracts an inline suppression directive and required reason.
func ParseInlineIgnore(line string) (ruleID, reason string) {
	m := inlineIgnoreRe.FindStringSubmatch(line)
	if len(m) != 3 {
		return "", ""
	}
	return strings.TrimSpace(m[1]), strings.TrimSpace(m[2])
}

// FilterEnabledRules filters rules by default enablement and config.Rules.Disabled.
func FilterEnabledRules(all []rules.Rule, disabledIDs []string) []rules.Rule {
	disabled := make(map[string]struct{}, len(disabledIDs))
	for _, id := range disabledIDs {
		disabled[strings.ToUpper(strings.TrimSpace(id))] = struct{}{}
	}
	active := make([]rules.Rule, 0, len(all))
	for _, r := range all {
		if !r.EnabledByDefault {
			continue
		}
		if _, off := disabled[strings.ToUpper(r.ID)]; off {
			continue
		}
		active = append(active, r)
	}
	return active
}

// MatchRuleAllowlist checks whether ruleID is allowlisted for relPath.
func MatchRuleAllowlist(ruleID, relPath string, list []config.AllowlistRule) (string, bool) {
	for _, item := range list {
		if !strings.EqualFold(strings.TrimSpace(item.RuleID), ruleID) {
			continue
		}
		pat := filepath.ToSlash(strings.TrimSpace(item.Path))
		if pat == "" {
			return item.Reason, true
		}
		if pat == relPath || strings.HasPrefix(relPath, strings.TrimSuffix(pat, "/**")+"/") {
			return item.Reason, true
		}
		if ok, _ := path.Match(pat, relPath); ok {
			return item.Reason, true
		}
	}
	return "", false
}

// MatchesFileType reports whether relPath matches any rule file_types pattern
// (supports "*", exact basenames like "Dockerfile", extensions like ".yaml", and globs like ".env.*").
func MatchesFileType(relPath string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	base := path.Base(relPath)
	ext := path.Ext(relPath)
	for _, ft := range allowed {
		if ft == "*" || ft == base || ft == ext {
			return true
		}
		if strings.ContainsAny(ft, "*?[") {
			if ok, _ := path.Match(ft, base); ok {
				return true
			}
		}
	}
	return false
}

// SortFindings orders findings deterministically by path, line, and rule ID.
func SortFindings(list []findings.Finding) {
	sort.Slice(list, func(i, j int) bool {
		if list[i].Path != list[j].Path {
			return list[i].Path < list[j].Path
		}
		if list[i].Line != list[j].Line {
			return list[i].Line < list[j].Line
		}
		return list[i].RuleID < list[j].RuleID
	})
}
