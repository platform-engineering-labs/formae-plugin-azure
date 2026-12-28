// © 2025 Platform Engineering Labs Inc.
//
// SPDX-License-Identifier: FSL-1.1-ALv2

package prov

import (
	"bytes"
	"encoding/json"
	"strings"
)

// ARM IDs are case-insensitive, and Azure services do not reliably echo one back
// as it was sent: Microsoft.Insights lowercases a diagnostic setting's whole
// target, others rewrite only "resourceGroups" or the provider namespace. formae
// compares strings exactly, so the echo reads as drift, and on a createOnly field
// it plans a replacement on every apply.
//
// preserveARMIDCase reports the caller's own spelling of an ARM ID wherever Azure
// returned the same ID in a different case. An ID that differs in anything but
// case is a real change and is left alone.
//
// known is the caller's model: the request's properties on a write,
// ReadRequest.PriorProperties on a read. IDs are matched per property path, with
// array positions ignored because Azure may reorder collections. Anything that
// cannot be parsed is returned untouched: this only ever tidies a result.
func preserveARMIDCase(known, actual json.RawMessage) json.RawMessage {
	if len(known) == 0 || len(actual) == 0 {
		return actual
	}
	knownDoc, err := decodeJSON(known)
	if err != nil {
		return actual
	}
	spellings := map[string][]string{}
	collectARMIDs("", knownDoc, spellings)
	if len(spellings) == 0 {
		return actual
	}

	actualDoc, err := decodeJSON(actual)
	if err != nil {
		return actual
	}
	restored, changed := restoreARMIDs("", actualDoc, spellings)
	if !changed {
		return actual
	}
	out, err := json.Marshal(restored)
	if err != nil {
		return actual
	}
	return out
}

// decodeJSON keeps numbers as written, so re-encoding cannot lose precision.
func decodeJSON(raw json.RawMessage) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	err := dec.Decode(&v)
	return v, err
}

func isARMID(s string) bool {
	lower := strings.ToLower(s)
	return strings.HasPrefix(lower, "/subscriptions/") || strings.HasPrefix(lower, "/providers/")
}

// collectARMIDs records every ARM ID in v under its property path.
func collectARMIDs(path string, v any, into map[string][]string) {
	switch val := v.(type) {
	case map[string]any:
		// Some reads carry the stored model with its references still enveloped:
		// {"$ref": "formae://...", "$value": "<id>"}.
		if resolved, ok := val["$value"]; ok {
			collectARMIDs(path, resolved, into)
			return
		}
		for key, child := range val {
			collectARMIDs(path+"/"+key, child, into)
		}
	case []any:
		for _, child := range val {
			collectARMIDs(path+"/*", child, into)
		}
	case string:
		if isARMID(val) {
			into[path] = append(into[path], val)
		}
	}
}

// restoreARMIDs rewrites v in place and reports whether anything changed.
func restoreARMIDs(path string, v any, spellings map[string][]string) (any, bool) {
	changed := false
	switch val := v.(type) {
	case map[string]any:
		for key, child := range val {
			restored, childChanged := restoreARMIDs(path+"/"+key, child, spellings)
			if childChanged {
				val[key] = restored
				changed = true
			}
		}
	case []any:
		for i, child := range val {
			restored, childChanged := restoreARMIDs(path+"/*", child, spellings)
			if childChanged {
				val[i] = restored
				changed = true
			}
		}
	case string:
		match := ""
		for _, spelling := range spellings[path] {
			if spelling == val {
				return val, false
			}
			if match == "" && strings.EqualFold(spelling, val) {
				match = spelling
			}
		}
		if match != "" {
			return match, true
		}
	}
	return v, changed
}
