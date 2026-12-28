// © 2025 Platform Engineering Labs Inc.
//
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build unit

package prov

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/platform-engineering-labs/formae/pkg/plugin/resource"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

const (
	caseSiteID = "/subscriptions/sub-1/resourceGroups/rg-1/providers/Microsoft.Web/sites/App-1"
	caseLawID  = "/subscriptions/sub-1/resourceGroups/rg-1/providers/Microsoft.OperationalInsights/workspaces/law-1"
)

func TestPreserveARMIDCase(t *testing.T) {
	lowerSite, lowerLaw := strings.ToLower(caseSiteID), strings.ToLower(caseLawID)

	tests := []struct{ name, known, actual, want string }{
		{"restores the declared spelling",
			`{"t":"` + caseSiteID + `"}`, `{"t":"` + lowerSite + `"}`, `{"t":"` + caseSiteID + `"}`},
		{"keeps a genuinely different id",
			`{"t":"` + caseSiteID + `"}`, `{"t":"` + lowerSite + `-2"}`, `{"t":"` + lowerSite + `-2"}`},
		{"leaves strings that are not ARM ids",
			`{"n":"Standard"}`, `{"n":"standard"}`, `{"n":"standard"}`},
		{"does not borrow a spelling from another property",
			`{"a":"` + caseSiteID + `"}`, `{"b":"` + lowerSite + `"}`, `{"b":"` + lowerSite + `"}`},
		{"matches reordered collections",
			`{"l":[{"id":"` + caseSiteID + `"},{"id":"` + caseLawID + `"}]}`,
			`{"l":[{"id":"` + lowerLaw + `"},{"id":"` + lowerSite + `"}]}`,
			`{"l":[{"id":"` + caseLawID + `"},{"id":"` + caseSiteID + `"}]}`},
		{"reads through a reference envelope",
			`{"t":{"$ref":"formae://x#/id","$value":"` + caseSiteID + `"}}`, `{"t":"` + lowerSite + `"}`, `{"t":"` + caseSiteID + `"}`},
		{"keeps large numbers exact",
			`{"t":"` + caseSiteID + `"}`, `{"t":"` + lowerSite + `","n":9007199254740993}`, `{"t":"` + caseSiteID + `","n":9007199254740993}`},
		{"no known model", ``, `{"t":"` + lowerSite + `"}`, `{"t":"` + lowerSite + `"}`},
		{"no result", `{"t":"` + caseSiteID + `"}`, ``, ``},
		{"malformed known model", `{`, `{"t":"` + lowerSite + `"}`, `{"t":"` + lowerSite + `"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := string(preserveARMIDCase(json.RawMessage(tt.known), json.RawMessage(tt.actual)))
			if tt.name == "keeps large numbers exact" {
				require.Contains(t, got, "9007199254740993")
			}
			if tt.want == "" {
				require.Empty(t, got)
				return
			}
			require.JSONEq(t, tt.want, got)
		})
	}
}

func TestWrapPreservesARMIDCase(t *testing.T) {
	ctx := context.Background()
	declared := json.RawMessage(`{"targetResourceId":"` + caseSiteID + `"}`)
	echoed := json.RawMessage(strings.ToLower(caseSiteID))
	echoed = json.RawMessage(`{"targetResourceId":"` + string(echoed) + `"}`)
	progress := func() *resource.ProgressResult {
		return &resource.ProgressResult{OperationStatus: resource.OperationStatusSuccess, ResourceProperties: echoed}
	}

	t.Run("create", func(t *testing.T) {
		inner := &mockProvisioner{}
		inner.On("Create", mock.Anything, mock.Anything).Return(&resource.CreateResult{ProgressResult: progress()}, nil).Once()
		got, err := Wrap(inner).Create(ctx, &resource.CreateRequest{Properties: declared})
		require.NoError(t, err)
		require.JSONEq(t, string(declared), string(got.ProgressResult.ResourceProperties))
	})

	t.Run("read", func(t *testing.T) {
		inner := &mockProvisioner{}
		inner.On("Read", mock.Anything, mock.Anything).Return(&resource.ReadResult{Properties: string(echoed)}, nil).Once()
		got, err := Wrap(inner).Read(ctx, &resource.ReadRequest{PriorProperties: declared})
		require.NoError(t, err)
		require.JSONEq(t, string(declared), got.Properties)
	})

	t.Run("update", func(t *testing.T) {
		inner := &mockProvisioner{}
		inner.On("Update", mock.Anything, mock.Anything).Return(&resource.UpdateResult{ProgressResult: progress()}, nil).Once()
		got, err := Wrap(inner).Update(ctx, &resource.UpdateRequest{DesiredProperties: declared})
		require.NoError(t, err)
		require.JSONEq(t, string(declared), string(got.ProgressResult.ResourceProperties))
	})
}
