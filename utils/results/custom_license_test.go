package results

import (
	"encoding/json"
	"testing"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/jfrog/jfrog-client-go/xray/services"
	xrayUtils "github.com/jfrog/jfrog-client-go/xray/services/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const customLicenseKey = "LicenseRef-jfrog-x11-dec1"

// A custom SPDX reference is not an SPDX license ID: written to an SBOM it must
// be the license name, and it must read back as the same key.
func TestCustomLicenseKeyRoundTripsThroughBinaryNodes(t *testing.T) {
	node := &xrayUtils.BinaryGraphNode{Id: "gav://org.example:lib:1.0", Licenses: []string{"MIT", customLicenseKey, customLicenseKey}}
	component := CreateScaComponentFromBinaryNode(node)
	require.NotNil(t, component.Licenses)
	assert.Equal(t, cyclonedx.Licenses{
		{License: &cyclonedx.License{ID: "MIT"}},
		{License: &cyclonedx.License{Name: customLicenseKey}},
	}, *component.Licenses)

	serialized, err := json.Marshal(component)
	require.NoError(t, err)
	assert.NotContains(t, string(serialized), `"id":"`+customLicenseKey+`"`)
	assert.Contains(t, string(serialized), `"name":"`+customLicenseKey+`"`)

	sbom := cyclonedx.NewBOM()
	sbom.Components = &[]cyclonedx.Component{component}
	readBack := toBinaryNode(sbom, component.BOMRef)
	require.NotNil(t, readBack)
	assert.Equal(t, []string{"MIT", customLicenseKey}, readBack.Licenses)
}

// A BOM written before the fix carries the custom key as an ID; it still reads back.
func TestLegacyCustomLicenseIdStillReadsBack(t *testing.T) {
	sbom := cyclonedx.NewBOM()
	sbom.Components = &[]cyclonedx.Component{{
		BOMRef:   "pkg:maven/org.example/lib@1.0",
		Licenses: &cyclonedx.Licenses{{License: &cyclonedx.License{ID: customLicenseKey}}, {License: &cyclonedx.License{Name: "Some free text"}}},
	}}
	readBack := toBinaryNode(sbom, "pkg:maven/org.example/lib@1.0")
	require.NotNil(t, readBack)
	assert.Equal(t, []string{customLicenseKey}, readBack.Licenses)
}

// A scan response license with both a custom key and a display name keeps the key.
func TestScanResponseCustomLicenseKeepsKey(t *testing.T) {
	destination := cyclonedx.NewBOM()
	parse := ParseScanGraphLicenseToSbom(destination)
	require.NoError(t, parse(services.License{Key: customLicenseKey, Name: "X11 DEC1"}, "gav://org.example:lib:1.0", nil, nil))
	require.NoError(t, parse(services.License{Key: "MIT", Name: "MIT License"}, "gav://org.example:lib:1.0", nil, nil))
	require.NotNil(t, destination.Components)
	require.Len(t, *destination.Components, 1)
	assert.ElementsMatch(t, cyclonedx.Licenses{
		{License: &cyclonedx.License{Name: customLicenseKey}},
		{License: &cyclonedx.License{ID: "MIT"}},
	}, *(*destination.Components)[0].Licenses)
}

// Xray's "Unknown" is not an SPDX license ID: a scan response writes it as the
// license name, so the SBOM passes CycloneDX schema validation.
func TestScanResponseUnknownLicenseIsNotAnId(t *testing.T) {
	destination := cyclonedx.NewBOM()
	parse := ParseScanGraphLicenseToSbom(destination)
	require.NoError(t, parse(services.License{Key: "Unknown", Name: "Unknown"}, "gav://org.example:lib:1.0", nil, nil))
	require.NotNil(t, destination.Components)
	require.Len(t, *destination.Components, 1)
	assert.Equal(t, cyclonedx.Licenses{{License: &cyclonedx.License{Name: "Unknown"}}}, *(*destination.Components)[0].Licenses)

	serialized, err := json.Marshal(destination)
	require.NoError(t, err)
	assert.NotContains(t, string(serialized), `"id":"Unknown"`)
}
