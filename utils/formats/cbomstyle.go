package formats

import (
	"strconv"

	"github.com/gookit/color"
	"github.com/jfrog/jfrog-cli-security/utils/formats/cbomutils"
)

// Styles of the CBOM table cells. A cell is colored only when it carries a verdict; the emojis are the ones of the severities.
var (
	styleGood = color.New(color.Green)
	styleWarn = color.New(color.Yellow)
	styleBad  = color.New(color.Red)
	styleDim  = color.New(color.Gray)
)

type cellStyle struct {
	emoji string
	style color.Style
}

var (
	// postureStyles and riskStyles prefix the verdict with the emoji of the matching severity (weak and quantum-vulnerable are
	// "high", deprecated and hybrid "medium", unknown "unknown", acceptable and quantum-safe "no issues").
	postureStyles = map[string]cellStyle{
		cbomutils.PostureQuantumVulnerable: {"🔥", styleBad},
		cbomutils.PostureUnknown:           {"😐", styleWarn},
		cbomutils.PostureHybrid:            {"🎃", styleWarn},
		cbomutils.PostureQuantumSafe:       {"✅", styleGood},
	}
	riskStyles = map[string]cellStyle{
		cbomutils.RiskWeak:       {"🔥", styleBad},
		cbomutils.RiskDeprecated: {"🎃", styleWarn},
		cbomutils.RiskUnknown:    {"😐", styleWarn},
		cbomutils.RiskAcceptable: {"✅", styleGood},
	}
	scanStyles = map[string]color.Style{
		"ok": styleGood, "ok (partial)": styleWarn, "empty": styleDim, "unreachable": styleBad, "failed": styleBad,
	}
	uploadStyles = map[string]color.Style{"uploaded": styleGood, "failed": styleBad, "skipped": styleDim}
)

// render colors a non-empty text; color.Style renders it plain when the terminal has no color support.
func render(style color.Style, text string) string {
	if text == "" {
		return text
	}
	return style.Render(text)
}

// renderVerdict is "<emoji><verdict> (<count>)", colored; a verdict without a style (none, -) is returned as is.
func renderVerdict(styles map[string]cellStyle, verdict string, count int) string {
	if s, ok := styles[verdict]; ok {
		return s.style.Render(s.emoji + verdict + " (" + strconv.Itoa(count) + ")")
	}
	return verdict
}

func renderFrom(styles map[string]color.Style, text string) string {
	if style, ok := styles[text]; ok {
		return style.Render(text)
	}
	return text
}

// renderCount colors a count cell when it is above zero.
func renderCount(style color.Style, count int) string {
	if count > 0 {
		return style.Render(strconv.Itoa(count))
	}
	return strconv.Itoa(count)
}
