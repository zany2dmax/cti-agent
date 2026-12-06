package triage

import "github.com/zany2dmax/cti-agent/internal/modelcall"

// The model call moved to internal/modelcall when the personal mail rollup
// needed it too. These keep triage's names.
type (
	ModelCall = modelcall.ModelCall
	Usage     = modelcall.Usage
)
