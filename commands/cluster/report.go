package cluster

import (
	"encoding/json"
	"io"
)

// ReportSchemaVersion is the schemaVersion of the JSON summary printed on stdout.
const ReportSchemaVersion = 1

// Upload status values of the JSON summary.
const (
	UploadStatusUploaded = "uploaded"
	UploadStatusFailed   = "failed"
	UploadStatusSkipped  = "skipped"
	noReason             = "-"
)

type Report struct {
	SchemaVersion int             `json:"schemaVersion"`
	Complete      bool            `json:"complete"`
	OutputDir     string          `json:"outputDir"`
	Clusters      []ClusterReport `json:"clusters"`
}

type ClusterReport struct {
	Cluster string     `json:"cluster"`
	Context string     `json:"context"`
	Scan    ScanReport `json:"scan"`
	Upload  UploadInfo `json:"upload"`
}

type ScanReport struct {
	Status      string   `json:"status"`
	ReasonCode  string   `json:"reasonCode"`
	Partial     bool     `json:"partial"`
	NotMeasured []string `json:"notMeasured"`
}

type UploadInfo struct {
	Status     string `json:"status"`
	ReasonCode string `json:"reasonCode"`
	Repository string `json:"repository,omitempty"`
	Path       string `json:"path,omitempty"`
	Link       string `json:"link,omitempty"`
}

func writeReport(w io.Writer, report *Report) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	_, err = w.Write(append(data, '\n'))
	return err
}
