package ociimage

import (
	"context"
	"errors"
	"io"
)

type archiveGraphStage func([]LayerInput) (LayerGraphReport, error)

// StagedArchiveGraph reports both source archive identity and inert output.
// No intermediate OCI layout, content store admission or execution occurs.
type StagedArchiveGraph struct {
	Archive DockerArchiveReport `json:"archive"`
	Stage   StagedGraph         `json:"stage"`
}

// StageOCIArchiveGraphDisk accepts the explicit graph profile, including its
// restricted links and whiteouts. Existing strict archive APIs are unchanged.
func StageOCIArchiveGraphDisk(ctx context.Context, input io.ReaderAt, archivePin string, size int64, indexPin, manifestPin, arch, parent string) (StagedArchiveGraph, error) {
	var stage StagedGraph
	_, archive, err := verifyOCIArchiveGraph(ctx, input, archivePin, size, indexPin, manifestPin, arch, nil, true, func(layers []LayerInput) (LayerGraphReport, error) {
		var err error
		stage, err = StageLayerGraphDisk(ctx, layers, parent)
		return stage.Graph, err
	})
	if err != nil {
		return StagedArchiveGraph{}, err
	}
	return checkedArchiveStage(archive, stage)
}

// StageDockerArchiveGraphDisk handles the restricted single-image legacy
// Docker-save shape. Both the outer archive and config must be pinned.
func StageDockerArchiveGraphDisk(ctx context.Context, input io.ReaderAt, archivePin string, size int64, configPin, parent string) (StagedArchiveGraph, error) {
	if input == nil || size <= 0 || size > maxTotalBytes {
		return StagedArchiveGraph{}, errors.New("bounded Docker archive source required")
	}
	var stage StagedGraph
	_, archive, err := verifyDockerSaveArchiveGraph(ctx, io.NewSectionReader(input, 0, size+1), archivePin, size, configPin, map[string]int64{}, input, func(layers []LayerInput) (LayerGraphReport, error) {
		var err error
		stage, err = StageLayerGraphDisk(ctx, layers, parent)
		return stage.Graph, err
	})
	if err != nil {
		return StagedArchiveGraph{}, err
	}
	return checkedArchiveStage(archive, stage)
}

func checkedArchiveStage(archive DockerArchiveReport, stage StagedGraph) (StagedArchiveGraph, error) {
	if !archive.DiffIDsVerified || !stage.FinalTreeVerified || !stage.DiskBacked ||
		archive.ExecutionAuthorized || stage.ExecutionAuthorized {
		return StagedArchiveGraph{}, errors.New("archive stage verification incomplete")
	}
	return StagedArchiveGraph{Archive: archive, Stage: stage}, nil
}
