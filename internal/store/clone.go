package store

import (
	"github.com/evoregistry/evoregistry/pkg/api/v1"
)

func cloneAnyMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	cp := make(map[string]any, len(m))
	for k, v := range m {
		cp[k] = cloneAnyValue(v)
	}
	return cp
}

func cloneAnySlice(sl []any) []any {
	if sl == nil {
		return nil
	}
	cp := make([]any, len(sl))
	for i, v := range sl {
		cp[i] = cloneAnyValue(v)
	}
	return cp
}

func cloneAnyValue(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		return cloneAnyMap(tv)
	case []any:
		return cloneAnySlice(tv)
	case []string:
		return append([]string(nil), tv...)
	case []int:
		return append([]int(nil), tv...)
	case []float64:
		return append([]float64(nil), tv...)
	case map[string]string:
		cp := make(map[string]string, len(tv))
		for k, val := range tv {
			cp[k] = val
		}
		return cp
	default:
		return tv
	}
}

func cloneArtifactRecord(rec ArtifactRecord) ArtifactRecord {
	cp := rec
	if rec.Artifact.SecurityManifest.EgressAllowlist != nil {
		cp.Artifact.SecurityManifest.EgressAllowlist = append([]string(nil), rec.Artifact.SecurityManifest.EgressAllowlist...)
	}
	if rec.Artifact.SecurityManifest.ForbiddenSyscalls != nil {
		cp.Artifact.SecurityManifest.ForbiddenSyscalls = append([]string(nil), rec.Artifact.SecurityManifest.ForbiddenSyscalls...)
	}
	if rec.Artifact.Contract.InputSchema != nil {
		cp.Artifact.Contract.InputSchema = cloneAnyMap(rec.Artifact.Contract.InputSchema)
	}
	if rec.Artifact.Contract.OutputSchema != nil {
		cp.Artifact.Contract.OutputSchema = cloneAnyMap(rec.Artifact.Contract.OutputSchema)
	}
	return cp
}

func cloneAttestation(att v1.Attestation) v1.Attestation {
	cp := att
	if att.Details != nil {
		cp.Details = cloneAnyMap(att.Details)
	}
	return cp
}

func cloneSnapshot(snap v1.ForensicSnapshot) v1.ForensicSnapshot {
	cp := snap
	if snap.InputPayload != nil {
		cp.InputPayload = cloneAnyMap(snap.InputPayload)
	}
	if snap.HTTPExchange != nil {
		ex := *snap.HTTPExchange
		if snap.HTTPExchange.RequestHeaders != nil {
			hdr := make(map[string]string, len(snap.HTTPExchange.RequestHeaders))
			for k, v := range snap.HTTPExchange.RequestHeaders {
				hdr[k] = v
			}
			ex.RequestHeaders = hdr
		}
		cp.HTTPExchange = &ex
	}
	return cp
}

func cloneEvolutionRun(run v1.EvolutionRun) v1.EvolutionRun {
	cp := run
	if run.CandidateHashes != nil {
		cp.CandidateHashes = append([]string(nil), run.CandidateHashes...)
	}
	if run.ProcessedEventIDs != nil {
		cp.ProcessedEventIDs = append([]string(nil), run.ProcessedEventIDs...)
	}
	return cp
}

func cloneSkillSpec(sk v1.SkillSpec) v1.SkillSpec {
	cp := sk
	if sk.OutputMapping != nil {
		cp.OutputMapping = make(map[string]string, len(sk.OutputMapping))
		for k, v := range sk.OutputMapping {
			cp.OutputMapping[k] = v
		}
	}
	if sk.Nodes != nil {
		cp.Nodes = make([]v1.SkillNode, len(sk.Nodes))
		for i, n := range sk.Nodes {
			nc := n
			if n.DependsOn != nil {
				nc.DependsOn = append([]string(nil), n.DependsOn...)
			}
			if n.InputMapping != nil {
				nc.InputMapping = make(map[string]string, len(n.InputMapping))
				for k, v := range n.InputMapping {
					nc.InputMapping[k] = v
				}
			}
			if n.FallbackOutput != nil {
				nc.FallbackOutput = cloneAnyMap(n.FallbackOutput)
			}
			cp.Nodes[i] = nc
		}
	}
	return cp
}

func cloneOutboxRecord(rec OutboxRecord) OutboxRecord {
	cp := rec
	if rec.Event.Data != nil {
		cp.Event.Data = cloneAnyMap(rec.Event.Data)
	}
	if rec.NextAttemptAt != nil {
		t := *rec.NextAttemptAt
		cp.NextAttemptAt = &t
	}
	if rec.DispatchedAt != nil {
		t := *rec.DispatchedAt
		cp.DispatchedAt = &t
	}
	return cp
}

func cloneVCRCassette(c v1.VCRCassette) v1.VCRCassette {
	cp := c
	if c.RequestHeaders != nil {
		cp.RequestHeaders = make(map[string]string, len(c.RequestHeaders))
		for k, v := range c.RequestHeaders {
			cp.RequestHeaders[k] = v
		}
	}
	if c.ResponseHeaders != nil {
		cp.ResponseHeaders = make(map[string][]string, len(c.ResponseHeaders))
		for k, vals := range c.ResponseHeaders {
			cp.ResponseHeaders[k] = append([]string(nil), vals...)
		}
	}
	return cp
}

func cloneApprovalRequest(req v1.ApprovalRequest) v1.ApprovalRequest {
	cp := req
	if req.ReviewedAt != nil {
		t := *req.ReviewedAt
		cp.ReviewedAt = &t
	}
	return cp
}
