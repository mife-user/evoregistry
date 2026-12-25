package store

import (
	"encoding/json"

	"github.com/evoregistry/evoregistry/pkg/api/v1"
)

func cloneSlice[T any](in []T) []T {
	if in == nil {
		return nil
	}
	cp := make([]T, len(in))
	copy(cp, in)
	return cp
}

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
	case json.RawMessage:
		if tv == nil {
			return json.RawMessage(nil)
		}
		return json.RawMessage(cloneSlice([]byte(tv)))
	case []byte:
		return cloneSlice(tv)
	case []string:
		return cloneSlice(tv)
	case []int:
		return cloneSlice(tv)
	case []int32:
		return cloneSlice(tv)
	case []int64:
		return cloneSlice(tv)
	case []uint64:
		return cloneSlice(tv)
	case []float32:
		return cloneSlice(tv)
	case []float64:
		return cloneSlice(tv)
	case []bool:
		return cloneSlice(tv)
	case [][]string:
		if tv == nil {
			return nil
		}
		cp := make([][]string, len(tv))
		for i, s := range tv {
			cp[i] = cloneSlice(s)
		}
		return cp
	case [][]byte:
		if tv == nil {
			return nil
		}
		cp := make([][]byte, len(tv))
		for i, b := range tv {
			cp[i] = cloneSlice(b)
		}
		return cp
	case [][]any:
		if tv == nil {
			return nil
		}
		cp := make([][]any, len(tv))
		for i, s := range tv {
			cp[i] = cloneAnySlice(s)
		}
		return cp
	case []map[string]any:
		if tv == nil {
			return nil
		}
		cp := make([]map[string]any, len(tv))
		for i, m := range tv {
			cp[i] = cloneAnyMap(m)
		}
		return cp
	case []map[string]string:
		if tv == nil {
			return nil
		}
		cp := make([]map[string]string, len(tv))
		for i, m := range tv {
			cp[i] = cloneMap(m)
		}
		return cp
	case []map[string][]string:
		if tv == nil {
			return nil
		}
		cp := make([]map[string][]string, len(tv))
		for i, m := range tv {
			if m == nil {
				continue
			}
			sub := make(map[string][]string, len(m))
			for k, vals := range m {
				sub[k] = cloneSlice(vals)
			}
			cp[i] = sub
		}
		return cp
	case map[string]string:
		return cloneMap(tv)
	case map[string]int:
		return cloneMap(tv)
	case map[string]int64:
		return cloneMap(tv)
	case map[string]float64:
		return cloneMap(tv)
	case map[string]bool:
		return cloneMap(tv)
	case map[string][]string:
		if tv == nil {
			return nil
		}
		cp := make(map[string][]string, len(tv))
		for k, vals := range tv {
			cp[k] = cloneSlice(vals)
		}
		return cp
	case map[string][]any:
		if tv == nil {
			return nil
		}
		cp := make(map[string][]any, len(tv))
		for k, vals := range tv {
			cp[k] = cloneAnySlice(vals)
		}
		return cp
	case map[string]map[string]any:
		if tv == nil {
			return nil
		}
		cp := make(map[string]map[string]any, len(tv))
		for k, sub := range tv {
			cp[k] = cloneAnyMap(sub)
		}
		return cp
	case map[string]map[string]string:
		if tv == nil {
			return nil
		}
		cp := make(map[string]map[string]string, len(tv))
		for k, sub := range tv {
			cp[k] = cloneMap(sub)
		}
		return cp
	default:
		return tv
	}
}

func cloneMap[K comparable, V any](in map[K]V) map[K]V {
	if in == nil {
		return nil
	}
	cp := make(map[K]V, len(in))
	for k, v := range in {
		cp[k] = v
	}
	return cp
}

func cloneArtifactRecord(rec ArtifactRecord) ArtifactRecord {
	cp := rec
	cp.Artifact.SecurityManifest.EgressAllowlist = cloneSlice(rec.Artifact.SecurityManifest.EgressAllowlist)
	cp.Artifact.SecurityManifest.FSAllowlist = cloneSlice(rec.Artifact.SecurityManifest.FSAllowlist)
	cp.Artifact.SecurityManifest.ForbiddenSyscalls = cloneSlice(rec.Artifact.SecurityManifest.ForbiddenSyscalls)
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
	cp.CandidateHashes = cloneSlice(run.CandidateHashes)
	cp.ProcessedEventIDs = cloneSlice(run.ProcessedEventIDs)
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
			nc.DependsOn = cloneSlice(n.DependsOn)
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
			cp.ResponseHeaders[k] = cloneSlice(vals)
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
