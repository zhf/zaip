package main

import (
	"encoding/json"
	"io"
	"maps"
)

// Smaller values cannot reliably carry a versioned error. The minimum is
// checked during flag parsing, before opening the archive.
const minOutput = 128

var outputLimit = fail(6, "OUTPUT_LIMIT_EXCEEDED", "Response exceeds limit.")

// Use the same framing for preflight and final encoding. Batch IDs belong
// to the envelope, so they count toward both output budgets.
func response(data any, err error, id string) (result, int) {
	res := result{"schema": "zaip.v1", "ok": err == nil, "complete": err == nil}
	if id != "" {
		res["id"] = id
	}
	if err != nil {
		e := classify(err)
		res["error"] = result{"code": e.code, "message": e.msg}
		return res, e.status
	}
	status := 0
	if m, ok := data.(result); ok {
		if done, ok := m["complete"].(bool); ok {
			m = maps.Clone(m)
			delete(m, "complete")
			data = m
			res["complete"] = done
			if !done {
				status = 3
			}
		}
	}
	res["data"] = data
	return res, status
}

func encodedSize(data result, id string) int64 {
	res, _ := response(data, nil, id)
	b, err := json.Marshal(res)
	if err != nil {
		return 1<<63 - 1
	}
	return int64(len(b)) + 1
}

func writeResponse(w io.Writer, data any, err error, id string, compact bool, limit int64) int {
	res, status := response(data, err, id)
	if !compact || limit < minOutput {
		enc := json.NewEncoder(w)
		if !compact {
			enc.SetIndent("", "  ")
		}
		if enc.Encode(res) != nil {
			return 1
		}
		return status
	}
	b, status := boundedResponse(res, status, id, limit)
	if _, err := w.Write(b); err != nil {
		return 1
	}
	return status
}

func boundedResponse(res result, status int, id string, limit int64) ([]byte, int) {
	// A last check also covers fixed-size results, errors and future fields.
	b, marshalErr := json.Marshal(res)
	if marshalErr != nil || int64(len(b))+1 > limit {
		if res["error"] == nil {
			res, status = response(nil, outputLimit, id)
		}
		res["error"].(result)["message"] = "See error code."
		b, _ = json.Marshal(res)
		if int64(len(b))+1 > limit {
			return nil, 6
		}
	}
	return append(b, '\n'), status
}

func (q queryOptions) metadata(m result) result {
	m["encrypted"] = q.archive != nil && q.archive.encrypted
	m["scope"] = "accessed_data"
	if q.Plan {
		m["scope"] = "metadata"
	}
	return m
}

// Count each encoded row once. The envelope can grow at the end of a scan
// (e.g. a stop reason or a longer decoded byte count), so retain row costs
// to drop whole trailing rows without repeatedly encoding the whole result.
type queryRows struct {
	page               *listingPage
	items              []result
	sizes              []int64
	bytes, base, limit int64
}

func (r *queryRows) add(row result) bool {
	if r.limit > 0 {
		b, err := json.Marshal(row)
		n := int64(len(b))
		if len(r.items) > 0 {
			n++ // comma
		}
		if err != nil || n > r.limit-r.base-r.bytes {
			return false
		}
		r.bytes += n
		r.sizes = append(r.sizes, n)
	}
	r.items = append(r.items, row)
	return true
}

func (r *queryRows) finish(m result, field, reason, id string) (result, error) {
	for {
		m["complete"] = reason == ""
		if reason != "" {
			m["stop_reason"] = reason
		}
		if r.page != nil && (reason == "result_limit" || reason == "output_limit") {
			if len(r.items) > 0 {
				m["next_cursor"] = r.page.cursor(len(r.items))
			} else {
				delete(m, "next_cursor")
			}
		}
		if r.limit == 0 || encodedSize(m, id) <= r.limit-r.bytes {
			m[field] = r.items
			return m, nil
		}
		last := len(r.items) - 1
		if last < 0 {
			return nil, outputLimit
		}
		r.bytes -= r.sizes[last]
		r.sizes = r.sizes[:last]
		r.items = r.items[:last]
		reason = "output_limit"
	}
}
