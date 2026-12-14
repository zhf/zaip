package main

import "unicode/utf8"

type contextLine struct {
	text    string
	clipped bool
}

func clipLine(body []byte, left int) contextLine {
	right := min(len(body), left+512)
	for left > 0 && !utf8.RuneStart(body[left]) {
		left--
	}
	for right < len(body) && !utf8.RuneStart(body[right]) {
		right--
	}
	return contextLine{string(body[left:right]), left > 0 || right < len(body)}
}

// One window per member. Each neighbor's preview is shared by all overlapping
// hits. Completed hits are charged to the output budget in encounter order.
type grepWindow struct {
	rows    *queryRows
	history []contextLine
	seen    int
	current contextLine
	pending []result
	limited bool
}

func (w *grepWindow) remember() {
	if len(w.history) != 0 {
		w.history[w.seen%len(w.history)] = w.current
		w.seen++
	}
}

func (w *grepWindow) advance(body []byte) bool {
	w.current = clipLine(body, 0)
	for _, hit := range w.pending {
		hit["after"] = append(hit["after"].([]string), w.current.text)
		if w.current.clipped {
			hit["context_truncated"] = true
		}
	}
	if len(w.pending) > 0 && len(w.pending[0]["after"].([]string)) == len(w.history) {
		if !w.rows.add(w.pending[0]) {
			return false
		}
		w.pending = w.pending[1:]
	}
	return true
}

func (w *grepWindow) match(hit result) bool {
	n := len(w.history)
	if n == 0 {
		return w.rows.add(hit)
	}
	before := make([]string, 0, min(w.seen, n))
	clipped := false
	for i := max(0, w.seen-n); i < w.seen; i++ {
		line := w.history[i%n]
		before = append(before, line.text)
		clipped = clipped || line.clipped
	}
	hit["before"], hit["after"] = before, make([]string, 0, n)
	hit["context_truncated"] = clipped
	w.pending = append(w.pending, hit)
	return true
}

func (w *grepWindow) finish(reason string) string {
	for _, hit := range w.pending {
		if reason != "" {
			hit["context_truncated"] = true
		}
		if !w.rows.add(hit) {
			return "output_limit"
		}
	}
	if w.limited {
		return "result_limit"
	}
	return reason
}
