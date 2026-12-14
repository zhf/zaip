package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"strconv"
	"unicode/utf8"
)

const (
	maxRequestLine       = 64 << 10
	minBatchOutput       = minOutput + 8 + 64 // longest allowed ID plus framing
	defaultRequestOutput = 2 << 20
)

var (
	batchID    = regexp.MustCompile("^[a-zA-Z0-9_.-]{1,64}$")
	batchLimit = fail(6, "BATCH_LIMIT_EXCEEDED", "Batch request count or line size exceeded.")
)

type batchExit int

type batchRequest struct {
	ID   string   `json:"id"`
	Cmd  string   `json:"cmd"`
	Args []string `json:"args"`
}

func parseRequest(line []byte, number int) (batchRequest, error) {
	var req batchRequest
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	err := dec.Decode(&req)
	if req.ID != "" && !batchID.MatchString(req.ID) {
		req.ID = ""
		err = usageError
	}
	if req.ID == "" {
		req.ID = strconv.Itoa(number)
	}
	if err != nil || !utf8.Valid(line) || dec.Decode(new(any)) != io.EOF {
		return req, usageError
	}
	return req, nil
}

// Execute against this view only. Nested parsing omits credentials and raw
// output flags and accepts only the catalog’s read-only query commands.
func (a *archiveView) request(req batchRequest, budget *int64, limit *int64) (any, error) {
	o := options{fd: -1, nested: true}
	args, err := o.parse(req.Cmd, req.Args)
	if err != nil {
		return nil, err
	}
	if o.MaxOutput == 0 {
		o.MaxOutput = defaultRequestOutput
	}
	if o.MaxOutput < minOutput+8+int64(len(req.ID)) {
		return nil, usageError
	}
	*limit = min(*limit, o.MaxOutput)
	o.MaxOutput = *limit
	o.id = req.ID
	o.batchDecode = budget
	return a.query(req.Cmd, args, o.queryOptions)
}

// Process and emit one line before reading the next. A broken output pipe
// stops further work. The archive and the unlocked age reader stay open.
func (a *archiveView) batch(in io.Reader, out io.Writer, o options) batchExit {
	reader := bufio.NewReaderSize(in, maxRequestLine)
	decode, output := o.MaxDecode, o.MaxOutput
	var status batchExit
	for number := 1; ; number++ {
		line, readErr := reader.ReadSlice('\n')
		if readErr == io.EOF && len(line) == 0 {
			return status
		}
		if readErr != nil && readErr != io.EOF && readErr != bufio.ErrBufferFull {
			return 1
		}
		req, err := parseRequest(line, number)
		limit := output
		if limit < minOutput+8+int64(len(req.ID)) {
			return 6
		}
		terminal := number > o.maxRequests || readErr == bufio.ErrBufferFull
		var data any
		if terminal {
			err = batchLimit
		} else if err == nil {
			data, err = a.request(req, &decode, &limit)
		}
		if err == usageError {
			limit = minOutput + 8 + int64(len(req.ID))
		}
		res, code := response(data, err, req.ID)
		b, code := boundedResponse(res, code, req.ID, limit)
		if len(b) == 0 {
			return 6
		}
		if n, err := out.Write(b); err != nil || n != len(b) {
			return 1
		}
		output -= int64(len(b))
		if terminal {
			return 6
		}
		if code != 0 {
			status = 3
		}
		if readErr == io.EOF {
			return status
		}
	}
}
