GO ?= go
BIN := ./bin/zaip
LOCAL_FLAGS := -mod=vendor -buildvcs=false
BENCHTIME ?= 500ms

.PHONY: all build check fmt-check fmt vet test smoke race interop zip64 bench clean
all: build

build:
	@mkdir -p bin
	$(GO) build $(LOCAL_FLAGS) -trimpath -o $(BIN) .

check: fmt-check vet test smoke

fmt-check:
	@files=$$(gofmt -l ./*.go) || exit 1; \
	if [ -n "$$files" ]; then printf 'Run make fmt for:\n%s\n' "$$files"; exit 1; fi

fmt:
	gofmt -w ./*.go

vet:
	$(GO) vet $(LOCAL_FLAGS) ./...

test:
	$(GO) test $(LOCAL_FLAGS) -count=1 -cover ./...

smoke: build
	ZAIP="$(BIN)" bash scripts/smoke.sh

race:
	$(GO) test $(LOCAL_FLAGS) -race -count=1 ./...

interop: build
	ZAIP="$(BIN)" bash test-interop.sh

zip64: build
	ZAIP="$(BIN)" bash scripts/test-zip64.sh

bench:
	$(GO) test $(LOCAL_FLAGS) -run '^$$' -bench 'Benchmark(QueryGrep|BlobTail)$$' -benchmem -benchtime=$(BENCHTIME) .

clean:
	rm -f $(BIN)
