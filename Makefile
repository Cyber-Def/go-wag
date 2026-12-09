.PHONY: test race vet fmt lint fuzz

fmt:
	gofmt -s -w .

vet:
	go vet ./...

test:
	go test -v ./...

race:
	go test -v -race -count=1 ./...

fuzz:
	go test -fuzz=FuzzDecodeCompactJWS -fuzztime=10s .
	go test -fuzz=FuzzVerifyWAGToken -fuzztime=10s .
	go test -fuzz=FuzzParseTokenRequest -fuzztime=10s .

check: vet race
