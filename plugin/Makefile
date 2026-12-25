VERSION := $(shell sed -n 's/^  "version": "\(.*\)",/\1/p' manifest.json)
PLATFORMS := linux-amd64 linux-arm64
DOWNLOADS := https://github.com/jimmy-1990/crowdsec-for-silo/releases/download/v$(VERSION)

.PHONY: test e2e build
test:
	go vet ./...
	go test ./...
	cd ../helper && go vet ./... && go test ./...

e2e:
	go test -tags e2e -run TestAgainstCrowdSec -count 1 .

build:
	rm -rf dist && mkdir dist
	for p in $(PLATFORMS); do \
		CGO_ENABLED=0 GOOS=$${p%-*} GOARCH=$${p#*-} go build -trimpath \
			-ldflags "-s -w -X main.version=$(VERSION)" -o dist/plugin-$$p . || exit 1; \
	done
	./licenses.sh > dist/THIRD_PARTY_LICENSES.txt
	cd dist && sha256sum plugin-* > checksums.txt
	go run ./catalog manifest.json dist/checksums.txt $(DOWNLOADS) > dist/catalog.json
