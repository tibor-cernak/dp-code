.PHONY: build run probe probe-arm64 probe-windows fmt vet tidy clean

build:
	go build -o server ./cmd/server
	sudo setcap cap_net_raw+ep server

run: build
	./server

probe:
	go build -o probe ./cmd/probe

probe-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o probe-arm64 ./cmd/probe

probe-windows:
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o probe-windows.exe ./cmd/probe

fmt:
	gofmt -w .

vet:
	go vet ./...

tidy:
	go mod tidy

clean:
	rm -f server probe probe-arm64 probe-windows.exe
