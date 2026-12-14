UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
    LIBEXT := dylib
else
    LIBEXT := so
endif

.PHONY: build test test-pure vet clean

build:
	go build -buildmode=c-shared -o build/libfiletoken_pkcs11.$(LIBEXT) ./example/filemodule

test:
	go test -v -count=1 -race ./...

test-pure:
	CGO_ENABLED=0 go test -v -count=1 . ./filetoken ./uri

vet:
	go vet ./...

clean:
	rm -rf build
