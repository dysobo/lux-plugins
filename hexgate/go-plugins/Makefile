GO ?= go
OUT_DIR ?= dist
TARGETS ?= linux/amd64,linux/arm64,darwin/arm64
BASE_URL ?=
REGISTRY_NAME ?= Hexgate Private Plugins

PLUGIN_MODS := $(wildcard drivers/*/go.mod sources/*/go.mod downloaders/*/go.mod)
PLUGIN_DIRS := $(patsubst %/go.mod,%,$(PLUGIN_MODS))

.PHONY: help fmt vet test build package clean sync-sdk

help:
	@echo "Hexgate Private Plugins Makefile"
	@echo "  make test                     Run unit tests for SDK and all private plugins"
	@echo "  make vet                      Run go vet for SDK and all private plugins"
	@echo "  make fmt                      Format all Go files"
	@echo "  make package                  Build multi-platform .tar.gz + manifest.json + registry.json into $(OUT_DIR)/"
	@echo "  make sync-sdk                 Sync sdk/vfsplugin from public Hexgate GitHub repo"
	@echo "  make clean                    Remove $(OUT_DIR)/"

fmt:
	@gofmt -w ./sdk ./sources $(wildcard ./drivers ./downloaders)

vet:
	@GOWORK=off $(GO) vet -C sdk/vfsplugin ./...
	@for dir in $(PLUGIN_DIRS); do \
		echo "==> go vet $$dir"; \
		GOWORK=off $(GO) vet -C "$$dir" ./...; \
	done

test:
	@GOWORK=off $(GO) test -C sdk/vfsplugin -count=1 ./...
	@for dir in $(PLUGIN_DIRS); do \
		echo "==> go test $$dir"; \
		GOWORK=off $(GO) test -C "$$dir" -count=1 ./...; \
	done

package:
	@rm -rf "$(OUT_DIR)"
	@for dir in $(PLUGIN_DIRS); do \
		echo "==> packaging $$dir ($(TARGETS))"; \
		./scripts/package-plugin.sh \
			--dir "$$dir" \
			--out "$(OUT_DIR)" \
			--targets "$(TARGETS)" \
			--registry-name "$(REGISTRY_NAME)" \
			$(if $(BASE_URL),--base-url "$(BASE_URL)",); \
	done
	@echo "Done! Registry index: $(OUT_DIR)/registry.json"

sync-sdk:
	@./scripts/sync-sdk.sh

clean:
	@rm -rf "$(OUT_DIR)"
