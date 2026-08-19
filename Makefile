.PHONY: all wasm cli demo web clean

all: wasm cli

# The browser crypto is the same Go code as the CLI, compiled to WebAssembly.
wasm:
	cd web/wasm && GOOS=js GOARCH=wasm go build -o ../static/modelsig.wasm .
	cp "$$(go env GOROOT)/lib/wasm/wasm_exec.js" web/static/wasm_exec.js

cli:
	go build -o modelsig .

demo: cli
	./demo.sh

web: all
	./modelsig web

clean:
	rm -f modelsig web/static/modelsig.wasm
	rm -rf demo-work
