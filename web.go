package main

import (
	"embed"
	"flag"
	"fmt"
	"io/fs"
	"net/http"
	"time"
)

//go:embed web/static
var webFS embed.FS

// web serves the React UI. It is a static file server and nothing more: all
// cryptography happens in the browser via WebAssembly, so this process never
// sees a private key and never receives a model file.
func web(args []string) {
	fs2 := flag.NewFlagSet("web", flag.ExitOnError)
	port := fs2.Int("port", 8080, "port to listen on")
	host := fs2.String("host", "127.0.0.1", "address to bind")
	if err := fs2.Parse(args); err != nil {
		die("web: %v", err)
	}

	sub, err := fs.Sub(webFS, "web/static")
	if err != nil {
		die("web: %v", err)
	}

	mux := http.NewServeMux()
	mux.Handle("/static/", http.StripPrefix("/static/", staticHandler(http.FS(sub))))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		b, err := fs.ReadFile(sub, "index.html")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Write(b)
	})

	addr := fmt.Sprintf("%s:%d", *host, *port)
	fmt.Println("modelsig web")
	fmt.Println("  open http://" + addr)
	fmt.Println()
	fmt.Println("  all crypto runs in the browser (WebAssembly).")
	fmt.Println("  this server never receives a private key or a model file.")

	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		die("web: %v", err)
	}
}

// staticHandler sets the wasm MIME type, which instantiateStreaming requires.
func staticHandler(root http.FileSystem) http.Handler {
	h := http.FileServer(root)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Path) > 5 && r.URL.Path[len(r.URL.Path)-5:] == ".wasm" {
			w.Header().Set("Content-Type", "application/wasm")
		}
		h.ServeHTTP(w, r)
	})
}
