// server is the sample API. It knows nothing about the chain beyond the
// middleware.
package main

import (
	"flag"
	"log"
	"net/http"

	"github.com/kubecost/auth-chain/internal/devtls"
	"github.com/kubecost/auth-chain/middleware"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8443", "listen address")
	streamAuth := flag.String("streamauth", "https://127.0.0.1:8444", "streamauth base URL")
	cert := flag.String("cert", "testdata/dev-server.crt", "server certificate")
	key := flag.String("key", "testdata/dev-server.key", "server private key")
	flag.Parse()

	tlsConf, err := devtls.ServerConfig(*cert, *key)
	if err != nil {
		log.Fatal(err)
	}
	auth, err := middleware.New(middleware.Config{StreamAuthURL: *streamAuth, CertFile: *cert, KeyFile: *key})
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("POST /metrics", auth.Wrap(http.HandlerFunc(handleMetrics)))
	srv := &http.Server{Addr: *addr, Handler: mux, TLSConfig: tlsConf}
	log.Printf("server listening on %s", *addr)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

func handleMetrics(w http.ResponseWriter, r *http.Request) {
	id, ok := middleware.IdentityFrom(r.Context())
	if !ok {
		http.Error(w, "no identity", http.StatusInternalServerError)
		return
	}
	log.Printf("metrics from tenant %s agent %s", id.Tenant, id.Agent)
	w.WriteHeader(http.StatusNoContent)
}
