package main

import (
	"flag"
	"log"
	"net/http"

	"github.com/kubecost/auth-chain/internal/devtls"
	"github.com/kubecost/auth-chain/streamauth"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8444", "listen address")
	cert := flag.String("cert", "testdata/dev-server.crt", "server certificate")
	key := flag.String("key", "testdata/dev-server.key", "server private key")
	flag.Parse()

	tlsConf, err := devtls.ServerConfig(*cert, *key)
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Addr: *addr, Handler: streamauth.New().Handler(), TLSConfig: tlsConf}
	log.Printf("streamauth listening on %s", *addr)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
