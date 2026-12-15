// client is the sample agent: it posts a dummy payload on a fixed cadence.
//
// "Agents post every 10 minutes, so every post rides on a fresh certificate."
package main

import (
	"bytes"
	"flag"
	"log"
	"time"

	"github.com/kubecost/auth-chain/stream"
)

func main() {
	server := flag.String("server", "https://127.0.0.1:8443", "API base URL")
	streamAuth := flag.String("streamauth", "https://127.0.0.1:8444", "streamauth base URL")
	dir := flag.String("dir", "", "stream state directory (holds genesis.crt and genesis.key on first run)")
	every := flag.Duration("every", 5*time.Second, "post interval")
	flag.Parse()
	if *dir == "" {
		log.Fatal("client: -dir is required")
	}
	log.SetPrefix("client: ")

	s, err := stream.Open(stream.Config{Dir: *dir, StreamAuthURL: *streamAuth})
	if err != nil {
		log.Fatal(err)
	}
	defer s.Close()
	client := s.HTTPClient()

	for {
		resp, err := client.Post(*server+"/metrics", "application/json", bytes.NewReader([]byte(`{"cpu":0.5}`)))
		if err != nil {
			log.Println("post:", err)
		} else {
			resp.Body.Close()
			log.Println("post:", resp.Status)
		}
		time.Sleep(*every)
	}
}
