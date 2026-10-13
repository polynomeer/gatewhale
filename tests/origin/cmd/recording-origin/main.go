// Command recording-origin runs the test origin server. The origin listener
// serves the protected application; the control listener serves the query
// API and must not be reachable from the proxy network.
package main

import (
	"flag"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/polynomeer/gatewhale/tests/origin"
)

func main() {
	originAddr := flag.String("origin-addr", ":8080", "listen address for proxied traffic")
	controlAddr := flag.String("control-addr", "127.0.0.1:8081", "listen address for the query API")
	flag.Parse()

	rec := origin.New()

	l, err := net.Listen("tcp", *originAddr)
	if err != nil {
		log.Fatalf("listen origin: %v", err)
	}
	originSrv := &http.Server{Handler: rec.OriginHandler(), ReadHeaderTimeout: 10 * time.Second}
	controlSrv := &http.Server{Addr: *controlAddr, Handler: rec.ControlHandler(), ReadHeaderTimeout: 10 * time.Second}

	go func() {
		log.Printf("control API listening on %s", *controlAddr)
		log.Fatal(controlSrv.ListenAndServe())
	}()
	log.Printf("origin listening on %s", l.Addr())
	log.Fatal(originSrv.Serve(rec.Listener(l)))
}
