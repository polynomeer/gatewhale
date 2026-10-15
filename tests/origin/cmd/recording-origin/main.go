// Command recording-origin runs the test origin server. The origin listener
// serves the protected application; the control listener serves the query
// API and must not be reachable from the proxy network.
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/polynomeer/gatewhale/tests/origin"
)

func main() {
	originAddr := flag.String("origin-addr", ":8080", "listen address for proxied traffic")
	controlAddr := flag.String("control-addr", "127.0.0.1:8081", "listen address for the query API")
	probe := flag.String("probe", "", "test only: try one TCP connection to this address, print the outcome, and exit 0 if it connected or 3 if not")
	flag.Parse()

	if *probe != "" {
		// T29 runs this from containers on each network to show which
		// ones can reach the origin.
		c, err := net.DialTimeout("tcp", *probe, 3*time.Second)
		if err != nil {
			fmt.Printf("probe %s: not connected: %v\n", *probe, err)
			os.Exit(3)
		}
		c.Close()
		fmt.Printf("probe %s: connected\n", *probe)
		return
	}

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
