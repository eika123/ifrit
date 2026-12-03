package dht

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"

	"github.com/eika123/ifrit/digestmaps"
)

// assume same service port across all nodes for this to work
func (service *Service) populatePartitionToPeerMap() error {
	service.mu.Lock()
	defer service.mu.Unlock()
	for _, member := range service.LiveMembers() {
		hostname, grpcPortString, err := net.SplitHostPort(member.Addr)
		if err != nil {
			return err
		}

		grpcPort, err := strconv.Atoi(grpcPortString)
		if err != nil {
			return err
		}

		if hostname == service.self.addr.hostname {
			service.self.addr.grpcPort = grpcPort
		}

		addr := PeerAddr{
			peerID:    member.ID,
			hostname:  hostname,
			httpPort:  service.self.addr.httpPort,
			grpcPort:  grpcPort,
			serviceID: service.ID(),
		}
		service.addPeerToPartionIndex(addr)
	}
	return nil
}

func (service *Service) ServeDHT(httpPort int) error {
	service.mu.Lock()
	service.self.addr.httpPort = httpPort
	service.mu.Unlock()

	httpAddr := fmt.Sprintf("0.0.0.0:%d", httpPort)
	listener, err := net.Listen("tcp", httpAddr)
	if err != nil {
		return fmt.Errorf("listen HTTP on %d: %w", httpPort, err)
	}
	return http.Serve(listener, service.router())
}

// ServeListener serves the DHT HTTP API on an already-bound listener, recording
// the listener's TCP port as this node's HTTP port for partition redirects.
func (service *Service) ServeListener(listener net.Listener) error {
	if tcpAddr, ok := listener.Addr().(*net.TCPAddr); ok {
		service.mu.Lock()
		service.self.addr.httpPort = tcpAddr.Port
		service.mu.Unlock()
	}
	return http.Serve(listener, service.router())
}

// redirectIfRemote checks whether digest belongs to a remote partition and, if so,
// writes a 307 Temporary Redirect (or 502 Bad Gateway if no live peer is found)
// and returns true.
func (service *Service) redirectIfRemote(w http.ResponseWriter, r *http.Request, digest digestmaps.DigestSymbol) bool {
	partition := service.choosePartition(digest)
	if partition == service.self.partition {
		return false
	}
	peer, err := service.findPartitionMember(partition)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(err.Error()))
		return true
	}
	target := fmt.Sprintf("http://%s%s",
		net.JoinHostPort(peer.hostname, strconv.Itoa(peer.httpPort)),
		r.URL.RequestURI())
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusTemporaryRedirect)
	return true
}

func (service *Service) router() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(fmt.Sprintf("GET /%s/items", service.ID()),
		func(w http.ResponseWriter, r *http.Request) {
			key := r.URL.Query().Get("q")
			if key == "" {
				http.Error(w, "missing query parameter q", http.StatusBadRequest)
				return
			}
			entries, found, err := service.index.GetByKey(key)
			if err != nil {
				http.Error(w, fmt.Sprintf("index lookup failed: %v", err), http.StatusInternalServerError)
				return
			}
			if found {
				if service.redirectIfRemote(w, r, entries[0].Value) {
					return
				}
			}
			kvPairs, found, err := service.items.GetByKey(key)
			if err != nil {
				http.Error(w, fmt.Sprintf("item lookup failed: %v", err), http.StatusInternalServerError)
				return
			}
			if !found {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(kvPairs)
		},
	)
	mux.HandleFunc(fmt.Sprintf("PUT /%s/items", service.ID()),
		func(w http.ResponseWriter, r *http.Request) {
			var item Item
			if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
				http.Error(w, "invalid JSON body", http.StatusBadRequest)
				return
			}
			if item.Key == "" {
				http.Error(w, "missing item key", http.StatusBadRequest)
				return
			}

			itemHash := service.items.Digest(item)
			if _, _, err := service.index.Insert(IndexEntry{Key: item.Key, Value: itemHash}); err != nil {
				http.Error(w, fmt.Sprintf("index insert failed: %v", err), http.StatusInternalServerError)
				return
			}

			if service.redirectIfRemote(w, r, itemHash) {
				return
			}

			_, newlyAdded, err := service.items.Insert(item)
			if err != nil {
				http.Error(w, fmt.Sprintf("item insert failed: %v", err), http.StatusInternalServerError)
				return
			}
			if newlyAdded {
				w.WriteHeader(http.StatusCreated)
			} else {
				w.WriteHeader(http.StatusOK)
			}
		},
	)
	return mux
}

// Handler returns the HTTP handler serving GET and PUT /<serviceID>/items.
func (service *Service) Handler() http.Handler {
	return service.router()
}
