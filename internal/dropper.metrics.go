package dropper

import (
	"net/http"
	"strconv"
	"sync"

	"github.com/go-chi/chi/v5"
	chiMiddleware "github.com/go-chi/chi/v5/middleware"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// --- Custom Prometheus metrics ---
// Registered via promauto (auto-registers with prometheus.DefaultRegisterer).
// Spec section 3.8: request count, upload count, upload bytes, error count.

var (
	// RequestsTotal counts all HTTP requests by method, matched route pattern, and status code.
	RequestsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: MetricsNamespace,
		Name:      MetricNameRequestsTotal,
		Help:      MetricHelpRequests,
	}, []string{MetricLabelMethod, MetricLabelRoute, MetricLabelStatus})

	// UploadsTotal counts successful file uploads.
	UploadsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: MetricsNamespace,
		Name:      MetricNameUploadsTotal,
		Help:      MetricHelpUploads,
	})

	// UploadBytesTotal counts total bytes written by successful uploads.
	UploadBytesTotal = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: MetricsNamespace,
		Name:      MetricNameUploadBytes,
		Help:      MetricHelpUploadBytes,
	})

	// ErrorsTotal counts error responses by error code.
	ErrorsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: MetricsNamespace,
		Name:      MetricNameErrorsTotal,
		Help:      MetricHelpErrors,
	}, []string{MetricLabelErrorCode})
)

// MetricsMiddleware records request count with method, route pattern, and status code labels.
// Uses chi's WrapResponseWriter to capture the status code written by downstream handlers.
func MetricsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ww := chiMiddleware.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(ww, r)

		routePattern := MetricRouteUnknown
		if rctx := chi.RouteContext(r.Context()); rctx != nil {
			if pattern := rctx.RoutePattern(); pattern != "" {
				routePattern = pattern
			}
		}

		RequestsTotal.WithLabelValues(
			r.Method,
			routePattern,
			strconv.Itoa(ww.Status()),
		).Inc()
	})
}

// --- Relay gauges and counters ---

var (
	// DeliveriesTotal counts acked deliveries by agent and ack status.
	DeliveriesTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: MetricsNamespace, Name: MetricNameDeliveries, Help: MetricHelpDeliveries,
	}, []string{MetricLabelAgent, MetricLabelStatus})

	// LinkUsesTotal counts accepted share-link submissions by link kind.
	LinkUsesTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: MetricsNamespace, Name: MetricNameLinkUses, Help: MetricHelpLinkUses,
	}, []string{MetricLabelKind})

	relayMetricsMu sync.RWMutex
	relayForGauges *Relay

	spoolBytesDesc  = prometheus.NewDesc(prometheus.BuildFQName(MetricsNamespace, "", MetricNameSpoolBytes), MetricHelpSpoolBytes, nil, nil)
	spoolOldestDesc = prometheus.NewDesc(prometheus.BuildFQName(MetricsNamespace, "", MetricNameSpoolOldestAge), MetricHelpSpoolOldestAge, nil, nil)
	agentSeenDesc   = prometheus.NewDesc(prometheus.BuildFQName(MetricsNamespace, "", MetricNameAgentLastSeen), MetricHelpAgentLastSeen, []string{MetricLabelAgent}, nil)
)

// relayCollector computes spool and agent gauges from the store at scrape time.
type relayCollector struct{}

func (relayCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- spoolBytesDesc
	ch <- spoolOldestDesc
	ch <- agentSeenDesc
}

func (relayCollector) Collect(ch chan<- prometheus.Metric) {
	relayMetricsMu.RLock()
	rl := relayForGauges
	relayMetricsMu.RUnlock()
	if rl == nil {
		return
	}
	now := rl.now()
	if bytes, oldest, err := rl.store.SpoolStats(now); err == nil {
		ch <- prometheus.MustNewConstMetric(spoolBytesDesc, prometheus.GaugeValue, float64(bytes))
		ch <- prometheus.MustNewConstMetric(spoolOldestDesc, prometheus.GaugeValue, oldest.Seconds())
	}
	if seen, err := rl.store.AgentLastSeen(); err == nil {
		for _, a := range rl.cfg.Relay.Agents {
			v := 0.0
			if t, ok := seen[a.Name]; ok {
				v = float64(t.Unix())
			}
			ch <- prometheus.MustNewConstMetric(agentSeenDesc, prometheus.GaugeValue, v, a.Name)
		}
	}
}

func init() { prometheus.MustRegister(relayCollector{}) }

// setMetricsRelay points the gauge collector at the active relay (nil to detach).
func setMetricsRelay(rl *Relay) {
	relayMetricsMu.Lock()
	relayForGauges = rl
	relayMetricsMu.Unlock()
}

// MetricsHandler returns the Prometheus metrics handler.
func MetricsHandler() http.Handler { return promhttp.Handler() }
