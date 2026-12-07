package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/curu-labs/vcoder-cloud/internal/cloudtask"
	"github.com/curu-labs/vcoder-cloud/internal/cluster"
	"github.com/curu-labs/vcoder-cloud/internal/coder"
	"github.com/curu-labs/vcoder-cloud/internal/llm"
	"github.com/curu-labs/vcoder-cloud/internal/loop"
	"github.com/curu-labs/vcoder-cloud/internal/policy"
	"github.com/curu-labs/vcoder-cloud/internal/runner"
	"github.com/curu-labs/vcoder-cloud/internal/session"
	"github.com/curu-labs/vcoder-cloud/internal/tenant"
)

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func main() {
	addr := flag.String("addr", envOr("VCODER_CLOUD_ADDR", ":8788"), "HTTP/WebSocket listen address")
	pgDSN := flag.String("pg-dsn", os.Getenv("VCODER_PG_DSN"), "PostgreSQL DSN for multi-pod clusters")
	dbPath := flag.String("db", envOr("VCODER_DB_PATH", "./vcoder-cloud.sqlite"), "SQLite path when -pg-dsn is unset")
	redisAddr := flag.String("redis-addr", os.Getenv("VCODER_REDIS_ADDR"), "Optional Redis host:port")
	redisPass := flag.String("redis-pass", os.Getenv("VCODER_REDIS_PASS"), "Optional Redis password")
	podID := flag.String("pod-id", envOr("POD_NAME", "vcoder-cloudd-0"), "Pod identifier")
	podPeerURL := flag.String("pod-peer-url", os.Getenv("VCODER_POD_PEER_URL"), "Internal peer HTTP URL")
	jwtSecret := flag.String("jwt-secret", os.Getenv("VCODER_JWT_SECRET"), "HMAC-SHA256 JWT secret")
	internalSecret := flag.String("internal-secret", os.Getenv("VCODER_INTERNAL_SECRET"), "Shared peer forward secret")
	serviceToken := flag.String("service-token", os.Getenv("VCODER_SERVICE_TOKEN"), "Shared service token for VBot -> vcoder-cloud task dispatch")
	coderURL := flag.String("coder-url", os.Getenv("VCODER_CODER_URL"), "Trusted cluster Coder base URL (e.g. http://coder.coder.svc.cluster.local)")
	publicWSURL := flag.String("public-ws-url", os.Getenv("VCODER_PUBLIC_WS_URL"), "Public/cluster WebSocket URL for Coder workspace vcoder-runner")
	maxIter := flag.Int("max-iterations", 40, "Maximum SWE loop iterations per coding task")
	flag.Parse()

	var hotBus cluster.EventBus
	var runnerDir cluster.RunnerDirectory
	if strings.TrimSpace(*redisAddr) != "" {
		rb := cluster.NewRedisClusterBackend(*redisAddr, *redisPass)
		hotBus = rb
		runnerDir = rb
	} else {
		hotBus = cluster.NewMemoryEventBus(2048)
		runnerDir = cluster.NewMemoryRunnerDirectory()
	}

	var (
		store session.Store
		err   error
	)
	if strings.TrimSpace(*pgDSN) != "" {
		store, err = session.NewPostgresStore(*pgDSN, hotBus)
	} else {
		store, err = session.NewSQLiteStoreWithBus(*dbPath, hotBus)
	}
	if err != nil {
		log.Fatalf("open session store: %v", err)
	}

	var provider llm.Provider
	if apiKey := strings.TrimSpace(os.Getenv("ANTHROPIC_API_KEY")); apiKey != "" {
		p := llm.NewAnthropicProvider(apiKey, os.Getenv("ANTHROPIC_BASE_URL"))
		provider = p
	} else if oaiKey := strings.TrimSpace(os.Getenv("OPENAI_API_KEY")); oaiKey != "" {
		provider = llm.NewOpenAICompatibleProvider(oaiKey, os.Getenv("OPENAI_BASE_URL"))
	}

	authn := tenant.NewAuthenticator(*jwtSecret)
	hub := runner.NewClusterHub("", runner.HubOptions{
		Authenticator:  authn,
		Directory:      runnerDir,
		PodID:          *podID,
		PodPeerURL:     *podPeerURL,
		InternalSecret: *internalSecret,
	})
	lim := tenant.NewLimiter(tenant.QuotaConfig{
		MaxConcurrentTurnsPerUser: 5,
		MaxTokensPerMinutePerUser: 400_000,
	})
	eng := loop.NewEngine(store, hub, policy.NewBroker(), provider, loop.Config{
		MaxIterations: *maxIter,
		Limiter:       lim,
	})

	coderCli := coder.NewClient(coder.ClientConfig{
		TrustedBaseURL: *coderURL,
	})
	svc, err := cloudtask.NewService(store, hub, eng, authn, coderCli, false)
	if err != nil {
		log.Fatalf("init cloudtask service: %v", err)
	}
	svc.ServiceToken = *serviceToken
	svc.PublicWSURL = *publicWSURL
	svc.TrustedCoderURL = *coderURL

	srv := &http.Server{
		Addr:              *addr,
		Handler:           svc.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("[vcoder-cloudd] listening on %s (coder_url=%s)", *addr, *coderURL)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("listen: %v", err)
		}
	}()

	<-ctx.Done()
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutCtx)
}
