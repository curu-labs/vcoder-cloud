package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/curu-labs/agent-core/cluster"
	coreeco "github.com/curu-labs/agent-core/ecosystem"
	"github.com/curu-labs/agent-core/loop"
	"github.com/curu-labs/agent-core/runner"
	"github.com/curu-labs/agent-core/tenant"
	"github.com/curu-labs/vcoder-cloud/internal/cloudtask"
	"github.com/curu-labs/vcoder-cloud/internal/coder"
	"github.com/curu-labs/vcoder-cloud/internal/ecosystem"
	"github.com/curu-labs/vcoder-cloud/internal/storage"
	storageredis "github.com/curu-labs/vcoder-cloud/internal/storage/redis"
)

func envOr(fallback string, keys ...string) string {
	for _, key := range keys {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return v
		}
	}
	return fallback
}

func envIntOr(fallback int, keys ...string) int {
	for _, key := range keys {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			if n, err := strconv.Atoi(v); err == nil {
				return n
			}
		}
	}
	return fallback
}

func main() {
	addr := flag.String("addr", envOr(":8788", "VCODER_CLOUD_ADDR"), "HTTP/WebSocket listen address")
	pgDSN := flag.String("pg-dsn", envOr("", "VCODER_CLOUD_PG_DSN", "VCODER_PG_DSN"), "PostgreSQL DSN for multi-pod clusters")
	dbPath := flag.String("db", envOr("./vcoder-cloud.sqlite", "VCODER_CLOUD_DB_PATH", "VCODER_DB_PATH"), "SQLite path when -pg-dsn is unset")
	tablePrefix := flag.String("table-prefix", envOr("vcoder_", "VCODER_CLOUD_TABLE_PREFIX", "VCODER_TABLE_PREFIX"), "SQL table namespace prefix for vcoder-cloud")
	redisAddr := flag.String("redis-addr", envOr("", "VCODER_CLOUD_REDIS_ADDR", "VCODER_REDIS_ADDR"), "Optional Redis host:port")
	redisPass := flag.String("redis-pass", envOr("", "VCODER_CLOUD_REDIS_PASS", "VCODER_REDIS_PASS"), "Optional Redis password")
	redisDB := flag.Int("redis-db", envIntOr(0, "VCODER_CLOUD_REDIS_DB", "VCODER_REDIS_DB"), "Optional Redis logical DB index")
	redisPrefix := flag.String("redis-prefix", envOr("vcoder_cloud:", "VCODER_CLOUD_REDIS_PREFIX", "VCODER_REDIS_PREFIX"), "Redis key namespace prefix")
	podID := flag.String("pod-id", envOr("vcoder-cloudd-0", "POD_NAME"), "Pod identifier")
	podPeerURL := flag.String("pod-peer-url", envOr("", "VCODER_CLOUD_POD_PEER_URL", "VCODER_POD_PEER_URL"), "Internal peer HTTP URL")
	jwtSecret := flag.String("jwt-secret", envOr("", "VCODER_CLOUD_JWT_SECRET", "VCODER_JWT_SECRET"), "HMAC-SHA256 JWT secret")
	masterKey := flag.String("master-key", envOr("", "VCODER_CLOUD_MASTER_KEY", "VCODER_MASTER_KEY"), "AES-256-GCM master key for at-rest task secrets")
	internalSecret := flag.String("internal-secret", envOr("", "VCODER_CLOUD_INTERNAL_SECRET", "VCODER_INTERNAL_SECRET"), "Shared peer forward secret for vcoder-cloudd pods")
	serviceToken := flag.String("service-token", envOr("", "VCODER_CLOUD_SERVICE_TOKEN", "VCODER_SERVICE_TOKEN"), "Shared service token for external task dispatchers")
	coderURL := flag.String("coder-url", envOr("", "VCODER_CLOUD_CODER_URL", "VCODER_CODER_URL"), "Trusted cluster Coder base URL")
	publicWSURL := flag.String("public-ws-url", envOr("", "VCODER_CLOUD_PUBLIC_WS_URL", "VCODER_PUBLIC_WS_URL"), "Public/cluster WebSocket URL for Coder workspace vcoder-runner")
	defaultModel := flag.String("default-model", cloudtask.DefaultModelFromEnv(os.Getenv), "Default SWE model ID")
	maxIter := flag.Int("max-iterations", 40, "Maximum SWE loop iterations per coding task")
	reapInterval := flag.Duration("reap-interval", 30*time.Second, "Background reaper interval for orphaned turns, expired gates, and stale provisioning")
	flag.Parse()

	multiPod := strings.TrimSpace(*podPeerURL) != "" || strings.TrimSpace(*redisAddr) != ""
	if err := checkSecrets(*jwtSecret, *masterKey, *internalSecret, *serviceToken, multiPod); err != nil {
		log.Fatalf("[vcoder-cloudd] %v", err)
	}

	var hotBus cluster.EventBus
	var runnerDir cluster.RunnerDirectory
	if strings.TrimSpace(*redisAddr) != "" {
		rb := storageredis.NewBackendWithOptions(storageredis.Options{
			Addr:      *redisAddr,
			Password:  *redisPass,
			DB:        *redisDB,
			KeyPrefix: *redisPrefix,
		})
		hotBus = rb
		runnerDir = rb
	} else {
		hotBus = cluster.NewMemoryEventBus(2048)
		runnerDir = cluster.NewMemoryRunnerDirectory()
	}

	db, dialect, err := storage.OpenDatabase(*pgDSN, *dbPath)
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	defer db.Close()

	store, err := storage.NewWithOptions(db, dialect, hotBus, storage.Options{TablePrefix: *tablePrefix})
	if err != nil {
		log.Fatalf("init session store: %v", err)
	}
	taskStore, err := cloudtask.NewTaskStore(db, dialect == storage.DialectPostgres)
	if err != nil {
		log.Fatalf("init task store: %v", err)
	}

	platformLLM, err := cloudtask.ResolvePlatformLLMConfig(os.Getenv)
	if err != nil {
		log.Fatal(err)
	}
	provider, providerKind, err := cloudtask.LLMProviderFromEnv(os.Getenv)
	if err != nil {
		log.Fatal(err)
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
	coderCli := coder.NewClient(coder.ClientConfig{
		TrustedBaseURL: *coderURL,
	})
	svc, err := cloudtask.NewService(store, taskStore, hub, nil, authn, coderCli, false)
	if err != nil {
		log.Fatalf("init cloudtask service: %v", err)
	}
	svc.Vault = ecosystem.NewVault(*masterKey)
	svc.PlatformLLM = platformLLM
	svc.ProxySigningKey = *jwtSecret
	svc.WebSearch = coreeco.NewWebSearchFromEnvOptions(coreeco.WebSearchEnvOptions{
		EnvPrefixes: []string{"VCODER_CLOUD", "VCODER"},
		Getenv:      os.Getenv,
	})
	svc.ServiceToken = *serviceToken
	svc.PublicWSURL = *publicWSURL
	svc.TrustedCoderURL = *coderURL

	eng, err := loop.NewEngine(store, hub, provider, loop.Config{
		Profiles:      svc,
		DefaultModel:  *defaultModel,
		MaxIterations: *maxIter,
		Limiter:       lim,
	})
	if err != nil {
		log.Fatalf("init loop engine: %v", err)
	}
	svc.Engine = eng

	srv := &http.Server{
		Addr:              *addr,
		Handler:           svc.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	svc.StartReaper(ctx, *reapInterval)

	go func() {
		log.Printf("[vcoder-cloudd] listening on %s (coder_url=%s, llm_provider=%s, table_prefix=%s)", *addr, *coderURL, providerKind, *tablePrefix)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("listen: %v", err)
		}
	}()

	<-ctx.Done()
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutCtx)
	_ = svc.Shutdown(shutCtx)
}

// minSecretBytes is the shortest accepted JWT, vault, internal peer, or service secret.
const minSecretBytes = 32

// checkSecrets fails closed at startup so vcoder-cloudd never boots with empty
// dev defaults (which disable JWT verification or fall back to a hardcoded vault key)
// and never reuses one key across distinct security boundaries.
func checkSecrets(jwtSecret, masterKey, internalSecret, serviceToken string, multiPod bool) error {
	jwtSecret = strings.TrimSpace(jwtSecret)
	masterKey = strings.TrimSpace(masterKey)
	internalSecret = strings.TrimSpace(internalSecret)
	serviceToken = strings.TrimSpace(serviceToken)

	if len(jwtSecret) < minSecretBytes {
		return fmt.Errorf("-jwt-secret (VCODER_JWT_SECRET) must be at least %d bytes", minSecretBytes)
	}
	if len(masterKey) < minSecretBytes {
		return fmt.Errorf("-master-key (VCODER_MASTER_KEY) must be at least %d bytes", minSecretBytes)
	}
	if masterKey == jwtSecret {
		return errors.New("-master-key must differ from -jwt-secret")
	}
	if multiPod {
		if len(internalSecret) < minSecretBytes {
			return fmt.Errorf("-internal-secret (VCODER_CLOUD_INTERNAL_SECRET) must be at least %d bytes when cluster peer forwarding or Redis is configured", minSecretBytes)
		}
		if internalSecret == jwtSecret || internalSecret == masterKey {
			return errors.New("-internal-secret must differ from -jwt-secret and -master-key")
		}
	}
	if serviceToken != "" {
		if len(serviceToken) < minSecretBytes {
			return fmt.Errorf("-service-token (VCODER_SERVICE_TOKEN) must be at least %d bytes when set", minSecretBytes)
		}
		if serviceToken == jwtSecret || serviceToken == masterKey || (internalSecret != "" && serviceToken == internalSecret) {
			return errors.New("-service-token must differ from -jwt-secret, -master-key, and -internal-secret")
		}
	}
	return nil
}
