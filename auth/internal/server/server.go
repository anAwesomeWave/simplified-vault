package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"runtime"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/anAwesomeWave/simplified-vault/auth/internal/audit"
	"github.com/anAwesomeWave/simplified-vault/auth/internal/auth"
	authHttp "github.com/anAwesomeWave/simplified-vault/auth/internal/auth/delivery/http"
	authRepository "github.com/anAwesomeWave/simplified-vault/auth/internal/auth/repository"
	authSecurity "github.com/anAwesomeWave/simplified-vault/auth/internal/auth/security"
	authUsecase "github.com/anAwesomeWave/simplified-vault/auth/internal/auth/usecase"
	"github.com/anAwesomeWave/simplified-vault/auth/internal/config"
	"github.com/anAwesomeWave/simplified-vault/auth/internal/metrics"
)

const (
	// usersMetricInterval - как часто vault_auth_users обновляется из БД
	usersMetricInterval = 30 * time.Second
	// usersMetricTimeout - предел времени на один такой запрос
	usersMetricTimeout = 5 * time.Second
	// bootstrapTimeout - предел времени на создание администратора при старте
	bootstrapTimeout = 30 * time.Second
)

// Server - единственное место, где слои собираются вместе:
// repository и security -> usecase -> delivery
type Server struct {
	cfg  *config.Config
	pool *pgxpool.Pool
	log  *slog.Logger

	srv        *http.Server
	metricsSrv *http.Server  // nil, если METRICS_ADDR пустой
	stopBg     func()        // останавливает фоновое обновление метрик
	bgDone     chan struct{} // закрывается, когда фоновая горутина завершилась
}

func NewServer(cfg *config.Config, pool *pgxpool.Pool, log *slog.Logger) *Server {
	return &Server{
		cfg:  cfg,
		pool: pool,
		log:  log,
	}
}

// Run собирает слои, создаёт администратора (если задан) и запускает
// HTTP-сервер и listener метрик в фоне. Ошибка инициализации возвращается
// сразу, ошибка работающего сервера приходит в errCh
func (s *Server) Run(ctx context.Context, errCh chan<- error) error {
	// Init security
	key, err := authSecurity.LoadRSAPrivateKey(s.cfg.JWTPrivateKeyFile)
	if err != nil {
		return err
	}
	tokenIssuer, err := authSecurity.NewJWTIssuer(key, s.cfg.JWTIssuer, s.cfg.JWTAudience, config.TokenTTL)
	if err != nil {
		return err
	}
	tokenVerifier, err := authSecurity.NewJWTVerifier(&key.PublicKey, s.cfg.JWTIssuer, s.cfg.JWTAudience)
	if err != nil {
		return err
	}
	passwordHasher, err := authSecurity.NewArgon2idHasher(authSecurity.DefaultArgon2idParams, runtime.NumCPU())
	if err != nil {
		return err
	}

	// Init metrics
	m := metrics.New()

	// Init repositories
	usersRepo := authRepository.NewUsersRepo(s.pool)

	// Init useCases
	authUC := authUsecase.NewAuthUC(usersRepo, passwordHasher, tokenIssuer, tokenVerifier, s.log, m)

	if err := s.bootstrapAdmin(ctx, authUC); err != nil {
		return err
	}

	// Init handlers
	authHandler := authHttp.NewHandler(authUC, s.log, m)

	s.srv = &http.Server{
		Addr:              s.cfg.HTTPAddr,
		Handler:           authHttp.NewRouter(authHandler, s.log, m),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}

	if s.cfg.MetricsAddr != "" {
		mux := http.NewServeMux()
		mux.Handle("GET /metrics", m.Handler(s.log))
		s.metricsSrv = &http.Server{
			Addr:              s.cfg.MetricsAddr,
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    16 << 10,
			ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
		}

		bgCtx, cancel := context.WithCancel(context.Background())
		s.stopBg = cancel
		s.bgDone = make(chan struct{})
		go func() {
			defer close(s.bgDone)
			m.RefreshUsers(bgCtx, usersMetricInterval, usersMetricTimeout, usersRepo.CountUsers, s.log)
		}()

		go func() {
			s.log.Info("auth metrics listening", slog.String("addr", s.cfg.MetricsAddr))
			if err := s.metricsSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("metrics listen and serve: %w", err)
			}
		}()
	} else {
		s.log.Info("metrics are disabled (METRICS_ADDR is empty)")
	}

	go func() {
		s.log.Info("auth listening", slog.String("addr", s.cfg.HTTPAddr))
		if err := s.srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("listen and serve: %w", err)
		}
	}()

	return nil
}

// bootstrapAdmin создаёт администратора BOOTSTRAP_ADMIN_EMAIL, если его ещё нет.
// Пароль существующего пользователя не меняется; сам пароль в лог не пишется
func (s *Server) bootstrapAdmin(ctx context.Context, uc auth.UseCase) error {
	email := s.cfg.BootstrapAdminEmail
	if email == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, bootstrapTimeout)
	defer cancel()

	created, err := uc.EnsureAdmin(ctx, email, func() (string, error) {
		return config.ReadSecretFile(s.cfg.BootstrapAdminPasswordFile)
	})
	if err != nil {
		return err
	}
	outcome := "exists"
	if created {
		outcome = "created"
	}
	audit.Log(ctx, s.log, slog.LevelInfo, audit.BootstrapAdmin,
		slog.String("email", audit.EmailForLog(email)),
		slog.String("outcome", outcome),
	)
	return nil
}

// Stop перестаёт принимать соединения и дожидается текущих запросов до отмены
// ctx; останавливает и listener метрик, и их фоновое обновление
func (s *Server) Stop(ctx context.Context) error {
	var errs []error
	if s.srv != nil {
		errs = append(errs, s.srv.Shutdown(ctx))
	}
	if s.metricsSrv != nil {
		errs = append(errs, s.metricsSrv.Shutdown(ctx))
	}
	if s.stopBg != nil {
		s.stopBg()
		select {
		case <-s.bgDone:
		case <-ctx.Done():
			errs = append(errs, ctx.Err())
		}
	}
	return errors.Join(errs...)
}
