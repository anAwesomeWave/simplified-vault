package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/anAwesomeWave/simplified-vault/notification/internal/broker/rabbitmq"
	"github.com/anAwesomeWave/simplified-vault/notification/internal/config"
	"github.com/anAwesomeWave/simplified-vault/notification/internal/metrics"
	"github.com/anAwesomeWave/simplified-vault/notification/internal/notification"
	amqpDelivery "github.com/anAwesomeWave/simplified-vault/notification/internal/notification/delivery/amqp"
	smtpMailer "github.com/anAwesomeWave/simplified-vault/notification/internal/notification/mailer/smtp"
	notificationUsecase "github.com/anAwesomeWave/simplified-vault/notification/internal/notification/usecase"
)

// Server - единственное место, где слои собираются вместе:
// mailer -> usecase -> consumer, плюс метрики для Prometheus
type Server struct {
	cfg            *config.Config
	rabbitPassword string
	log            *slog.Logger

	consumer     notification.Consumer
	stopConsumer context.CancelFunc
	consumerDone chan struct{}
	health       *http.Server
	// metricsSrv - nil, если METRICS_ADDR пустой
	metricsSrv *http.Server
}

func NewServer(cfg *config.Config, rabbitPassword string, log *slog.Logger) *Server {
	return &Server{cfg: cfg, rabbitPassword: rabbitPassword, log: log}
}

// Run собирает слои и запускает consumer, /healthz и /metrics в фоне. Ошибка
// инициализации возвращается сразу, ошибка работающих компонентов приходит в errCh
func (s *Server) Run(errCh chan<- error) error {
	// Порт метрик занимаем до запуска consumer: ошибка адреса - ошибка инициализации
	var metricsListener net.Listener
	if s.cfg.MetricsAddr != "" {
		var err error
		if metricsListener, err = net.Listen("tcp", s.cfg.MetricsAddr); err != nil {
			return fmt.Errorf("metrics listen: %w", err)
		}
	}
	m := metrics.New()

	// Init mailer
	mailer, err := smtpMailer.NewMailer(smtpMailer.Config{
		Host:     s.cfg.SMTPHost,
		Port:     s.cfg.SMTPPort,
		HeloName: s.cfg.SMTPHelo,
		From:     s.cfg.MailFrom,
		StartTLS: s.cfg.SMTPStartTLS,
		Timeout:  s.cfg.SMTPTimeout,
	})
	if err != nil {
		if metricsListener != nil {
			_ = metricsListener.Close()
		}
		return err
	}

	// Init useCases
	uc := notificationUsecase.NewNotificationUC(mailer, s.cfg.PublicBaseURL, notificationUsecase.DefaultRetryPolicy, s.log, m)

	// Init consumer
	s.consumer = amqpDelivery.NewConsumer(amqpDelivery.Config{
		Broker: rabbitmq.Config{
			Host:           s.cfg.RabbitHost,
			Port:           s.cfg.RabbitPort,
			User:           s.cfg.RabbitUser,
			Password:       s.rabbitPassword,
			VHost:          s.cfg.RabbitVHost,
			ConnectionName: "notification",
		},
		Workers:      s.cfg.Workers,
		DrainTimeout: s.cfg.DrainTimeout,
	}, uc, s.log)
	m.ObserveConsumer(s.consumer)

	var ctx context.Context
	ctx, s.stopConsumer = context.WithCancel(context.Background())
	s.consumerDone = make(chan struct{})
	go func() {
		defer close(s.consumerDone)
		if err := s.consumer.Run(ctx); err != nil {
			errCh <- fmt.Errorf("consumer: %w", err)
		}
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	s.health = &http.Server{
		Addr:              s.cfg.HealthAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	go func() {
		s.log.Info("health endpoint listening", slog.String("addr", s.cfg.HealthAddr))
		if err := s.health.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("health listen: %w", err)
		}
	}()

	// /metrics - отдельный листенер: /healthz остаётся на loopback, а метрики
	// читает Prometheus по внутренней сети
	if metricsListener != nil {
		metricsMux := http.NewServeMux()
		metricsMux.Handle("GET /metrics", m.Handler(s.log))
		s.metricsSrv = &http.Server{
			Handler:           metricsMux,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      30 * time.Second,
			ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
		}
		go func() {
			s.log.Info("metrics endpoint listening", slog.String("addr", metricsListener.Addr().String()))
			if err := s.metricsSrv.Serve(metricsListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("metrics listen: %w", err)
			}
		}()
	}
	return nil
}

// healthz отвечает 200, пока consumer подключён к брокеру и читает очередь
func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	if !s.consumer.Ready() {
		http.Error(w, "not consuming", http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write([]byte("ok"))
}

// Stop останавливает чтение очереди, дожидается обработки полученных сообщений
// (не дольше ctx) и закрывает /healthz и /metrics
func (s *Server) Stop(ctx context.Context) error {
	if s.stopConsumer == nil {
		return nil
	}
	s.stopConsumer()
	var err error
	select {
	case <-s.consumerDone:
	case <-ctx.Done():
		err = fmt.Errorf("consumer did not stop: %w", ctx.Err())
	}
	err = errors.Join(err, s.health.Shutdown(ctx))
	if s.metricsSrv != nil {
		err = errors.Join(err, s.metricsSrv.Shutdown(ctx))
	}
	return err
}
