// Package audit - журнал событий безопасности.
//
// События пишутся тем же slog JSON-логгером, что и остальной лог сервиса, но
// всегда содержат поле event (имя события), client_ip и request_id. По полю
// event их отбирает подсистема мониторинга ИБ. Пароли и токены в события
// не попадают никогда.
package audit

import (
	"context"
	"log/slog"
	"strings"
	"unicode/utf8"

	"github.com/anAwesomeWave/simplified-vault/auth/internal/models"
)

// Имена событий
const (
	LoginSucceeded    = "auth.login.succeeded"
	LoginFailed       = "auth.login.failed"
	RegisterSucceeded = "auth.register.succeeded"
	AdminUserCreated  = "auth.admin.user_created"
	AdminUserUpdated  = "auth.admin.user_updated"
	AccessDenied      = "auth.access.denied"
	BootstrapAdmin    = "auth.bootstrap_admin"
)

type ctxKey int

const (
	clientIPKey ctxKey = iota
	requestIDKey
)

// WithRequest сохраняет в контексте id запроса и IP клиента для событий
func WithRequest(ctx context.Context, requestID, clientIP string) context.Context {
	ctx = context.WithValue(ctx, requestIDKey, requestID)
	return context.WithValue(ctx, clientIPKey, clientIP)
}

// ClientIP - IP клиента из контекста; пустая строка, если он неизвестен
func ClientIP(ctx context.Context) string {
	s, _ := ctx.Value(clientIPKey).(string)
	return s
}

// RequestID - id запроса из контекста
func RequestID(ctx context.Context) string {
	s, _ := ctx.Value(requestIDKey).(string)
	return s
}

// Log пишет событие безопасности. log == nil - событие не пишется (удобно в тестах)
func Log(ctx context.Context, log *slog.Logger, level slog.Level, event string, attrs ...slog.Attr) {
	if log == nil {
		return
	}
	all := make([]slog.Attr, 0, len(attrs)+3)
	all = append(all,
		slog.String("event", event),
		slog.String("client_ip", ClientIP(ctx)),
		slog.String("request_id", RequestID(ctx)),
	)
	all = append(all, attrs...)
	log.LogAttrs(ctx, level, event, all...)
}

// EmailForLog приводит email «как ввели» к виду для журнала: trim, нижний
// регистр и не больше models.MaxEmailLength символов, чтобы мусорный ввод
// не раздувал лог
func EmailForLog(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if utf8.RuneCountInString(s) <= models.MaxEmailLength {
		return s
	}
	return string([]rune(s)[:models.MaxEmailLength])
}
