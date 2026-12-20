package notification

// Результаты обработки событий и отправки писем - значения метки result
const (
	// ResultHandled - событие обработано, все письма отправлены
	ResultHandled = "handled"
	// ResultInvalid - событие некорректно или неизвестного типа, уходит в DLQ
	ResultInvalid = "invalid"
	// ResultFailed - для события: обработка не завершилась (SMTP отверг письмо
	// или сервис останавливается); для письма: SMTP окончательно отверг письмо
	ResultFailed = "failed"
	// ResultSent - письмо принято SMTP-сервером
	ResultSent = "sent"
	// ResultRetry - временная ошибка SMTP, отправка будет повторена
	ResultRetry = "retry"
)

// Metrics принимает результаты работы usecase для экспорта в Prometheus.
// Реализация - internal/metrics; usecase без метрик получает пустую реализацию
type Metrics interface {
	// EventProcessed учитывает событие: eventType - тип из сообщения (может быть
	// пустым или неизвестным), result - ResultHandled, ResultInvalid или ResultFailed
	EventProcessed(eventType, result string)
	// EmailAttempted учитывает попытку отправки письма: ResultSent, ResultRetry или ResultFailed
	EmailAttempted(result string)
}
