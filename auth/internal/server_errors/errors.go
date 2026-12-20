package server_errors

import "errors"

var (
	// ErrInvalidEmail - email не является корректным адресом
	ErrInvalidEmail = errors.New("email is not a valid address")
	// ErrPasswordTooShort - пароль короче models.MinPasswordLength символов (ФТ-1).
	// Число в тексте должно совпадать с константой, это проверяет тест в models
	ErrPasswordTooShort = errors.New("password must be at least 10 characters")
	// ErrPasswordTooLong - пароль длиннее models.MaxPasswordBytes байт
	ErrPasswordTooLong = errors.New("password must be at most 1024 bytes")
	// ErrEmailTaken - email уже зарегистрирован (ФТ-2)
	ErrEmailTaken = errors.New("email is already registered")
	// ErrUserNotFound - пользователя с таким email или id нет
	ErrUserNotFound = errors.New("user not found")
	// ErrInvalidCredentials - неверный email или пароль. Одна ошибка на оба случая,
	// чтобы не раскрывать, зарегистрирован ли адрес
	ErrInvalidCredentials = errors.New("invalid email or password")
	// ErrAccountDisabled - учётная запись заблокирована администратором
	ErrAccountDisabled = errors.New("account is disabled")
	// ErrInvalidRole - неизвестная роль
	ErrInvalidRole = errors.New("role must be one of: admin, user, reader, auditor")
	// ErrUnauthorized - access-токена нет, он невалиден или его пользователя больше нет
	ErrUnauthorized = errors.New("missing or invalid access token")
	// ErrForbidden - у роли пользователя нет нужного права
	ErrForbidden = errors.New("insufficient permissions")
	// ErrSelfModification - администратор пытается сменить себе роль или заблокировать
	// себя: так можно остаться без единого администратора
	ErrSelfModification = errors.New("you cannot change your own role or disable yourself")
	// ErrEmptyUpdate - в PATCH не передано ни одного изменяемого поля
	ErrEmptyUpdate = errors.New("at least one of role, disabled must be set")
)
