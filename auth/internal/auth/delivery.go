package auth

import (
	"net/http"
)

type Handler interface {
	Register() http.HandlerFunc
	Login() http.HandlerFunc
	Health() http.HandlerFunc

	// Me - текущий пользователь по access-токену
	Me() http.HandlerFunc
	// ListRoles, ListUsers, CreateUser, UpdateUser - админский API (RBAC)
	ListRoles() http.HandlerFunc
	ListUsers() http.HandlerFunc
	CreateUser() http.HandlerFunc
	UpdateUser() http.HandlerFunc
}
