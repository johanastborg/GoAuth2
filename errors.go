package goauth2

import (
	"errors"
	"fmt"
	"net/http"
)

// ErrNotFound is returned by Store implementations when an entity does not exist or has expired.
var ErrNotFound = errors.New("goauth2: entity not found")

// OAuthError represents an OAuth 2.0 protocol error response (RFC 6749 Section 5.2).
type OAuthError struct {
	Code        string `json:"error"`
	Description string `json:"error_description,omitempty"`
	URI         string `json:"error_uri,omitempty"`
	StatusCode  int    `json:"-"`
}

// Error implements the error interface.
func (e *OAuthError) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Description)
	}
	return e.Code
}

// WithDescription returns a shallow copy of the OAuthError with a custom description.
func (e *OAuthError) WithDescription(desc string) *OAuthError {
	cp := *e
	cp.Description = desc
	return &cp
}

var (
	ErrInvalidRequest = &OAuthError{
		Code:        "invalid_request",
		Description: "The request is missing a required parameter or is otherwise malformed.",
		StatusCode:  http.StatusBadRequest,
	}
	ErrInvalidClient = &OAuthError{
		Code:        "invalid_client",
		Description: "Client authentication failed.",
		StatusCode:  http.StatusUnauthorized,
	}
	ErrInvalidGrant = &OAuthError{
		Code:        "invalid_grant",
		Description: "The provided authorization grant or refresh token is invalid, expired, or revoked.",
		StatusCode:  http.StatusBadRequest,
	}
	ErrUnauthorizedClient = &OAuthError{
		Code:        "unauthorized_client",
		Description: "The authenticated client is not authorized to use this authorization grant type.",
		StatusCode:  http.StatusBadRequest,
	}
	ErrUnsupportedGrantType = &OAuthError{
		Code:        "unsupported_grant_type",
		Description: "The authorization grant type is not supported by the authorization server.",
		StatusCode:  http.StatusBadRequest,
	}
	ErrInvalidScope = &OAuthError{
		Code:        "invalid_scope",
		Description: "The requested scope is invalid, unknown, or malformed.",
		StatusCode:  http.StatusBadRequest,
	}
	ErrAccessDenied = &OAuthError{
		Code:        "access_denied",
		Description: "The resource owner or authorization server denied the request.",
		StatusCode:  http.StatusForbidden,
	}
	ErrUnsupportedResponseType = &OAuthError{
		Code:        "unsupported_response_type",
		Description: "The authorization server does not support obtaining an authorization code using this method.",
		StatusCode:  http.StatusBadRequest,
	}
	ErrServerError = &OAuthError{
		Code:        "server_error",
		Description: "The authorization server encountered an unexpected condition.",
		StatusCode:  http.StatusInternalServerError,
	}
)
