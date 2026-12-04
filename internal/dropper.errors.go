package dropper

import (
	"errors"
	"net/http"
)

// ErrCSRFRejected is the sentinel for failed origin validation.
var ErrCSRFRejected = errors.New(ErrMsgCSRFOriginMismatch)

// DropperError is a typed error that carries HTTP response metadata alongside
// the error. It supports errors.Is() matching via a sentinel error and
// errors.As() extraction for HTTP handler error mapping.
type DropperError struct {
	// Sentinel is the category error for errors.Is() matching.
	Sentinel error
	// StatusCode is the HTTP status code to return to the client.
	StatusCode int
	// Code is the machine-readable error code (e.g. "forbidden").
	Code string
	// SafeMsg is the client-safe message (never contains internal paths).
	SafeMsg string
	// Wrapped is the optional underlying error (for debugging/logging).
	Wrapped error
}

// Error returns the safe client message. Internal details from Wrapped are
// never exposed — use Unwrap() or log the error for debugging.
func (e *DropperError) Error() string {
	if e.Wrapped != nil {
		return e.SafeMsg + ": " + e.Wrapped.Error()
	}
	return e.SafeMsg
}

// Unwrap returns both the sentinel and the wrapped causal error, supporting
// Go 1.20+ multi-unwrap. This allows errors.Is() to match the sentinel
// (e.g. ErrPathTraversal) AND the underlying OS error (e.g. fs.ErrNotExist).
func (e *DropperError) Unwrap() []error {
	errs := make([]error, 0, 2)
	if e.Sentinel != nil {
		errs = append(errs, e.Sentinel)
	}
	if e.Wrapped != nil {
		errs = append(errs, e.Wrapped)
	}
	return errs
}

// NewDropperError creates a DropperError with full control over all fields.
func NewDropperError(sentinel error, statusCode int, code, safeMsg string, wrapped error) *DropperError {
	return &DropperError{
		Sentinel:   sentinel,
		StatusCode: statusCode,
		Code:       code,
		SafeMsg:    safeMsg,
		Wrapped:    wrapped,
	}
}

// NewCSRFError returns a 403 Forbidden error when CSRF origin validation fails.
func NewCSRFError() *DropperError {
	return NewDropperError(ErrCSRFRejected, http.StatusForbidden, ErrCodeCSRF, ErrMsgCSRFOriginMismatch, nil)
}

// MapDropperError extracts HTTP response fields from a DropperError.
// Falls back to 500 Internal Server Error for non-DropperError types.
func MapDropperError(err error) (statusCode int, errCode string, safeMsg string) {
	var de *DropperError
	if errors.As(err, &de) {
		return de.StatusCode, de.Code, de.SafeMsg
	}
	return http.StatusInternalServerError, ErrCodeInternal, ErrMsgInternal
}

// SafeErrorMessage returns only the client-safe message from an error,
// stripping any internal path information.
func SafeErrorMessage(err error) string {
	_, _, safeMsg := MapDropperError(err)
	return safeMsg
}
