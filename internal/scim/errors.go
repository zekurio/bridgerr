package scim

import (
	"fmt"
	"net/http"
	"strconv"
)

// scimType values of RFC 7644 §3.12.
const (
	scimTypeInvalidFilter = "invalidFilter"
	scimTypeUniqueness    = "uniqueness"
	scimTypeMutability    = "mutability"
	scimTypeInvalidSyntax = "invalidSyntax"
	scimTypeInvalidPath   = "invalidPath"
	scimTypeNoTarget      = "noTarget"
	scimTypeInvalidValue  = "invalidValue"
)

// httpError is an error the handler reports as a SCIM error response.
type httpError struct {
	status   int
	scimType string
	detail   string
}

func (e *httpError) Error() string {
	return fmt.Sprintf("%d %s: %s", e.status, e.scimType, e.detail)
}

func badRequest(scimType, format string, args ...any) *httpError {
	return &httpError{status: http.StatusBadRequest, scimType: scimType, detail: fmt.Sprintf(format, args...)}
}

func errorBody(e *httpError) map[string]any {
	body := map[string]any{
		"schemas": []any{SchemaError},
		"status":  strconv.Itoa(e.status),
	}
	if e.scimType != "" {
		body["scimType"] = e.scimType
	}
	if e.detail != "" {
		body["detail"] = e.detail
	}
	return body
}
