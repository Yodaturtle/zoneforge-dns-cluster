package i18n

import (
	"context"
	"errors"
	"strings"
)

// Error is an error whose text comes from the language pack. It serves fixed
// errors that are declared once and compared with errors.Is; their text is
// resolved only when somebody reads it.
type Error struct {
	key string
}

// NewError returns an error with the text of key.
func NewError(key string) *Error {
	return &Error{key: key}
}

// Error returns the text in the default language.
func (e *Error) Error() string {
	return T(e.key)
}

// ErrorText returns the text of err in the language of ctx. An Error in the
// chain is resolved in that language; words a wrapper put around it stay as
// they are. Every other error answers with its own text.
func ErrorText(ctx context.Context, err error) string {
	if err == nil {
		return ""
	}
	text := err.Error()
	var localized *Error
	if !errors.As(err, &localized) {
		return text
	}
	return strings.Replace(text, localized.Error(), TC(ctx, localized.key), 1)
}
