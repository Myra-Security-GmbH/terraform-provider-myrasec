package myrasec

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/Myra-Security-GmbH/myrasec-go/v2"
)

// settingsWriteAttempts is how often a write of settings is sent at most.
const settingsWriteAttempts = 3

// settingsWriteRetryWait is the wait before the second attempt of a write of settings. The
// wait before the third attempt is twice as long. It is a variable so that the tests do not
// have to wait.
var settingsWriteRetryWait = time.Second

// retrySettingsWrite sends a write of the settings of a subdomain or of a tag and repeats it
// when the API answers with HTTP 500. Such answers were seen for writes of settings that ran
// while Terraform wrote other objects of the same subdomain or tag. The write sets every
// setting to an absolute value, so a repeated write applies nothing twice. The API client
// repeats such an answer for reads only. Every other error ends the write at once.
//
// write gets a context that marks its request as a write of settings. The provider sends
// such a write alone, see writeOrder, so the writes of the same run do not cause that answer.
// The repeat remains for the writes of other clients of the API.
//
// level names the subdomain or the tag in the log. When the context ends during the wait,
// the write ends with the answer of the API. A repeated attempt that gets no answer at all,
// for example because the context ended, is reported together with the answer that caused
// the repeat.
func retrySettingsWrite(ctx context.Context, level string, write func(ctx context.Context) error) error {
	var serverError error
	writeCtx := asSettingsWrite(ctx)

	for attempt := 1; ; attempt++ {
		err := write(writeCtx)
		if err == nil {
			return nil
		}

		var apiErr *myrasec.APIError
		answered := errors.As(err, &apiErr)
		if !answered && serverError != nil {
			return fmt.Errorf("%w (attempt %d got no answer: %v)", serverError, attempt, err)
		}
		if !answered || apiErr.StatusCode != http.StatusInternalServerError || attempt >= settingsWriteAttempts {
			return err
		}
		serverError = err

		select {
		case <-ctx.Done():
			return err
		case <-time.After(time.Duration(attempt) * settingsWriteRetryWait):
		}
		log.Printf("[WARN] The API answered the write of the settings of %s with HTTP 500 (%v), attempt %d of %d follows", level, err, attempt+1, settingsWriteAttempts)
	}
}
