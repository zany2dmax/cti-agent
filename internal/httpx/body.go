package httpx

import (
	"errors"
	"fmt"
	"io"
)

// ErrBodyTooLarge is returned by ReadBody when a response is longer than the
// caller's cap.
var ErrBodyTooLarge = errors.New("httpx: response body is over its size limit")

// ReadBody reads at most max bytes of a response body. A body longer than max
// returns ErrBodyTooLarge (wrapped) and nothing, rather than a silently cut
// body that would then fail to parse in a confusing way.
//
// io.ReadAll on a response body grows its buffer for as long as the other end
// keeps sending, so a broken or hostile endpoint (or anyone holding a
// certificate the host trusts for it) could drive the process out of memory
// within the client timeout (Prime threats 14508212, 14508213). Every read of
// an HTTP response in the shared clients goes through a cap; this is the one
// way to write it.
func ReadBody(r io.Reader, max int64) ([]byte, error) {
	if max < 0 {
		max = 0
	}
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%w (%d bytes)", ErrBodyTooLarge, max)
	}
	return b, nil
}
