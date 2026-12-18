package client

import (
	"context"
	"io"
	"sync"

	"nbsr.local/client/nbsr-go-client/internal/adapter"
)

type closeWriter interface{ CloseWrite() error }

func forwardBounded(ctx context.Context, application, secure io.ReadWriteCloser) error {
	return adapter.ForwardBounded(ctx, application, secure)
}

type onceReadWriteCloser struct {
	io.ReadWriteCloser
	once sync.Once
	err  error
}

func (value *onceReadWriteCloser) Close() error {
	value.once.Do(func() { value.err = value.ReadWriteCloser.Close() })
	return value.err
}

func (value *onceReadWriteCloser) CloseWrite() error {
	if writer, ok := value.ReadWriteCloser.(closeWriter); ok {
		return writer.CloseWrite()
	}
	return nil
}
