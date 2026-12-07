package protocol

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

var ErrPeerClosed = errors.New("rpc peer connection closed")

type RequestHandler func(ctx context.Context, method string, params json.RawMessage) (any, *RpcError)
type NotificationHandler func(method string, params json.RawMessage)

// Peer multiplexes bidirectional JSON-RPC 2.0 requests, responses, and notifications
// over a single WebSocket connection.
type Peer struct {
	conn      *websocket.Conn
	writeMu   sync.Mutex
	pendingMu sync.Mutex
	pending   map[string]chan *RawFrame
	nextSeq   atomic.Uint64

	onRequest      RequestHandler
	onNotification NotificationHandler

	closedCh chan struct{}
	closeMu  sync.Once
}

func NewPeer(conn *websocket.Conn, onReq RequestHandler, onNotif NotificationHandler) *Peer {
	p := &Peer{
		conn:           conn,
		pending:        make(map[string]chan *RawFrame),
		onRequest:      onReq,
		onNotification: onNotif,
		closedCh:       make(chan struct{}),
	}
	return p
}

// Serve reads frames until the WebSocket closes, dispatching requests on goroutines
// so concurrent calls and nested callbacks never deadlock the read loop.
func (p *Peer) Serve(ctx context.Context) error {
	defer p.Close()
	for {
		_, data, err := p.conn.ReadMessage()
		if err != nil {
			return err
		}
		var frame RawFrame
		if err := json.Unmarshal(data, &frame); err != nil {
			_ = p.sendFrame(RawFrame{
				JSONRPC: JSONRPCVersion,
				ID:      json.RawMessage(`"invalid"`),
				Error:   &RpcError{Code: CodeParseError, Message: err.Error()},
			})
			continue
		}

		switch {
		case frame.IsRequest():
			reqCopy := frame
			go p.handleIncomingRequest(ctx, reqCopy)
		case frame.IsNotification():
			if p.onNotification != nil {
				p.onNotification(frame.Method, frame.Params)
			}
		case frame.IsResponse():
			key := NormalizeIDKey(frame.ID)
			p.pendingMu.Lock()
			ch, ok := p.pending[key]
			if ok {
				delete(p.pending, key)
			}
			p.pendingMu.Unlock()
			if ok {
				respCopy := frame
				ch <- &respCopy
			}
		}
	}
}

func (p *Peer) handleIncomingRequest(ctx context.Context, frame RawFrame) {
	if p.onRequest == nil {
		_ = p.sendFrame(RawFrame{
			JSONRPC: JSONRPCVersion,
			ID:      frame.ID,
			Error:   &RpcError{Code: CodeMethodNotFound, Message: "method not supported"},
		})
		return
	}
	res, rpcErr := p.onRequest(ctx, frame.Method, frame.Params)
	if rpcErr != nil {
		_ = p.sendFrame(RawFrame{
			JSONRPC: JSONRPCVersion,
			ID:      frame.ID,
			Error:   rpcErr,
		})
		return
	}
	rawRes, err := json.Marshal(res)
	if err != nil {
		_ = p.sendFrame(RawFrame{
			JSONRPC: JSONRPCVersion,
			ID:      frame.ID,
			Error:   &RpcError{Code: CodeInternalError, Message: err.Error()},
		})
		return
	}
	_ = p.sendFrame(RawFrame{
		JSONRPC: JSONRPCVersion,
		ID:      frame.ID,
		Result:  rawRes,
	})
}

func (p *Peer) Call(ctx context.Context, method string, params any, out any) error {
	select {
	case <-p.closedCh:
		return ErrPeerClosed
	default:
	}

	seq := p.nextSeq.Add(1)
	idStr := fmt.Sprintf("srv_%d", seq)
	rawID, _ := json.Marshal(idStr)
	key := NormalizeIDKey(rawID)

	rawParams, err := json.Marshal(params)
	if err != nil {
		return err
	}

	respCh := make(chan *RawFrame, 1)
	p.pendingMu.Lock()
	select {
	case <-p.closedCh:
		p.pendingMu.Unlock()
		return ErrPeerClosed
	default:
	}
	p.pending[key] = respCh
	p.pendingMu.Unlock()

	defer func() {
		p.pendingMu.Lock()
		delete(p.pending, key)
		p.pendingMu.Unlock()
	}()

	if err := p.sendFrame(RawFrame{
		JSONRPC: JSONRPCVersion,
		ID:      rawID,
		Method:  method,
		Params:  rawParams,
	}); err != nil {
		return err
	}

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-p.closedCh:
		return ErrPeerClosed
	case resp := <-respCh:
		if resp == nil {
			return ErrPeerClosed
		}
		if resp.Error != nil {
			return resp.Error
		}
		if out != nil && len(resp.Result) > 0 {
			return json.Unmarshal(resp.Result, out)
		}
		return nil
	}
}

func (p *Peer) Notify(method string, params any) error {
	rawParams, err := json.Marshal(params)
	if err != nil {
		return err
	}
	return p.sendFrame(RawFrame{
		JSONRPC: JSONRPCVersion,
		Method:  method,
		Params:  rawParams,
	})
}

func (p *Peer) sendFrame(frame RawFrame) error {
	data, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	_ = p.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	return p.conn.WriteMessage(websocket.TextMessage, data)
}

func (p *Peer) Close() {
	p.closeMu.Do(func() {
		close(p.closedCh)
		_ = p.conn.Close()
		p.pendingMu.Lock()
		for k, ch := range p.pending {
			close(ch)
			delete(p.pending, k)
		}
		p.pendingMu.Unlock()
	})
}

func (p *Peer) Done() <-chan struct{} {
	return p.closedCh
}
