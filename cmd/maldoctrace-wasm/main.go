//go:build js && wasm

// Command maldoctrace-wasm is the WebAssembly build of MaldocTrace used by
// the browser version (web/). It registers a global "maldoctrace" object:
//
//	maldoctrace.version()                  -> {version, commit}
//	maldoctrace.hashes(bytes)              -> {md5, sha1, sha256}
//	maldoctrace.analyze(bytes, name, opts) -> Promise<{id, result}> (result: JSON string of webapi.Result)
//	maldoctrace.zip(id)                    -> Promise<Uint8Array> (recovered files, password "infected")
//	maldoctrace.release(id)                   frees a kept report
//
// bytes is a Uint8Array and opts a JSON string of webapi.Options. The work
// runs in a goroutine so the JavaScript event loop (and Go timers) keep
// running; the page calls it from a Web Worker.
package main

import (
	"context"
	"encoding/json"
	"sync"
	"syscall/js"
	"time"

	"github.com/debugactiveprocess/MaldocTrace/internal/webapi"
	"github.com/debugactiveprocess/MaldocTrace/report"
)

var (
	mu      sync.Mutex
	reports = map[int]*report.Report{}
	nextID  = 1
)

func bytesOf(v js.Value) []byte {
	b := make([]byte, v.Get("length").Int())
	js.CopyBytesToGo(b, v)
	return b
}

func object(m map[string]any) js.Value {
	o := js.Global().Get("Object").New()
	for k, v := range m {
		o.Set(k, v)
	}
	return o
}

// promise runs fn in a goroutine and settles a Promise with its result.
func promise(fn func() (any, error)) js.Value {
	var handler js.Func
	handler = js.FuncOf(func(this js.Value, args []js.Value) any {
		resolve, reject := args[0], args[1]
		go func() {
			defer handler.Release()
			defer func() {
				if p := recover(); p != nil {
					reject.Invoke(js.Global().Get("Error").New("internal error"))
				}
			}()
			v, err := fn()
			if err != nil {
				reject.Invoke(js.Global().Get("Error").New(err.Error()))
				return
			}
			resolve.Invoke(v)
		}()
		return nil
	})
	return js.Global().Get("Promise").New(handler)
}

func main() {
	api := js.Global().Get("Object").New()
	api.Set("version", js.FuncOf(func(this js.Value, args []js.Value) any {
		v, c := webapi.Version()
		return object(map[string]any{"version": v, "commit": c})
	}))
	api.Set("hashes", js.FuncOf(func(this js.Value, args []js.Value) any {
		h := webapi.HashesOf(bytesOf(args[0]))
		return object(map[string]any{"md5": h.MD5, "sha1": h.SHA1, "sha256": h.SHA256})
	}))
	api.Set("analyze", js.FuncOf(func(this js.Value, args []js.Value) any {
		data, name := bytesOf(args[0]), args[1].String()
		var opts webapi.Options
		if len(args) > 2 && args[2].Type() == js.TypeString && args[2].String() != "" {
			if err := json.Unmarshal([]byte(args[2].String()), &opts); err != nil {
				return promise(func() (any, error) { return nil, err })
			}
		}
		return promise(func() (any, error) {
			res, err := webapi.Analyze(context.Background(), data, name, opts, time.Now())
			if err != nil {
				return nil, err
			}
			out, err := json.Marshal(res)
			if err != nil {
				return nil, err
			}
			mu.Lock()
			id := nextID
			nextID++
			reports[id] = res.Report
			mu.Unlock()
			return object(map[string]any{"id": id, "result": string(out)}), nil
		})
	}))
	api.Set("zip", js.FuncOf(func(this js.Value, args []js.Value) any {
		id := args[0].Int()
		return promise(func() (any, error) {
			mu.Lock()
			r := reports[id]
			mu.Unlock()
			if r == nil {
				return nil, errUnknown
			}
			z, err := webapi.Zip(r, time.Now())
			if err != nil {
				return nil, err
			}
			u := js.Global().Get("Uint8Array").New(len(z))
			js.CopyBytesToJS(u, z)
			return u, nil
		})
	}))
	api.Set("release", js.FuncOf(func(this js.Value, args []js.Value) any {
		mu.Lock()
		delete(reports, args[0].Int())
		mu.Unlock()
		return nil
	}))
	js.Global().Set("maldoctrace", api)
	select {}
}

type unknownErr struct{}

func (unknownErr) Error() string { return "this report is no longer available; analyse the file again" }

var errUnknown = unknownErr{}
