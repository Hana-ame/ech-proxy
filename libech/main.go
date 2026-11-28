// libech/main.go
//
// Generic function-based C-shared library for ECH HTTPS requests (NO local HTTP server).
//
// Suitable for Android JNI (e.g. EhViewer), Flutter dart:ffi, C/C++, Python ctypes, etc.
// All requests go directly through echproxy/ech (DoH + Cloudflare ECH + TLS 1.3 + cert check).
//
// Build (Android arm64-v8a):
//   CGO_ENABLED=1 GOOS=android GOARCH=arm64 CC=aarch64-linux-android21-clang \
//     go build -buildmode=c-shared -trimpath -ldflags="-s -w" -o libech.so ./libech/
//
// Build (Linux amd64):
//   CGO_ENABLED=1 go build -buildmode=c-shared -trimpath -ldflags="-s -w" -o libech.so ./libech/

package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"fmt"
	"log"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"unsafe"

	cloudflare_ech "github.com/Hana-ame/ech-proxy/echproxy/ech"
)

var (
	initMu   sync.Mutex
	initing  bool
	initDone atomic.Bool
	initErr  atomic.Value
)

func guardPanic(where string) {
	if r := recover(); r != nil {
		log.Printf("PANIC in %s: %v\n%s", where, r, debug.Stack())
	}
}

//export ECHSetDohURL
func ECHSetDohURL(url *C.char) {
	defer guardPanic("ECHSetDohURL")
	if url == nil {
		return
	}
	cloudflare_ech.SetDohURL(C.GoString(url))
}

//export ECHSetDoHConfig
func ECHSetDoHConfig(host, bootstrapIP *C.char) {
	defer guardPanic("ECHSetDoHConfig")
	h := ""
	if host != nil {
		h = C.GoString(host)
	}
	ip := ""
	if bootstrapIP != nil {
		ip = C.GoString(bootstrapIP)
	}
	if h != "" {
		cloudflare_ech.SetDoHConfig(h, ip)
	}
}

//export ECHSetIPMode
func ECHSetIPMode(mode *C.char) {
	defer guardPanic("ECHSetIPMode")
	if mode == nil {
		return
	}
	cloudflare_ech.SetIPMode(C.GoString(mode))
}

//export ECHInit
func ECHInit() {
	defer guardPanic("ECHInit")
	if initDone.Load() {
		return
	}
	initMu.Lock()
	if initDone.Load() || initing {
		initMu.Unlock()
		return
	}
	initing = true
	initMu.Unlock()

	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("PANIC in ECHInit goroutine: %v\n%s", r, debug.Stack())
				initErr.Store(fmt.Sprintf("panic: %v", r))
				initMu.Lock()
				initing = false
				initMu.Unlock()
			}
		}()
		if err := cloudflare_ech.InitDefault(); err != nil {
			log.Printf("libech ECHInit error: %v", err)
			initErr.Store(err.Error())
			initMu.Lock()
			initing = false
			initMu.Unlock()
			return
		}
		initErr.Store("")
		initDone.Store(true)
		initMu.Lock()
		initing = false
		initMu.Unlock()
		log.Printf("libech ECHInit: ready")
	}()
}

//export ECHInitSync
func ECHInitSync() (ret C.int) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("PANIC in ECHInitSync: %v\n%s", r, debug.Stack())
			initErr.Store(fmt.Sprintf("panic: %v", r))
			ret = -1
		}
	}()
	if initDone.Load() {
		return 0
	}
	if err := cloudflare_ech.InitDefault(); err != nil {
		initErr.Store(err.Error())
		return -1
	}
	initErr.Store("")
	initDone.Store(true)
	return 0
}

//export ECHInitReady
func ECHInitReady() (ret C.int) {
	defer guardPanic("ECHInitReady")
	if initDone.Load() {
		return 1
	}
	if v := initErr.Load(); v != nil {
		if s, ok := v.(string); ok && s != "" {
			return -1
		}
	}
	return 0
}

//export ECHInitLastError
func ECHInitLastError() (out *C.char) {
	defer guardPanic("ECHInitLastError")
	if v := initErr.Load(); v != nil {
		if s, ok := v.(string); ok && s != "" {
			return C.CString(s)
		}
	}
	return nil
}

//export ECHDoRequest
func ECHDoRequest(
	reqJSON *C.char,
	reqBody *C.uchar,
	reqBodyLen C.int,
	outRespJSON **C.char,
	outRespBody **C.uchar,
	outRespBodyLen *C.int,
) (ret C.int) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("PANIC in ECHDoRequest: %v\n%s", r, debug.Stack())
			if outRespJSON != nil {
				*outRespJSON = C.CString(marshalResponseMeta(ResponseMeta{
					Error: fmt.Sprintf("panic: %v", r),
				}))
			}
			if outRespBody != nil {
				*outRespBody = nil
			}
			if outRespBodyLen != nil {
				*outRespBodyLen = 0
			}
			ret = -1
		}
	}()

	if outRespJSON != nil {
		*outRespJSON = nil
	}
	if outRespBody != nil {
		*outRespBody = nil
	}
	if outRespBodyLen != nil {
		*outRespBodyLen = 0
	}

	if reqJSON == nil {
		if outRespJSON != nil {
			*outRespJSON = C.CString(marshalResponseMeta(ResponseMeta{Error: "reqJSON is null"}))
		}
		return -1
	}

	var body []byte
	if reqBody != nil && reqBodyLen > 0 {
		body = C.GoBytes(unsafe.Pointer(reqBody), reqBodyLen)
	}

	meta, respBody, err := executeRequest(C.GoString(reqJSON), body, newDispatcher())
	if outRespJSON != nil {
		*outRespJSON = C.CString(marshalResponseMeta(meta))
	}
	if err != nil {
		return -1
	}
	if len(respBody) > 0 && outRespBody != nil && outRespBodyLen != nil {
		*outRespBody = (*C.uchar)(C.CBytes(respBody))
		*outRespBodyLen = C.int(len(respBody))
	}
	return 0
}

//export ECHFreeString
func ECHFreeString(s *C.char) {
	defer guardPanic("ECHFreeString")
	if s != nil {
		C.free(unsafe.Pointer(s))
	}
}

//export ECHFreeBytes
func ECHFreeBytes(p unsafe.Pointer) {
	defer guardPanic("ECHFreeBytes")
	if p != nil {
		C.free(p)
	}
}

//export ECHGetLogCount
func ECHGetLogCount() (ret C.int) {
	defer guardPanic("ECHGetLogCount")
	logMu.RLock()
	n := len(logBuffer)
	logMu.RUnlock()
	return C.int(n)
}

//export ECHGetLog
func ECHGetLog(i C.int) (out *C.char) {
	defer guardPanic("ECHGetLog")
	logMu.RLock()
	defer logMu.RUnlock()
	n := int(i)
	if n < 0 || n >= len(logBuffer) {
		return nil
	}
	return C.CString(logBuffer[n])
}

func main() {}
