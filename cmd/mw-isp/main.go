package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/A-L-L-A-H/mw-isp/internal/api"
	"github.com/A-L-L-A-H/mw-isp/internal/config"
	"github.com/A-L-L-A-H/mw-isp/internal/radiusd"
	"github.com/A-L-L-A-H/mw-isp/internal/store"
)

var version = "0.2.0-go"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Printf("mw-isp %s\n", version)
		return
	}

	cfg := config.Load()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := store.Open(ctx, cfg.DBDSN)
	if err != nil {
		log.Fatalf("store open failed: %v", err)
	}
	defer st.Close()

	rad := radiusd.NewService(st, cfg)
	if err := rad.Start(ctx); err != nil {
		log.Fatalf("radius start failed: %v", err)
	}
	log.Printf("radius listening auth=%s acct=%s", rad.LocalAuthAddr(), rad.LocalAcctAddr())

	apiSrv := &api.Server{Store: st, Cfg: cfg, Version: version}
	httpSrv := &http.Server{
		Addr:    cfg.HTTPAddr,
		Handler: apiSrv.Handler(),
	}
	go func() {
		log.Printf("http listening addr=%s", cfg.HTTPAddr)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("http server error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("shutting down mw-isp gracefully")
	shCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()
	_ = httpSrv.Shutdown(shCtx)
	_ = rad.Shutdown(shCtx)
}
