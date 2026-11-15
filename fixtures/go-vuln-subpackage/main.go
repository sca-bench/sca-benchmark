package main

import (
	"context"
	"fmt"
	"os"

	"github.com/jackc/pgx/v5/pgconn"
)

func main() {
	ctx := context.Background()
	conn, err := pgconn.Connect(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer conn.Close(ctx)

	pipeline := conn.StartPipeline(ctx)
	pipeline.SendQueryParams("select $1::text", [][]byte{[]byte("ok")}, nil, nil, nil)
	if err := pipeline.Sync(); err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	results, err := pipeline.GetResults()
	fmt.Println(results, err)
	pipeline.Close()
}
