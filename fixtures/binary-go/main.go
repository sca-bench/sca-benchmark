package main

import "github.com/spf13/cobra"

func main() {
	root := &cobra.Command{Use: "scab-binary-go", Short: "benchmark fixture"}
	_ = root.Execute()
}
