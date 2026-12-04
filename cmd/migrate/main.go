package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: email-migrate <up|down>")
		os.Exit(2)
	}

	switch os.Args[1] {
	case "up", "down":
		fmt.Printf("email-migrate %s: not yet implemented\n", os.Args[1])
	default:
		fmt.Fprintf(os.Stderr, "unknown migration command: %s (use up or down)\n", os.Args[1])
		os.Exit(2)
	}
}
