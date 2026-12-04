package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "--version" || os.Args[1] == "-version") {
		fmt.Println("email-service v0.1.0")
		return
	}

	fmt.Println("email service: not yet implemented")
}
