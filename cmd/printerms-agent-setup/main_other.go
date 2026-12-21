//go:build !windows

package main

import "fmt"

func main() {
	fmt.Println("PrinterMS Agent Setup is available only for Windows amd64.")
}
