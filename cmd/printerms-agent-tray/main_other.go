//go:build !windows

package main

import "fmt"

func main() {
	fmt.Println("The PrinterMS Agent tray icon is available only for Windows.")
}
