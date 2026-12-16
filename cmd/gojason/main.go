package main

import (
	"fmt"
	"os"

	"github.com/kittymeow0x0/gojason"
)

func main() {
	d := gojason.NewDecoder(os.Stdin)
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	e := gojason.NewEncoder(os.Stdout)
	e.SetIndent("", "  ")
	if err := e.Encode(v); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
