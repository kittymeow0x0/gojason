# gojason

Small JSON parsing and encoding helpers for Go.

## Install

```bash
go get github.com/kittymeow0x0/gojason@v0.6.0
```

## Usage

```go
package main

import (
	"fmt"
	"log"

	"github.com/kittymeow0x0/gojason"
)

func main() {
	var v map[string]any
	if err := gojason.Unmarshal([]byte(`{"ok":true,"n":2}`), &v); err != nil {
		log.Fatal(err)
	}
	fmt.Println(v["ok"], v["n"])

	out, err := gojason.Marshal(v)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(out))
}
```

## API

- `Parse(data []byte) (any, error)`
- `Marshal(v any) ([]byte, error)`
- `MarshalIndent(v any, prefix, indent string) ([]byte, error)`
- `Unmarshal(data []byte, v any) error`
- `Valid(data []byte) bool`
- `Compact`, `Indent`, `HTMLEscape`
- `Decoder` / `NewDecoder`
- `Encoder` / `NewEncoder`
