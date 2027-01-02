// Exercise the checkout module against a temporary, authenticated local dashboard.
package main

import (
	"context"
	"encoding/json"
	"os"

	sentinel "github.com/Rameshwor34/mcp-sentinel/sdks/go"
)

func main() {
	var in struct {
		URL   string
		Token string
		Cases []sentinel.PolicyCase
	}
	if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil {
		panic(err)
	}
	client, err := sentinel.NewClient(in.URL, in.Token)
	if err != nil {
		panic(err)
	}
	defer client.Close()
	report, err := client.CheckPolicy(context.Background(), in.Cases)
	if err != nil {
		panic(err)
	}
	if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
		panic(err)
	}
}
