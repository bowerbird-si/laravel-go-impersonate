package impersonate_test

import (
	"fmt"

	"github.com/bowerbird-si/laravel-go-impersonate"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	fmt.Println(impersonate.Version != "")
	// Output: true
}
