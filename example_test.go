package impersonate_test

import (
	"context"
	"fmt"

	"github.com/bowerbird-si/laravel-go-impersonate"
	"github.com/bowerbird-si/laravel-go-impersonate/impersonatetest"
)

// The quick start: demonstrates taking and leaving impersonation with the
// framework-free core manager.
func Example() {
	ctx := context.Background()
	admin := &impersonatetest.User{
		ID:           "1",
		Name:         "Admin",
		PasswordHash: "$2y$10$synthetic-admin-hash",
		AllowTake:    true,
		AllowTarget:  false,
	}
	member := &impersonatetest.User{ID: "2", Name: "Member", AllowTake: false, AllowTarget: true}

	webGuard := impersonatetest.NewGuard("web", admin, member)
	webGuard.Login(admin)

	sess := impersonatetest.NewSession()
	mgr, err := impersonate.NewManager(
		impersonate.DefaultConfig(),
		sess,
		impersonatetest.NewGuardRegistry(webGuard),
	)
	if err != nil {
		panic(err)
	}

	if err := mgr.Take(ctx, admin, member, "web"); err != nil {
		panic(err)
	}
	fmt.Printf("impersonating=%v active=%s\n", mgr.IsImpersonating(), webGuard.User(ctx).AuthIdentifier())

	if err := mgr.Leave(ctx); err != nil {
		panic(err)
	}
	fmt.Printf("impersonating=%v active=%s\n", mgr.IsImpersonating(), webGuard.User(ctx).AuthIdentifier())
	// Output:
	// impersonating=true active=2
	// impersonating=false active=1
}
