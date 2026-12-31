package cmd

import (
	"github.com/cerberauth/x/cobrax/catalog"
	"github.com/spf13/cobra"

	"github.com/cerberauth/baasguard/findings"
	"github.com/cerberauth/baasguard/scan"
)

func newCatalogCommand() *cobra.Command {
	engine, err := scan.NewEngine()
	if err != nil {
		panic(err)
	}
	return catalog.NewCommand(catalog.New(name, engine, catalog.Findings(findings.Catalog)...))
}
