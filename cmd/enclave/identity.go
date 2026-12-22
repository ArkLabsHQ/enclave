package main

import (
	"encoding/hex"
	"fmt"
	"os"

	"github.com/ArkLabsHQ/enclave/client"
	"github.com/spf13/cobra"
)

func newIdentityCommand() *cobra.Command {
	var (
		baseURL     string
		expectedPCR string
		skipCOSE    bool
	)

	cmd := &cobra.Command{
		Use:   "identity",
		Short: "Print an enclave's attested identity key",
		Long: `Fetches GET /enclave/v1/identity with a fresh nonce, verifies the attestation
and its PCR0, and prints the identity public key in hex. Other enclaves recognise
the deployment by this key, which an upgrade keeps: for a database, it is the
value of ENCLAVE_DATABASE_IDENTITY.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if skipCOSE {
				fmt.Fprintln(
					os.Stderr,
					"WARNING: skipping attestation COSE signature and AWS Nitro root chain verification — QEMU/local test only",
				)
			}
			c, err := client.New(baseURL, client.Options{
				ExpectedPCR0:           expectedPCR,
				InsecureSkipCOSEVerify: skipCOSE,
			})
			if err != nil {
				return err
			}
			identity, err := c.Identity(cmd.Context())
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), hex.EncodeToString(identity))
			return err
		},
	}
	cmd.Flags().StringVar(&baseURL, "base-url", "", "enclave HTTPS base URL (required)")
	cmd.Flags().StringVar(&expectedPCR, "expected-pcr0", "", "expected PCR0 hex value (required)")
	cmd.Flags().
		BoolVar(&skipCOSE, "insecure-skip-cose-verify", false,
			"skip COSE Sign1 + AWS Nitro root chain verification (QEMU/local test only)")
	_ = cmd.MarkFlagRequired("base-url")
	_ = cmd.MarkFlagRequired("expected-pcr0")
	return cmd
}
