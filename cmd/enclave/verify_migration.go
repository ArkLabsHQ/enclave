package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/ArkLabsHQ/enclave/client"
	"github.com/spf13/cobra"
)

// migrationWalkReport is the --json output: every generation reached, genesis
// first, and every failed check. Empty lists are [], not null.
type migrationWalkReport struct {
	Generations []generationReport `json:"generations"`
	Failures    []string           `json:"failures"`
}

// generationReport is one generation's verified intent log and what it resolves to.
type generationReport struct {
	PCR0      string                  `json:"pcr0"`
	Records   []migrationRecordReport `json:"records"`
	Handoffs  []handoffReport         `json:"handoffs"`
	Pending   *migrationRecordReport  `json:"pending"`
	Ambiguous []migrationRecordReport `json:"ambiguous"`
	Ignored   []string                `json:"ignored"`
}

// handoffReport is a finalised handoff and the request it stood on.
type handoffReport struct {
	Request   migrationRecordReport `json:"request"`
	Finalised migrationRecordReport `json:"finalised"`
}

// migrationRecordReport is a verified intent record without its attestation.
type migrationRecordReport struct {
	Sequence    uint64    `json:"sequence"`
	Action      string    `json:"action"`
	TargetPCR0  string    `json:"target_pcr0"`
	PublishedAt time.Time `json:"published_at"`
	AttestedAt  time.Time `json:"attested_at"`
}

func newVerifyMigrationCommand() *cobra.Command {
	var (
		baseURL     string
		expectedPCR string
		genesisPCR0 string
		skipCOSE    bool
		minCooldown time.Duration
		jsonOutput  bool
	)

	cmd := &cobra.Command{
		Use:   "verify-migration",
		Short: "Verify an enclave's attested migration history",
		Long: `Walks every handoff from --genesis-pcr0: fetches the genesis migration intent
log from GET /enclave/v1/migration, then the log of every generation it handed
off to, and so on, all as signed responses. Verifies each record's attestation
by the generation that wrote it, resolves each log by the runtime's rules,
checks that every finalised handoff waited --min-cooldown after its request,
and requires the enclave at --expected-pcr0 to be reached. Reports every
migration handed off and any migration still pending, as one JSON object on
stdout with --json.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runVerifyMigration(cmd, verifyMigrationOptions{
				baseURL:     baseURL,
				expectedPCR: expectedPCR,
				genesisPCR0: genesisPCR0,
				skipCOSE:    skipCOSE,
				minCooldown: minCooldown,
				jsonOutput:  jsonOutput,
			})
		},
	}
	cmd.Flags().StringVar(&baseURL, "base-url", "", "enclave HTTPS base URL (required)")
	cmd.Flags().StringVar(&expectedPCR, "expected-pcr0", "", "expected PCR0 hex value (required)")
	cmd.Flags().
		StringVar(&genesisPCR0, "genesis-pcr0", "", "PCR0 of the deployment's genesis (required)")
	cmd.Flags().
		BoolVar(&skipCOSE, "insecure-skip-cose-verify", false,
			"skip COSE Sign1 + AWS Nitro root chain verification (QEMU/local test only)")
	cmd.Flags().
		DurationVar(&minCooldown, "min-cooldown", 24*time.Hour,
			"least attested time between a request and its finalised handoff")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "print the walk as JSON on stdout")
	_ = cmd.MarkFlagRequired("base-url")
	_ = cmd.MarkFlagRequired("expected-pcr0")
	_ = cmd.MarkFlagRequired("genesis-pcr0")
	return cmd
}

type verifyMigrationOptions struct {
	baseURL     string
	expectedPCR string
	genesisPCR0 string
	skipCOSE    bool
	minCooldown time.Duration
	jsonOutput  bool
}

func runVerifyMigration(cmd *cobra.Command, opts verifyMigrationOptions) error {
	if opts.skipCOSE {
		fmt.Fprintln(
			os.Stderr,
			"WARNING: skipping attestation COSE signature and AWS Nitro root chain verification — QEMU/local test only",
		)
	}

	c, err := client.New(opts.baseURL, client.Options{
		ExpectedPCR0:           opts.expectedPCR,
		InsecureSkipCOSEVerify: opts.skipCOSE,
		SignedResponses:        true,
	})
	if err != nil {
		return err
	}
	// Every record's attestation names the intent bucket.
	var info struct {
		MigrationIntentBucket string `json:"migration_intent_bucket"`
	}
	if err := getVerifiedJSON(cmd.Context(), c, "/enclave/v1/info", &info); err != nil {
		return err
	}
	fetch := func(ctx context.Context, pcr0 string) (client.MigrationGeneration, error) {
		var generation client.MigrationGeneration
		err := getVerifiedJSON(ctx, c, "/enclave/v1/migration?pcr0="+pcr0, &generation)
		return generation, err
	}

	walk := client.WalkHandoffs(
		cmd.Context(), fetch, info.MigrationIntentBucket, opts.genesisPCR0, opts.expectedPCR,
		client.MigrationVerifyOptions{
			MinCooldown:            opts.minCooldown,
			InsecureSkipCOSEVerify: opts.skipCOSE,
		},
	)
	if opts.jsonOutput {
		if err := json.NewEncoder(os.Stdout).Encode(newMigrationWalkReport(walk)); err != nil {
			return fmt.Errorf("encode migration walk: %w", err)
		}
	} else {
		printMigrationWalk(walk)
	}
	if len(walk.Failures) > 0 {
		return fmt.Errorf("%d migration checks failed", len(walk.Failures))
	}
	return nil
}

// printMigrationWalk prints one line per record, finding and failure, then a summary.
func printMigrationWalk(walk client.HandoffWalk) {
	var records, handoffs, pending, ignored int
	for _, generation := range walk.Generations {
		for _, err := range generation.Ignored {
			fmt.Printf("%s: ignored a record that does not verify: %v\n", generation.PCR0, err)
		}
		for _, record := range generation.Records {
			fmt.Printf("%s: record %d %s %s, attested %s\n", generation.PCR0, record.Sequence,
				record.Action, record.TargetPCR0, record.AttestedAt.Format(time.RFC3339))
		}
		for _, handoff := range generation.Handoffs {
			fmt.Printf(
				"%s: handed off to %s, requested %s (sequence %d), finalised %s (sequence %d)\n",
				generation.PCR0, handoff.Finalised.TargetPCR0,
				handoff.Request.AttestedAt.Format(time.RFC3339), handoff.Request.Sequence,
				handoff.Finalised.AttestedAt.Format(time.RFC3339), handoff.Finalised.Sequence,
			)
		}
		if request := generation.Pending; request != nil {
			fmt.Printf(
				"%s: pending migration to %s, requested %s (sequence %d), "+
					"neither finalised nor aborted\n",
				generation.PCR0, request.TargetPCR0,
				request.AttestedAt.Format(time.RFC3339), request.Sequence,
			)
			pending++
		}
		for _, record := range generation.Ambiguous {
			fmt.Printf("%s: tied %s for %s at sequence %d blocks any handoff until an abort\n",
				generation.PCR0, record.Action, record.TargetPCR0, record.Sequence)
		}
		records += len(generation.Records)
		handoffs += len(generation.Handoffs)
		ignored += len(generation.Ignored)
	}
	for _, failure := range walk.Failures {
		fmt.Printf("failed: %v\n", failure)
	}
	fmt.Printf(
		"verified %d records across %d generations: "+
			"%d handed off, %d pending, %d ignored, %d failed\n",
		records, len(walk.Generations), handoffs, pending, ignored, len(walk.Failures),
	)
}

// newMigrationWalkReport converts walk to the --json output.
func newMigrationWalkReport(walk client.HandoffWalk) migrationWalkReport {
	report := migrationWalkReport{
		Generations: make([]generationReport, 0, len(walk.Generations)),
		Failures:    errorMessages(walk.Failures),
	}
	for _, generation := range walk.Generations {
		generationJSON := generationReport{
			PCR0:      generation.PCR0,
			Records:   newMigrationRecordReports(generation.Records),
			Handoffs:  make([]handoffReport, 0, len(generation.Handoffs)),
			Ambiguous: newMigrationRecordReports(generation.Ambiguous),
			Ignored:   errorMessages(generation.Ignored),
		}
		for _, handoff := range generation.Handoffs {
			generationJSON.Handoffs = append(generationJSON.Handoffs, handoffReport{
				Request:   newMigrationRecordReport(handoff.Request),
				Finalised: newMigrationRecordReport(handoff.Finalised),
			})
		}
		if generation.Pending != nil {
			pending := newMigrationRecordReport(*generation.Pending)
			generationJSON.Pending = &pending
		}
		report.Generations = append(report.Generations, generationJSON)
	}
	return report
}

// newMigrationRecordReports converts records, [] when there are none.
func newMigrationRecordReports(records []client.VerifiedMigrationRecord) []migrationRecordReport {
	reports := make([]migrationRecordReport, 0, len(records))
	for _, record := range records {
		reports = append(reports, newMigrationRecordReport(record))
	}
	return reports
}

func newMigrationRecordReport(record client.VerifiedMigrationRecord) migrationRecordReport {
	return migrationRecordReport{
		Sequence:    record.Sequence,
		Action:      record.Action,
		TargetPCR0:  record.TargetPCR0,
		PublishedAt: record.PublishedAt,
		AttestedAt:  record.AttestedAt,
	}
}

// errorMessages returns each error's message, [] when there are none.
func errorMessages(errs []error) []string {
	messages := make([]string, 0, len(errs))
	for _, err := range errs {
		messages = append(messages, err.Error())
	}
	return messages
}

// getVerifiedJSON fetches path as a verified, signed response and decodes its body.
func getVerifiedJSON(ctx context.Context, c *client.Client, path string, out any) error {
	resp, err := c.Get(ctx, path)
	if err != nil {
		return fmt.Errorf("verified request %s: %w", path, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d: %s", path, resp.StatusCode, resp.Body)
	}
	if err := json.Unmarshal(resp.Body, out); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	return nil
}
