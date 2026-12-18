#!/usr/bin/env node
/**
 * conarium-countersign-verify — CLI entry for the offline VERAX countersign verifier.
 *
 * Always calls main(). A path compare against import.meta.url skipped main when
 * npm's bin link (a symlink on Unix, a different path through a junction) was
 * not the real file, and the process then exited 0 without reading the record.
 *
 * The checks live in countersign-verify-lib.mjs, next to this file. Neither
 * file imports src/. Running this entry is the supported command; the sibling
 * has to be beside it.
 */
import { main, setPqProbeFaultForTests } from './countersign-verify-lib.mjs'

// Test seam, same three values as bin/conarium-anchor-service.mjs. The probe
// itself does not read the environment. A fault can only make the probe fail:
// Ed25519 is still checked, and an unchecked PQ signature is reported
// unsupported-runtime. It is not reported as verified. hybrid-optional and
// hybrid-required still refuse that status. Any other value is ignored.
const probeFault = process.env.CONARIUM_PQ_PROBE_FAULT
if (probeFault === 'sign' || probeFault === 'verify' || probeFault === 'both') {
  setPqProbeFaultForTests(probeFault)
}

main().catch((err) => {
  console.error(`could not be checked: ${err.message}`)
  process.exit(15)
})
