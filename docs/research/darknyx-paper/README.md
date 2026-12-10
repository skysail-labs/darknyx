# Darknyx research manuscript

[Read the manuscript PDF](darknyx.pdf)

This is the editable security-systems draft of *Darknyx: Attested Private Order
Matching with Proof-Enforced Pairwise Settlement*. It uses a venue-neutral
article layout and describes the implemented protocol at revision
`4c28b3432b57`. The manuscript derives its mechanisms from concrete failure
modes, states proposition-level security arguments, and keeps trusted matcher
policy separate from proof- and ledger-enforced custody.

## Source files

- [darknyx.tex](darknyx.tex) contains the manuscript, equations, tables, and
  pseudocode.
- [darknyx-anonymous.tex](darknyx-anonymous.tex) builds the double-blind variant
  with a neutral system name and anonymous PDF metadata.
- [figures.tex](figures.tex) contains the five editable TikZ figures.
- [references.bib](references.bib) contains the technical literature, standards,
  and internal evidence citations.
- [claim-evidence-ledger.md](claim-evidence-ledger.md) is the author-side
  security-claim review contract.
- [submission-campaign.md](submission-campaign.md) fixes the pre-submission
  measurement matrix and artifact requirements.

Compile from this directory with a current TeX Live installation:

`latexmk -pdf darknyx.tex`

The delivered PDF was built with Tectonic. To use Overleaf, upload the source
files to a blank project and select `darknyx.tex` or `darknyx-anonymous.tex` as
the main document.

## Before an external submission

1. Confirm the author list, order, affiliations, contact, and disclosure
   statement. The draft attributes the work to the project pending those
   decisions.
2. Run the pinned submission campaign described in the evaluation section and
   preserve the redacted per-run bundle. The September numbers are historical
   context only because their underlying traces are unavailable.
3. Check every proposition and trust-boundary statement with the protocol,
   circuit, transport, and client owners. Internal adversarial reviews are not
   a substitute for the independent circuit audit.
4. Select a venue template and clear the source, synthetic fixtures, and
   measurements for external artifact release. Appendix A locates the
   current internal sources.
