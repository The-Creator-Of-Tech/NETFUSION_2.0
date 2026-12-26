# NetFusion report runtime

The Next App Router uses its own React rendering runtime. React-PDF 3.4.5
requires the locked React 18 peer, so the report template and the final
renderToBuffer call run entirely in this external Node-only package.

The editable report layout remains in src/lib/pdf/reportTemplate.tsx. Generate
reportTemplate.cjs with node vendor/verify-report-runtime.cjs --write using
the pinned TypeScript compiler, then rebuild the deterministic archive and
refresh its package-lock entry. The normal frontend build checks the generated
code against the source and verifies the actual installed package bytes.
