# Known pitfalls

*Back to the [README](../README.md).*

All of these were hit for real, and none of them produces a visible error. That is why
they are listed here.

**Never run `python app/LogLLM/train.py` directly.** Its main block overwrites the
production adapters **and** `test_lmd_split.csv`, that is, the model and the test split
on which everything was measured. Use the two scripts from the [detector reproducibility](../README.md#detector-reproducibility) section, which
write to another folder and refuse `resultados_lmd_final` as a destination.

**Two daemons at the same time silently destroy performance.** Each one loads LogLLM
(~6.7 GB); with gemma at 22.2 GB, the request exceeds 32 GB and the WDDM driver moves
part of the weights to shared RAM. Measured: generation dropped from 186.7 to **0.9
tok/s**, and an investigation went from 26 s to **89 minutes**, with zero errors in the
log. Ollama's `/api/ps` **lies** (it reports the requested allocation). The reliable
signal is `(Get-Counter '\GPU Process Memory(*)\Shared Usage')`: if `llama-server` has
anything above zero, it is already degraded. The `/settings` page has a single-instance
guard and detects orphaned processes.

**Ollama does not release VRAM on request.** Neither `keep_alive: 0` nor `ollama stop`
frees `llama-server.exe`, which starts again. To free the GPU before training you have
to terminate `ollama.exe`, `ollama app.exe` and `llama-server.exe`, and restore the
service afterwards.

**`eval.py` crashes on the Windows console** with `UnicodeEncodeError`: there is an
emoji in a `print` and the console is cp1252. Run it with
`PYTHONUTF8=1 PYTHONIOENCODING=utf-8`. The same applies to any script with accents or
symbols.

**The `.env` file does not tolerate a BOM.** PowerShell 5.1's `Out-File`/`Set-Content`
writes a BOM even with `-Encoding utf8`, and the `.env` reader treats it as part of the
first key. Edit it with `[IO.File]::WriteAllText` or through the `/settings` page.

**Files with `[` and `]` in their name** (the LMD CSVs) require `-LiteralPath` in
`Test-Path`/`Remove-Item`.

**Sessions that cross midnight** are split across two flight recorder JSONL files. Any
analysis has to read both.

**In short tests**, set `RCA_DRAIN_ON_EXIT=1` before Ctrl+C. Otherwise the
investigations left in the queue count as failures and the summary's recall is
penalized for no reason.
