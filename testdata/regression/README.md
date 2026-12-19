# Regression corpus

Synthetic inputs, one per technique, with a golden file next to each one. The
test is `TestRegressionCorpus` in `regression_corpus_test.go` (`#40`).

A golden file pins what the analyzer reports for that input: verdict, risk
score, status, format, macro state, static finding kinds, command lines, the
decoded payloads with their content, the files written or embedded (path, type
and SHA-256), the indicator list (`type value`, sorted), and the same fields
for every file found inside (`children`).

Real samples never go in here — every input is hand-written or neutralised.

## Adding an input

1. Add the file, named after the technique
   (`rtf_equation_destination_junk.rtf`). A text input is written by hand in
   this directory. A binary one (a workbook, a shortcut, a ZIP) is built by a
   function in `corpusInputs` (`regression_inputs_test.go`), so that what is
   in it can be reviewed; the test checks that the committed file is what the
   function builds.
2. Add the name to `corpusShows` (`regression_corpus_test.go`) with what its
   golden file must hold: the finding, command or address that only appears
   when the technique is handled.
3. Generate the files:

   ```
   go test -run TestRegressionInputs -update .
   go test -run TestRegressionCorpus -update .
   ```

4. Read the new `.golden.json` and check that it is the result you expect.
   A wrong golden file freezes a wrong behaviour.

The input has to exercise the technique it is named after: check that the
golden file shows the finding, command or payload that technique produces. A
useful test is to break the matching code in the engine and see the corpus
fail.

The root `.gitignore` excludes Office documents and `.bin` files so samples are
never committed by accident; this directory is the exception.

## When a golden file changes

A diff in a `.golden.json` means the engine's result changed for that input.
Decide whether the new result is the better one. If it is, refresh the file with
the `-update` flag and say in the commit message why the verdict moved. If it
is not, fix the engine.
