## 1. Environment & Tooling
* **Go Version:** Target the version specified in `go.mod` (Go 1.23+). Leverage modern standard library packages (`log/slog`, `net/http` routing patterns, `slices`, `maps`, `errors.Join`) instead of third-party equivalents.
* **Verification:** Before concluding any task, you must run:
  * `go fmt ./...`
  * `go vet ./...`
  * `go test -race ./...`
  * `golangci-lint run` (if configured in the repository)
* **Dependencies:** Do not add new external dependencies to `go.mod` unless explicitly instructed. Prefer the standard library.

## 2. Project Layout
Follow the standard Go project layout. Do not invent new top-level directories:
* `cmd/<service>/`: Application entrypoints (`main.go`). Keep `main` minimal; wire dependencies, open the SQLite connection, run migrations, and call a `run(ctx)` function.
* `internal/`: Private application and domain code. All business logic, HTTP handlers, and SQLite repository implementations live here.
* `migrations/`: SQL migration files (numbered sequentially, e.g., `0001_init.sql`).
* `pkg/`: **Forbidden** unless explicitly requested. Default to `internal/`.

## 3. Core Idioms & Style
* **Simplicity:** Write clear, boring, readable Go. Avoid clever abstractions, reflection, and unnecessary generics.
* **Interfaces:** Accept interfaces, return concrete structs. Define small interfaces (1–3 methods) in the **consumer** package (e.g., HTTP handlers), not the SQLite repository package.
* **Context Propagation:** Pass `ctx context.Context` as the first parameter to all I/O, database, network, and long-running functions. Never store `context.Context` inside a struct.
* **Naming:** Follow Effective Go. Avoid stuttering (e.g., use `user.Store`, not `user.UserStore`).

## 4. Database & SQLite Rules
* **Standard Interface:** Use standard `database/sql` alongside the repository's existing SQLite driver (do not introduce ORMs like GORM).
* **Context Methods:** Exclusively use context-aware query methods (`QueryContext`, `QueryRowContext`, `ExecContext`, `BeginTx`). Never use non-context methods (`Query`, `Exec`).
* **Resource Cleanup:** Always `defer rows.Close()` immediately after checking the error from `QueryContext`, and always check `rows.Err()` after iterating.
* **Concurrency & Pragmas:** SQLite allows only one writer at a time. Configure connection limits appropriately (e.g., `SetMaxOpenConns(1)` for write-heavy workloads or separate read/write pools) and ensure WAL mode (`PRAGMA journal_mode=WAL;`), foreign keys (`PRAGMA foreign_keys=ON;`), and a busy timeout (`PRAGMA busy_timeout=5000;`) are set on initialization.
* **SQL Hygiene:** Use parameterized queries (`?` or named parameters) exclusively. Never concatenate user input into SQL strings. Keep SQL queries in `internal/store/` (or generated via `sqlc` if present).

## 5. Logging (`log/slog`)
* **Standard Library Only:** Use `log/slog` exclusively for all logging. Do not use `fmt.Println`, `fmt.Printf`, or the legacy `log` package.
* **Context-Aware Logging:** Always use context-aware logging methods (`slog.InfoContext`, `slog.WarnContext`, `slog.ErrorContext`, `slog.DebugContext`) to preserve request/trace IDs.
* **Structured Key-Value Pairs:** Pass structured attributes using typed `slog` helpers (`slog.String("user_id", id)`, `slog.Int("status", code)`, `slog.Any("err", err)`). Do not format values into the log message string (`fmt.Sprintf`).
* **Dependency Injection:** Inject `*slog.Logger` into constructors rather than relying solely on the global `slog.Default()`.

## 6. Error Handling
* **Explicit Checks:** Never ignore errors using `_`. Handle every error or explicitly document why it is safe to ignore (such as `tx.Rollback()` after a commit check).
* **Wrapping:** Wrap errors with context using `fmt.Errorf("action description: %w", err)`. Do not capitalize error strings or end them with punctuation.
* **Inspection:** Always use `errors.Is` and `errors.As` to inspect errors (e.g., checking `errors.Is(err, sql.ErrNoRows)`). Never compare error strings.
* **No Panics:** Never use `panic` in application or library code. Reserve `panic` strictly for unrecoverable startup failures in `cmd/`.

## 7. Concurrency & Lifecycle
* **Goroutine Ownership:** Never spawn a fire-and-forget goroutine (`go fn()`). Every goroutine must have a clear owner, a cancellation mechanism (`context.Context`), and a synchronization point (`sync.WaitGroup` or `errgroup.Group`) to wait for exit.
* **Graceful Shutdown:** Listen for OS signals (`SIGINT`, `SIGTERM`), stop accepting new HTTP requests via `srv.Shutdown(ctx)`, wait for background workers to finish, and close the `*sql.DB` handle cleanly before exiting.
* **Data Races:** Protect shared in-memory state with `sync.Mutex`. Never hold a mutex lock across SQLite queries or network I/O.

## 8. HTTP Server & Configuration
* **Explicit Timeouts:** Never use `http.ListenAndServe` or `http.DefaultClient` directly. Always instantiate `http.Server` and `http.Client` with explicit `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, and `IdleTimeout`.
* **Routing:** Use standard `net/http.ServeMux` (with Go 1.22+ method and path parameter patterns like `GET /users/{id}`) unless a router is already established in `go.mod`.
* **Configuration:** Parse configuration (environment variables/flags) once at startup in `cmd/`. Inject configuration values into constructors; never call `os.Getenv` inside `internal/` packages.

## 9. Testing Standards
* **In-Memory SQLite:** For repository tests, use an isolated in-memory SQLite database (`file::memory:?cache=shared` or `:memory:` per test) with migrations applied, rather than mocking `database/sql`.
* **Table-Driven Tests:** Write table-driven tests using `t.Run` for unit and integration tests.
* **Test Helpers:** Call `t.Helper()` at the start of all test helper functions and use `t.Cleanup()` to close test databases.
* **Isolation:** Unit tests must not make external network calls or rely on global state.

## Git History
- Keep the git history as clean as possible.
- Split work into commits by the kind of change, and don't mix kinds in one commit:
  - Refactoring: changes the structure of the code without changing behavior. Existing tests should pass with at most mechanical changes, such as renames or updated signatures.
  - Cleanup: removes dead code, unused includes or redundant checks, or fixes style, without changing behavior.
  - Preparation: adds functions, types or parameters that a later commit needs, with their tests, without changing existing behavior.
  - Test coverage: adds tests for existing behavior.
  - Behavior change: a feature or bug fix, with its tests. Make one behavior change per commit.
- If you're unsure whether a change affects behavior, treat it as a behavior change.
- Put refactoring, cleanup, preparation and test coverage commits before the behavior change they support. The behavior change commit should then be small, and its test diff should show exactly which expectations changed.
- Start the subject line with `Refactor:` for refactoring commits and `Cleanup:` for cleanup commits.
- Put unrelated cleanup you notice along the way in its own commit, or leave it out. Don't fold it into a feature commit.
- Don't reformat code you haven't otherwise changed.
- If you don't commit yourself, hand the work over in the same order, one commit's worth at a time.
- Avoid unnecessary churn, including changing the same code multiple times in a branch when a cleaner edit is possible.
- Prefer changes that read like a clean transformation from the original state to the desired result.
- When creating a series of commits, keep each commit coherent, buildable, and with the relevant tests passing when practical.
- When asked to write commit messages, explain why the change was made in the context of a feature or bug fix, not just what changed.