## Git workflow

**Autonomy on an assigned task**: the agent carries the task through from start to finish without asking for intermediate confirmation. It does the following on its own, without waiting for approval:

- create a working branch from an up-to-date `origin/dev` (when the current branch is `main` or `dev`);
- commit step by step and push its working branch (including every later push);
- open the PR against `dev`, keep it up to date, fix its CI, address review comments;
- create, comment on and label issues (see below);
- make routine decisions: branch name, commit split, titles, labels, PR content.

It only stops to ask when the request is ambiguous enough to change the outcome, or for an action from the reserved list below.

**Reserved for the user**: merging into `dev` or `main`, committing or pushing directly to `dev` or `main`, force-pushing or rewriting already-pushed history, approving a PR, any action on production. A plain question or a requested analysis creates no branch, commit, PR or issue.

**Nothing left over**: an assigned task is carried through to the end. Anything blocked (permission denied, missing access) and non-essential is dropped and reported in one line; never leave the user a list of commands to run.

**Branch state before branching off**: `git fetch --prune`, then compare local and remote (`git worktree list`, `git branch -vv`). A local branch that is only behind is fast-forwarded; an unexplained divergence is reported before going further. Always branch from an up-to-date `origin/dev`.

**Language**: everything published on GitHub (commits, branches, PRs, issues, comments) is written in English.

**Branch protection**: `main` and `dev` are protected by a GitHub ruleset: changes go through a pull request, at least one approval is required, review conversations must be resolved, force-pushes and deletion are blocked. Do not try to work around it.

### Commits

- Follow **Conventional Commits** (Angular style): `type(scope): description`.
- Types: `feat`, `fix`, `refactor`, `chore`, `docs`, `test`, `style`, `perf`, `build`, `ci`.
- Description in the imperative mood, concise, lowercase (e.g. `fix(api): handle missing project config`).
- One commit is **one precise change**, fully described by its title.
- A breaking change is marked with `!` after the type (`feat(api)!: ...`) and a `BREAKING CHANGE: ...` footer.

### Branches

- Format: `type/kebab-case-description` (e.g. `feat/project-dashboard`, `fix/agent-status-refresh`).
- Types match Conventional Commits: `feat`, `fix`, `chore`, `refactor`, `hotfix`, `docs`, `test`, `perf`, `build`, `ci`.
- Description in **lowercase**, words separated by hyphens; no accents or spaces.
- Branch from `dev` (main development branch) and target `dev` with the PR.
- Long-lived branches are reserved: `dev`, `main`; never recreate them as working branches.
- One branch = one topic. An unrelated topic found along the way goes into another branch or an issue.
- Merged branches are deleted automatically on GitHub. Locally, after `git fetch --prune`, delete working branches whose upstream is gone (`[gone]` in `git branch -vv`) with `git branch -d`; never `-D` a branch that is not merged.
- Local `dev` and `main` never stay behind their remote. Every time you switch to one of them (in particular after deleting a merged working branch), run `git pull --ff-only`; after any `git fetch`, fast-forward the one that is not checked out with `git fetch origin <branch>:<branch>`. If a fast-forward is impossible, report the divergence instead of merging or resetting.

### Pull requests

**Opening**

- Base `dev`, opened as soon as the task is done and local checks (build, tests, lint) pass.
- Draft (`--draft`) only if something is knowingly unfinished; say so in the description.
- Title in Conventional Commits format, like a commit: `type(scope): description`. When the PR holds several commits, the title sums them up.
- Description: fill in **every** section of `.github/pull_request_template.md`; a section that does not apply gets `N/A`, it is never removed.
- Pass the description through a file to keep the formatting: `gh pr create --base dev --title "..." --body-file <file>`.
- Link the issue being solved with `Closes #N` in the description (one line per issue).
- Assign the PR to yourself (`--assignee @me`) and add at least one label (see **Labels**).

**Size and content**

- One PR = one coherent topic, reviewable in one sitting. If it grows too large, split it into successive PRs.
- No off-topic changes (mass reformatting, opportunistic renames) mixed with the requested work.

**Follow-up**

- After each push, watch the CI; a failure is fixed on the same branch with a new commit.
- Review comments: fix, then reply in the thread naming the commit that addresses the point. A disagreement is explained in the thread; never resolve the comment yourself.
- If the scope changes, update the PR title and description.
- Conflict with `dev`: merge `origin/dev` into the branch (no rebase of an already-pushed branch).
- Never merge, approve or close your own PR; the user merges.

### Issues

**When to create one**

- When the user asks.
- On your own initiative when an out-of-scope problem or improvement is found during a task: create the issue instead of widening the PR, and mention it in your reply.
- Before creating one, look for a duplicate (`gh issue list --state all --search "<keywords>"`). If one exists, comment on it instead of opening a new one.

**Content**

- Short, descriptive title, no type prefix (the label carries the type). E.g. `Agent status does not refresh after restart`.
- Bug: context, steps to reproduce, expected behavior, actual behavior, environment (OS, version, relevant logs).
- Enhancement: problem encountered, proposal, acceptance criteria as checkboxes.
- Pass the body through a file: `gh issue create --title "..." --body-file <file> --label <label>`.

**Lifecycle**

- When taking an issue: assign yourself, then branch and link the PR with `Closes #N`.
- An issue is closed by merging its PR. Close it manually only if the user asks, or if it is a duplicate / invalid, with a comment explaining why.

### Labels and milestones

- At least one real label on every PR and issue; check the list with `gh label list`.
- Mapping to types: `feat` → `enhancement`, `fix` / `hotfix` → `bug`, `docs` → `documentation`. Extra labels when relevant: `accessibility`, `good first issue`, `help wanted`, `question`.
- If no existing label fits (e.g. `refactor`, `ci`, `chore`), create a label named after the type, with a description, then reuse it.
- Milestones only on explicit request.
