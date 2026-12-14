## Project rules

Rules learned along the way, from the user's corrections and from past mistakes. They apply to every task, before personal habits or defaults. When a rule and a request from the user conflict, say so in one sentence and follow the user.

### Adding or updating a rule

The agent maintains this list itself; it does not wait to be asked.

- **When**: the user corrects you or points out a mistake; you notice a mistake of your own that could happen again; a decision is settled (in an issue, a review, the chat) that later tasks must follow.
- **How**: one line, imperative, concrete and checkable, followed by its reason and a single source: `- Do X. Why: … (#N)`, not a list of every issue involved. Put it under the matching topic, or add a topic if none fits. Look for an existing rule first and update it rather than add a near-duplicate.
- **Where it lands**: in the same PR as the fix when the rule comes from that task; otherwise in its own `docs(agents): …` PR. Mention the new or changed rule in your reply to the user.
- **Never** remove or weaken a rule unless the user asks. A rule that looks outdated is reported, not edited.
- Rules are written in English like the rest of this file; UI strings are quoted in French, as they appear.

### Product and copy

- Write the product name "hinoko" in lowercase in every UI text, even at the start of a sentence, like the logo. Why: brand consistency. (#33)
- Show only real data in the UI: no mock or demo data. When there is nothing yet, show an empty or "bientôt disponible" state. Why: fake data hid real failures. (#24)
- Address the user informally in every locale that has the distinction (French "tu", German "du", Spanish "tú"), like the existing messages. Why: new French backup strings used "vous" while the rest of the UI says "tu". (#62)

### Projects

- Follow releases through git tags (a pattern and version order, see `hinoko_protocol::refs`), never through a forge API. Why: it works with any git host, private ones included; settled with the user when designing project updates.
- Keep project updates manual (no automatic update) until the user asks for it. Why: user decision when designing project updates.
- Define a project's deployment commands as an ordered list stored in hinoko (prefilled from the stack; a script of the repository runs as one of the commands), never read from a file in the repository. Why: user decision; it also works for repositories one cannot change.
- Run deployment commands as root on the host (chroot into the mounted root), not inside the agent container. Why: `docker compose` must see the host's paths; the user accepted that every hinoko account can run root commands on the servers.

### Install and update instructions

- Point every install, update and agent build instruction (docs and UI) at a stable release tag (`vX.Y.Z`, the latest one or the hub's own version), never at the `dev` branch. Why: the user wants installs to follow stable releases; `dev` is only a stopgap until the first release.
- Bump the workspace version (`Cargo.toml`, the `hinoko-protocol` requirements of the crates, `Cargo.lock`, the image tags of `docker-compose.yml` and `docker-compose.vpn.yml`) to the release's version on `dev` before opening the release PR to `main`. Why: v0.2.0 shipped reporting `0.1.0`, so the agent setup built new agents from `#v0.1.0`. (#107)
- Install, update and start agents from the release images on GHCR (`ghcr.io/pmharquet/hinoko-{hub,hub-vpn,agent}:vX.Y.Z`), never with a build on the server (`--build`, `docker build`); building from source is the opt-in `docker-compose.build.yml`. Why: compiling the hub took several minutes on a small server. (#115)

### UI and design

- Show server and project statuses with the pixel flame in the status tone (red for offline), never a plain dot. Why: the flame is the status language of the UI. (#13)
- Show a given status once per view: not both next to an item and in its status pill, and the global servers' status only in the top bar. Why: duplicated statuses were reported twice. (#17, #27)
- Never append an override of a property a shared class string already sets (padding, size, text size, border colour on `SECONDARY`, `BUTTON`…): use or add a variant in `web/src/lib/styles.ts` (`BUTTON_BASE`, `ICON_BUTTON`, `CHIP`), or a variant prefix such as `aria-pressed:`. Why: Tailwind orders utilities in its stylesheet, not by their order in `className`, so the override silently lost and the domain row icons sat off centre. (#82)
- Put a project's sign-in settings (its sign-in protection, its apps that sign in with hinoko) on the project page, and the workspace-wide ones (two-factor requirement and statuses, sessions, app tokens, every app) on the sign-in page (`/connexion`); one's own two-factor setup stays on the profile. Why: user decision; apps registered under Settings felt unrelated to their project. (#102)

### Security

- Refuse unauthorized or out-of-tunnel access silently: no message, product name, version or hint that a VPN or a hinoko hub is there (e.g. close the connection instead of answering `403` with an explanation). Why: a security layer must not advertise what it protects. (#31)
- Expose a project domain protected by the hinoko sign-in exactly like the hub: in tunnel-only mode (`HINOKO_VPN_ONLY=true`) close it to visitors outside the tunnel without any answer; otherwise it may show the hinoko sign-in. Why: user decision on the project sign-in gate. (#86)
- Escape every `{` and `}` of user text placed in a field of the Caddy config that expands placeholders (header values, paths, matchers), or refuse the text. Why: Caddy's replacer expands `{env.*}` and `{file.*}`, so an unescaped value could expose the proxy's environment or files in a response. (#112)
- Publish the hub's port on loopback by default (`127.0.0.1:8080` in the compose files, `.env.example` and the docs); publishing it on every interface is the operator's explicit choice. Why: Docker's published ports bypass ufw, and a new hub could be claimed by whoever reached it first. (#144)

### Development environment

- Keep the dev loop in Docker (`docker compose -f docker-compose.yml -f docker-compose.dev.yml up --watch`); never make the user rebuild images to see a change, and never move the dev loop out of Docker. Why: explicit user requirement. (#14)
- Before handing over a change, check that the dev stack serves it (e.g. the new files exist in `hinoko-web-1`); if it runs without `--watch`, restart it with `docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build --watch` in the user's terminal. Why: the user tested the i18n branch on a stack started without watch and saw none of the changes.
- Never bind-mount a path that compose watch syncs (e.g. the whole checkout into a container that watches `crates/*`); check that `up --watch` prints no "won't be monitored" warning. Why: compose silently stops syncing that path, and agent changes never reached the dev stack.
- Declare in each crate's own `Cargo.toml` every dependency feature it uses, and check new dependencies with `cargo build -p <crate>`. Why: workspace builds unify features, so CI passed while the dev agent (`cargo run -p hinoko-agent`) failed to build. (#53)
- Never edit a migration once it is on `dev`: add a new one. Keep migration files LF. Why: sqlx checksums the file bytes, so an edited or CRLF copy makes the hub refuse to start on an existing database.
- When a protocol type the web imports is added, renamed or removed, update `web/src/api/types/index.ts` by hand (sorted, case-insensitive) and delete the generated file of a removed type. Why: ts-rs writes the type files but neither the index nor the removal of stale files. (#79)

### Messages

- Never end a message key with a plural suffix (`_zero`, `_one`, `_two`, `_few`, `_many`, `_other`) unless it is a plural: map such enum values (e.g. `too_many`) to camelCase keys. Why: i18next and `check:locales` read the suffix as a plural form. (#79)
- Never name a `<Trans>` component tag after an HTML void element (`link`, `br`, `img`, `input`, `meta`, `area`, `col`, `hr`, `source`…): use `a`, `b` or a custom name. Why: react-i18next parses the message as HTML, so the text meant inside `<link>…</link>` landed after an empty link. (#79)

### Data

- Store and send every timestamp in UTC (`TIMESTAMPTZ`, `DateTime<Utc>`, RFC 3339 with `Z`); convert to the user's time zone only when displaying, through `useFormat`. Why: the user asked for UTC everywhere so offsets stay simple; time zone and formats are display preferences on the account.

### Workflow

- Create an issue for every bug the user reports, even when you fix it right away, and link it from the PR. Why: the user asked for it after a fix shipped without one. (#27)
- Remove temporary worktrees as soon as their branch is pushed. Why: the user tests branches in the main checkout, and a branch held by a worktree cannot be checked out there.
- Create a working branch with `git switch -c <branch> origin/dev`, never from the HEAD a new worktree starts at, and check that `git log origin/dev..HEAD` lists only its own commits before the first push. Why: agent worktrees start from `main`'s last back-merge of `dev`, so a branch cut there brought three `main` merge commits into `dev`. (#120)
- Open every PR against `dev` with `Closes #N` for each issue it solves: never base a PR on another working branch, and when work is split into several PRs, split the issue too instead of writing `Part of #N`. Why: such a PR closes no issue and its branch is linked to none. (#96)
- Keep temporary files (scripts, PR bodies, captures) in a folder of the temp directory named after the task (e.g. `i110/`), never under a generic name at its top. Why: parallel agents share that directory, and one replaced another's `loc.py` locale script with its own, which would have written its keys into the wrong branch. (#110)

## Translations

The web UI ships in 7 locales: `en` (fallback), `fr`, `zh-CN`, `pt-BR`, `es`, `de`, `ja`.

- **No hardcoded UI text**: every user-facing string (labels, buttons, placeholders, `aria-label`, `title`, toasts, errors, empty states) goes through the i18n layer.
- **Every change is translated**: a change that adds or modifies a user-facing string updates all 7 message files in the same commit. A key that is no longer used is removed from all of them. Never leave a locale missing a key or holding a copy of the English text.
- **Translate meaning, not words**: write what a native speaker would expect to read in that UI, not a word-for-word rendering of the source. Adapt idioms, word order and tone; keep the same term for the same concept across the whole UI; reuse established terms for technical words (server, container, log) rather than inventing literal ones.
- **Fit the layout and the language's rules**: watch text length (German and French run longer), use the library's plural and interpolation features instead of string concatenation, follow each language's typography (non-breaking spaces before `:` `;` `?` `!` in French, full-width punctuation in Chinese and Japanese).
- **Check before the PR**: open the changed screens in at least one long-text locale (`de`) and one CJK locale (`ja` or `zh-CN`) to catch overflow and truncation.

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
- Local `dev` never stays behind `origin/dev`. Every time you switch to it (in particular after deleting a merged working branch), run `git pull --ff-only`; after any `git fetch` while on another branch, fast-forward it with `git fetch origin dev:dev`. If a fast-forward is impossible, report the divergence instead of merging or resetting.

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
