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
- Test what the agent runs on the network in the server's chroot (git, ssh, deployment commands) with a server `/etc/resolv.conf` that names a loopback resolver (`nameserver 127.0.0.53`), which only answers through the agent's relay (`dns::relay`). Why: the chroot read the server's resolver, which the agent's container can't reach, so every fetch, clone and deployment that needed a name failed. (#289)
- Run a command the agent may have to stop in a session of its own (`setsid`), and signal every process group of that session (`procfs::groups`), never the shell's group alone. Why: `timeout` moves what it runs to a group of its own, so a deployment command past its limit went on as root. (#386)
- Hold a project's folder in the agent (`Deployments::claim`, or `claim_whole` for what replaces it) for as long as something changes its files there, never relying on the hub's own check alone. Why: the hub forgets what runs when it loses the agent, and a restore replaced a folder under root commands that still ran in it. (#404)
- Pin the output format of every git command whose output the agent parses (`--decorate=short`, `--no-color`, `--porcelain=v2`, `LC_ALL=C`), never leaving it to the owner's git config. Why: `log.decorate = full` in a repository's config turned tag names into `refs/tags/v1.0.0`, and release tracking broke. (#209)
- Pass the agent's git only options of git 2.15, the minimum set by `--no-optional-locks`, or run the command again without a newer option when git rejects it, like `fetch_as` and `decorated_log`. Why: the agent runs the server's own git, and the scan briefly needed git 2.16 for `--decorate-refs`. (#209)

### Install and update instructions

- Point every install, update and agent build instruction (docs and UI) at a stable release tag (`vX.Y.Z`, the latest one or the hub's own version), never at the `dev` branch. Why: the user wants installs to follow stable releases; `dev` is only a stopgap until the first release.
- Bump the workspace version (`Cargo.toml`, the `hinoko-protocol` requirements of the crates, `Cargo.lock`, the image tags of `docker-compose.yml` and `docker-compose.vpn.yml`) to the release's version on `dev` before opening the release PR to `main`. Why: v0.2.0 shipped reporting `0.1.0`, so the agent setup built new agents from `#v0.1.0`. (#107)
- Install, update and start agents from the release images on GHCR (`ghcr.io/pmharquet/hinoko-{hub,hub-vpn,agent}:vX.Y.Z`), never with a build on the server (`--build`, `docker build`); building from source is the opt-in `docker-compose.build.yml`. Why: compiling the hub took several minutes on a small server. (#115)

### Docs

- Add every environment variable hinoko reads (hub, agent, compose files, dev stack and tests) to the one table of `docs/configuration.md`, in alphabetical order, with where it is set on the hub's machine (`.env` only when a compose file names it), in the PR that adds the variable. Why: seven variables were missing from the docs, and the docs said `.env` set variables that no compose file passes to the containers. (#175)

- Write the docs in `README.md` and `docs/*.md`, the only source of the docs site (`site/`): begin each file with its `# Title` line, and link to another page with a relative `page.md#anchor` link. Why: the site takes each page's title from that line, and turns only relative `.md` links into links of its own pages. (#300)

### UI and design

- Show server and project statuses with the pixel flame in the status tone (red for offline), never a plain dot. Why: the flame is the status language of the UI. (#13)
- Show a given status once per view: not both next to an item and in its status pill, and the global servers' status only in the top bar. Why: duplicated statuses were reported twice. (#17, #27)
- Never append an override of a property a shared class string already sets (padding, size, text size, border colour on `SECONDARY`, `BUTTON`…): use or add a variant in `web/src/lib/styles.ts` (`BUTTON_BASE`, `ICON_BUTTON`, `CHIP`), or a variant prefix such as `aria-pressed:`. Why: Tailwind orders utilities in its stylesheet, not by their order in `className`, so the override silently lost and the domain row icons sat off centre. (#82)
- Put a project's sign-in settings (its sign-in protection, its apps that sign in with hinoko) on the project page, and the workspace-wide ones (two-factor requirement and statuses, sessions, app tokens, every app) on the sign-in page (`/connexion`); one's own two-factor setup stays on the profile. Why: user decision; apps registered under Settings felt unrelated to their project. (#102)
- Colour the series of one chart together with `colorsOf` (`web/src/lib/projectColors.ts`), which keeps them distinct, never with a hash of each key alone. Why: hashed onto 12 colours, two of 3 projects shared a colour on a quarter of servers, and their stacked layers merged. (#235)

### Security

- Refuse unauthorized or out-of-tunnel access silently: no message, product name, version or hint that a VPN or a hinoko hub is there (e.g. close the connection instead of answering `403` with an explanation). Why: a security layer must not advertise what it protects. (#31)
- Expose a project domain protected by the hinoko sign-in exactly like the hub: in tunnel-only mode (`HINOKO_VPN_ONLY=true`) close it to visitors outside the tunnel without any answer; otherwise it may show the hinoko sign-in. Why: user decision on the project sign-in gate. (#86)
- Store every secret the hub keeps in Postgres (private keys, TOTP secrets, credentials of other services) encrypted with `secrets::seal` or `seal_text` of the hub crate, never in clear; hash it instead when the hub only has to check it. Why: a database dump or backup must not give the hub's secrets away. (#148)
- Escape every `{` and `}` of user text placed in a field of the Caddy config that expands placeholders (header values, paths, matchers), or refuse the text. Why: Caddy's replacer expands `{env.*}` and `{file.*}`, so an unescaped value could expose the proxy's environment or files in a response. (#112)
- Bound what a visitor's requests can make the reverse proxy keep (metric labels, per-host state, caches), or start it over past a limit, and test that bound. Why: Caddy 2.11's per-host metrics kept series for every `Host`, port included, so anonymous requests could grow them until traffic counting stopped. (#166)
- Count toward that bound what each load of the reverse proxy leaves behind: Caddy keeps a replaced configuration, counters included, while a stream opened on it stays open (`stream_close_delay`). Why: a 24-hour delay let a visitor holding one WebSocket per ban keep one configuration per ban, which the start-over never saw. (#247)
- Publish the hub's port on loopback by default (`127.0.0.1:8080` in the compose files, `.env.example` and the docs); publishing it on every interface is the operator's explicit choice. Why: Docker's published ports bypass ufw, and a new hub could be claimed by whoever reached it first. (#144)
- In a folder another user controls, read an owner without following links (`symlink_metadata`, `stat` without `-L`), and let `find`, which never follows a link, pick what a root command changes there (code or documented commands): run the command with `-execdir`, or stop the owner's processes first when it gets `find`'s paths. Why: a `.git` linked to `/tmp` made git run as root, and `chown -h` on a listed path followed a tracked folder swapped for a link to a root file outside the repository. (#190)
- Run git as root only on a `.git` root owns whose folder, and every folder above it up to the system's root, is root's and writable by root alone or sticky, read up from the folder held open (`openat(fd, "..")`, `fstat`), never at a path; keep git's own ownership check on whatever root's config trusts (`-c safe.directory=`, never `safe.directory=*`); run no git as root when an owner can't be read or no folder could be held open; have git start in the folder held open (`-C /proc/self/fd/N`), which alone doesn't keep it there, since `git status`, `switch`, `merge` and `checkout` go back to the work tree by its path. Why: a user who could rename the project's folder swapped in their own repository between the owner check and git's start, and git ran its `core.fsmonitor` as root, held folder or not. (#203)
- Run git as the owner of `.git` only when no other user can change the repository: the folder held open, every folder above it, `.git` and `.git/config` belong to that user or root, and neither others nor a group with another member can write them (a sticky folder aside, never `.git`; no group at all for root); otherwise run no git. Why: a member of a group that could write a root repository's folder or `.git`, or the owner of the folder holding another user's `.git`, could swap in their own config and run commands as root or as that user. (#230)
- Clone only into a folder held open (`git -C /proc/self/fd/N clone -- <url> <name>`) that passes the same checks for its owner, and that no other user may write in, even with the sticky bit; otherwise refuse before git runs, and flag it in the folder's listing (`DirListing::shared`) so the hub refuses the clone before the project exists. Why: root's git cloned into `/srv/shared/app` while the members of the folder's group could rename it. (#231)
- Follow a `.git` link or file, and the `commondir` of any git folder (`.git` folder included), from the folder held open one name at a time without following links (`openat` with `O_NOFOLLOW`), and run git only when every folder on the way, the git folder and its `config` pass the same owner check as `.git`. Why: a `.git` link of root's to another user's repository passed every check on the link itself, and git ran that user's `core.fsmonitor` as root. (#232)
- Before git runs as root, check every file git reads from each git folder it reaches (`config` and `config.worktree` in the `.git` folder, a linked worktree's git folder and the one `commondir` names), a link by the regular file it points to. Why: `config` alone was checked, and a `config.worktree` link of root's to another user's file ran their `core.fsmonitor` as root. (#272)
- Make a check of what the network reaches (firewall, open ports) pass only when it covers IPv4 and IPv6 alike, unless the server has IPv6 turned off. Why: the security checklist's firewall check passed with only IPv4 filtered, while sshd and every `::` listener stayed reachable over IPv6. (#207)
- On every use of a session or code issued for what a name led to (a gate session, a gate code), check that the name still leads there (`gate::protected_project`), not only that the account may enter. Why: a domain moved to another project let a member in through a gate session of their own project. (#215)
- Reserve the attempt in a throttle before the check it limits (`SignInThrottle::begin`, `PasswordThrottle::begin`: counted until its outcome is known, released when dropped), never check the limit and count the failure only after an `await`. Why: password confirmations sent at once all passed the per-user check before Argon2 counted any failure. (#191)
- Count a web request as an attack whatever the answer only for paths no app serves (secrets, version control, known exploits, `../`); count an app's own paths (WordPress, phpMyAdmin, actuator…) only when they get a `4xx`. Why: WordPress assets counted as scanner probes, so every visitor of a WordPress site showed up as an attacker and could open an attack spike. (#236)
- Run every address an automatic or manual block reaches (a ban at a server's firewall or proxy) through the hub's `bans::Protected` and the agent's `firewall::spare_hub`, and count an address the hub sees off the internet outside the tunnel as unknown. Why: the hub's own address and the tunnel peers' endpoints were bannable, and a ban on them cut agents and tunnels off with no remote way back. (#168)
- Run every query of the database reader as an account that may only read (`hinoko_reader`, which the agent creates with a privileged login, or a login that reads only), never as a privileged login, even when setting up the reader fails; on MariaDB run a query whose text comes from the user (the SQL editor) only as `hinoko_reader`, whatever the login, and on MySQL when the login may run a routine (`EXECUTE` at any level, or granted on one routine), and refuse it (`DatabaseFailure::ReaderRequired`) when the login can't set the reader up, or when the reader may do more than read on anything, through `PUBLIC`, a role or `EXECUTE` (checked before each query), keeping the login itself for the statements the agent writes with quoted names (browsing); count a login as privileged when any role it may set has a right beyond reading, active or not, directly or through another role (a PostgreSQL member even without `INHERIT`; every MySQL and MariaDB role granted, MySQL's mandatory roles and MariaDB's `PUBLIC`), and when it may call a MySQL or MariaDB routine that runs with another account's rights (`SQL SECURITY DEFINER`, or any routine granted alone, which `information_schema.ROUTINES` may hide), since `SET ROLE` and `CALL` reach them; screen the SQL editor's queries (`databases::screen`) only as a second layer. Why: a read-only transaction covers only its own session's data, so a superuser could still write files with `INTO OUTFILE`, write through `dblink` or end other sessions (#329); on MariaDB, `PREPARE` takes a compound statement whose `COMMIT; SET SESSION TRANSACTION READ WRITE` ended the transaction, and an app login wrote with its own rights, or the reader with a right of `PUBLIC` (#368); on MySQL, a stored procedure with `SQL SECURITY INVOKER` runs `COMMIT; SET SESSION TRANSACTION READ WRITE` and writes with its caller's rights, which a function can't (#370).
- Pair every MySQL version comment the agent sends (`/*!80000 … */`) with MariaDB's own (`/*M! … */`) when MariaDB needs the same check, and test it on both engines. Why: MariaDB skips the `/*!` comments of MySQL 5.7 and later, so the reader's role check silently stopped running on MariaDB. (#347)
- Check that a database login may only read in every read it runs a query itself (the check before the query, or in its session like PostgreSQL), never from a verdict the agent remembers; remember only what makes a read safer, such as a login that has set up `hinoko_reader`. Why: a remembered "reads only" let a MySQL login whose rights grew keep running queries itself. (#351)

### Development environment

- Keep the dev loop in Docker (`docker compose -f docker-compose.yml -f docker-compose.dev.yml up --watch`); never make the user rebuild images to see a change, and never move the dev loop out of Docker. Why: explicit user requirement. (#14)
- Before handing over a change, check that the dev stack serves it (e.g. the new files exist in `hinoko-web-1`); if it runs without `--watch`, restart it with `docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build --watch` in the user's terminal. Why: the user tested the i18n branch on a stack started without watch and saw none of the changes.
- Never bind-mount a path that compose watch syncs (e.g. the whole checkout into a container that watches `crates/*`); check that `up --watch` prints no "won't be monitored" warning. Why: compose silently stops syncing that path, and agent changes never reached the dev stack.
- Never stop, take down, restart or rebuild the user's own dev stack (compose project `hinoko`, containers `hinoko-*-1`): run an agent's checks on a stack of its own (its own compose project, e.g. `-p wt<N>`), and clean up only the stacks and containers it started. Why: an autonomous session stopped the user's stack to free resources, then ran `docker compose down` on it as its final cleanup.
- Give a stack of your own image names of its own before any `--build` of the dev compose files (an override file that sets `image:` for every service `docker-compose.dev.yml` names one: `hub`, `agent`, `web`, `docs`), and remove those images afterwards. Why: `docker-compose.dev.yml` names its images (`hinoko-hub-dev`, `hinoko-agent-dev`…) whatever the project, so building `-p wt325` took those names from the user's dev images. (#325)
- Make every file the hub writes into a volume readable by both hub images, the plain one (uid 65532) and the VPN one (root with every capability dropped but `NET_ADMIN` and `NET_BIND_SERVICE`), and check it with those users rather than on the dev stack. Why: the plain image wrote the secret key 0600, so turning VPN mode on stopped the hub with "Permission denied", which the dev stack, running as root with every capability, could not show. (#148)
- Declare in each crate's own `Cargo.toml` every dependency feature it uses, and check new dependencies with `cargo build -p <crate>`. Why: workspace builds unify features, so CI passed while the dev agent (`cargo run -p hinoko-agent`) failed to build. (#53)
- Put a new hub module in the folder of its domain under `crates/hub/src` (`accounts/`, `agents/`, `alerts/`, `backups/`, `domains/`, `http/`, `projects/`, `protection/`, `proxy/`, `servers/`…), flat next to `main.rs` only when several domains share it; an existing `x.rs` stays next to its `x/` folder and never becomes `x/mod.rs`. Why: 55 flat modules hid what belongs together, and the dev stack's watch copies new files at start without deleting the old ones, so its container would hold both `x.rs` and `x/mod.rs` and stop compiling. (#421)
- Never edit a migration once it is on `dev`: add a new one. Keep migration files LF. Why: sqlx checksums the file bytes, so an edited or CRLF copy makes the hub refuse to start on an existing database.
- Give every new `AgentError` code a fallback that older hubs know (`AgentError::fallback`), and send every reply with `AgentMessage::reply`. Why: a hub drops a whole agent message whose code it doesn't know, and the request only times out. (#259)
- When a protocol type the web imports is added, renamed or removed, update `web/src/api/types/index.ts` by hand (sorted, case-insensitive) and delete the generated file of a removed type. Why: ts-rs writes the type files but neither the index nor the removal of stale files. (#79)
- Put the tests of a Rust file `x.rs` in `x/tests.rs` once they pass 300 lines, declared by `#[cfg(test)] mod tests;` at the end of `x.rs`. Why: tests were half of the longest files and hid the code they check. (#422)

### CI

- Pin every GitHub Action by its full commit SHA with the release in a comment (`uses: owner/action@<sha> # vX.Y.Z`), and every Dockerfile base image by digest after its tag (`image:tag@sha256:…`); never by a tag or a branch alone. Why: tags can be moved, and the release jobs publish the images every server runs as root; Dependabot keeps the pins up to date. (#160)
- Build the binaries of the release images with `cargo auditable build` (Dockerfile, `builder` stage), never a plain `cargo build`. Why: syft finds a binary's crates only in the list `cargo auditable` embeds, so the attested SBOMs listed the Debian packages alone. (#160)
- When a check fails (size budget, lint, test), fix the change first: shrink its own code and messages to fit `web/size-budget.json` (compare the chunks with `dev`'s build to find what the change added). Only when shrinking can't fit, raise the budget to the smallest round value that passes and give the before and after sizes and what was shrunk in the PR; never loosen a lint or a test unless the user agrees. Why: the user wants optimization first, and allowed raising the budget when a feature can't fit otherwise. (#297, #321)
- Put together at run time any fake token of a known service a test needs (`["gl", "pat-", "…"].concat()`, a placeholder replaced in a fixture), never as a literal in a file. Why: GitHub's push protection refused the branch for test GitLab and Stripe tokens in the redaction tests. (#333)
- Before calling a CI failure random or retrying it, read everything the job printed about it (the whole `ss` line, the holder's process) and name the cause. Why: a port 443 taken on the runner was twice blamed on a passing holder, while the log named a runner service that never went away. (#303)

### Messages

- Never end a message key with a plural suffix (`_zero`, `_one`, `_two`, `_few`, `_many`, `_other`) unless it is a plural: map such enum values (e.g. `too_many`) to camelCase keys. Why: i18next and `check:locales` read the suffix as a plural form. (#79)
- Never name a `<Trans>` component tag after an HTML void element (`link`, `br`, `img`, `input`, `meta`, `area`, `col`, `hr`, `source`…): use `a`, `b` or a custom name. Why: react-i18next parses the message as HTML, so the text meant inside `<link>…</link>` landed after an empty link. (#79)
- Never copy a sentence under a second key, nor a label that reads the same in all 7 locales: use the existing key in the code (a label shared by several screens goes under `common`), or, when the key is built from a code (`backups.error.${code}`), set the second key to `"$t(<first key>)"`, the same in every locale. Keys that some language must translate apart (gender agreement) go to `SAME_SENTENCE` in `web/scripts/locales.mjs`, with the reason. Why: copies drift apart, and `check:locales` fails on a sentence found under two keys; it does not see labels, which reviews kept finding repeated. (#252)
- Edit the locale files line by line (insert or replace the lines of the keys), never by loading and re-dumping their JSON. Why: a re-dump writes the `\u00a0` escapes as raw characters and rewrote 300 lines of `fr.json` for a few new keys. (#207)

### Data

- Store and send every timestamp in UTC (`TIMESTAMPTZ`, `hinoko_protocol::Timestamp`, RFC 3339 with `Z`); convert to the user's time zone only when displaying, through `useFormat`. Why: the user asked for UTC everywhere so offsets stay simple; time zone and formats are display preferences on the account.
- Send an agent the time something has left (`BannedAddress::left_ms`), never only an end it would compare with its server's clock, and count it down there on a clock that doesn't jump (`bans::now` of the agent crate). Why: a ban lasted 15 minutes longer on a server 15 minutes behind the hub, and never started on one ahead by more than its length. (#435)
- Have the agent delete files on a server only on a request naming them, queued in the hub's database in the transaction that deletes their rows and dropped once the agent confirms, never because a list from the hub leaves them out. Why: a hub restored from an older backup, or a keep list come back empty, would have made every agent delete the AI workspaces it didn't know, unpushed work included. (#358)
- Read what describes the server (its system, its files) through its mounted root (`host` of the agent crate), never from the agent's own container (`sysinfo`, absolute paths). Why: every server showed the Debian of the agent's image as its system. (#395)
- Never let a check that failed or could not tell resolve an alert: keep the last known result, or emit a keep-only condition (`opens: false`). Why: a failed Trivy run stored a location with no findings, so its vulnerability alerts resolved and reopened the next night, with notifications each time. (#165)
- Forget what the hub knows from an agent's connection also when a newer connection replaces it (`AppState::attach_agent` says so), not only when it ends, and before any `await`. Why: a server back within the 30 s idle limit replaced its silent connection, whose end then changed nothing, so the scan lost with it still counted as done. (#390)
- Measure a time window over what an agent dates (`metrics.ts`, `attack_events.at`, `oom_kills.at`, `domain_traffic.minute`) on the server's own clock (`AppState::clocks_behind`; `dates_behind` for the dates the hub keeps at its own time at the latest: `metrics.ts`, `usage_reports.ts`, `attack_events.at`), never from the hub's time alone, and neither open nor resolve an alert while the gap between the two clocks is unknown. Why: with a server 10 minutes behind, the hub never counted a whole hour of samples, so an open attack spike could not resolve. (#405)
- Keep a sample or a usage report that an agent dates ahead of the hub's clock at the hub's time, and move a whole batch of attempts back by the same time when one of them is dated ahead of the hub's clock, or of the server's own when it is behind, not only those ahead, and never keep the agent's date nor pile them up at the receipt or at a limit; measure the clock's gap from the date the agent told. Why: a sample dated a year ahead stayed a server's latest one after its clock was set right, and attempts kept while the hub was away banned an address by being dated together. (#446)
- Keep every message an agent sends to the hub under the hub's 16 MiB WebSocket frame (the agent sends each message in one frame): bound or split whatever grows with the server. Why: the scan of a server with many old images could pass it, and the hub dropped the connection and the scan. (#165)
- Read a Docker log on from where the last read stopped with `since` and no `tail` (`Docker::lines_between`); a `tail` read with `since` gets the last lines, so ask for both outputs (`stdout=1&stderr=1`), and when it returns as many entries as asked, read on from `since`. Move `since` past the newest entry of either output, even when only one of them is used. Why: Docker counts `tail` from the end of the log over both outputs, then filters by `since` and output, and the access log reader skipped every line past 5,000 per read; with the access log off, `since` stayed at the agent's start, so once 5,000 error lines piled up the agent read the proxy's whole log every 15 s. (#236)
- In a task aborted when the hub's connection ends (`AbortOnDrop`), move a reader's position (cursor, offset, `since`) only after its last await, and keep what one reader returned before the next one runs. Why: the access log's read in order moved `since` chunk by chunk, so a disconnect lost the lines read so far. (#236)
- Send with a chart of what an agent dates the end of its period on the clock that dates it (`until`, from `AppState::sample_date` or `server_date`), and cut the chart's slots from it in the web (`toSlots`), never from the browser's time. Why: the hub alone reading the right period would have drawn the whole hour of a server 90 minutes behind in the first slot. (#442)
- End a window that moves by a server's clock gap at the present of the clock that dates its rows (`AppState::server_date`, or `sample_date` and `attempt_date` for what the hub keeps at its own time at the latest), except a list that counts nothing, like the last out-of-memory kills, where that end would hide the newest ones; and when it decides what may be acted on (a ban), also require that the hub was told within the window on its own clock (`attack_events.told_at`). Why: once a clock was set back, older attempts piled up in the last bar of the attack report, and their addresses could be offered for a ban. (#442)

### Workflow

- Create an issue for every bug the user reports, even when you fix it right away, and link it from the PR. Why: the user asked for it after a fix shipped without one. (#27)
- On an issue marked to explore or still to be defined, explore before asking anything: study the code and the possible approaches, present them to the user with their trade-offs and a recommendation, and let the user choose before rewriting the issue or writing code. Never ask design questions with nothing explored, and never decide in the user's place. Why: the user was first asked blind design questions, then got an implementation of choices that were theirs to make. (#317)
- Remove temporary worktrees as soon as their branch is pushed. Why: the user tests branches in the main checkout, and a branch held by a worktree cannot be checked out there.
- Delete only the local branches you created, each by its exact name; never by a pattern, an exclusion list (`grep -v`) or `xargs`. Why: a cleanup force-deleted every local branch of the user's checkout but two, which could have destroyed unpushed work. (#374)
- Create a working branch with `git switch -c <branch> origin/dev`, never from the HEAD a new worktree starts at, and check that `git log origin/dev..HEAD` lists only its own commits before the first push. Why: agent worktrees start from `main`'s last back-merge of `dev`, so a branch cut there brought three `main` merge commits into `dev`. (#120)
- Open every PR against `dev` with `Closes #N` for each issue it solves: never base a PR on another working branch, and when work is split into several PRs, split the issue too instead of writing `Part of #N`. Why: such a PR closes no issue and its branch is linked to none. (#96)
- Keep temporary files (scripts, PR bodies, captures) in a folder of the temp directory named after the task (e.g. `i110/`), never under a generic name at its top. Why: parallel agents share that directory, and one replaced another's `loc.py` locale script with its own, which would have written its keys into the wrong branch. (#110)
- Commit to this repository only with the identity of the git config, never one passed with `-c user.name=` / `-c user.email=` or `GIT_AUTHOR_*` / `GIT_COMMITTER_*`; keep test identities for test repositories. Why: a merge committed as `noreply@users.noreply.github.com` credited the unrelated GitHub account `noreply` as a contributor. (#282)
- Never run `git config` in a temporary worktree or test repository cut from this one; pass a test identity per command (`git -c user.name=… -c user.email=… commit`). Why: worktrees share the repository's `.git/config`, so a test email set in one worktree applied to every checkout until it was removed. (#161)
- Stage files by path rather than a whole folder (`git add web/src`), and read `git diff --cached --stat` before each commit. Why: a dev stack had regenerated two files of `web/src/api/types` in the worktree, a folder-wide add committed them, and CI failed on stale types. (#170)

## Writing

How UI text and docs read. Write the English source by these rules; every translation follows them in its own language (see **Translations**). `npm run check:locales` enforces what it can.

**Voice**: a terse tool for developers, like a CLI or a Git host.

- State the fact, then the action.
- No greeting, no marketing adjective ("free", "easy", "powerful"), no exclamation mark, no emoji.
- Say what the user sees or gets, not what hinoko does inside: no "hinoko will…", no internal step the user doesn't act on.

**Sentences**

- One idea per sentence. Two clauses make two sentences. Never join them with a colon or a comma.
- A colon only introduces a value, a list or a command. No parentheses for asides: drop the aside or make it a sentence.
- Present tense, active voice.

**Labels and buttons**: a verb for an action ("Deploy"), a noun for a place or a thing ("Access log"); sentence case, no final period. A dialog's confirm button repeats the action ("Remove"), never "OK" or "Yes".

**Hints and empty states**

- One short sentence. `check:locales` warns about an English message over 110 characters.
- Details (field lists, exceptions, setup steps) go to the docs, behind a "Learn more" link: `<DocsLink section="…" />`, with the section added to `DOCS` in `web/src/lib/docs.ts`. It opens the docs site, built from the latest release. Never cite a repository path.
- An empty state says what is missing and how to add it.

**Errors**: what failed, then what to do ("The server is offline. Start its agent, then try again."). The raw message of the hub goes to a details area (a `title`, a collapsible block), never into the sentence. No apology, no bare "Something went wrong".

**Confirmations**: the title names the action and its target ("Remove web-01?"); the body says what will happen and whether it can be undone, in one or two sentences.

**Docs**: the same voice. Steps and commands first, explanations after. A heading the UI links to is listed in `DOCS` (`web/src/lib/docs.ts`), and `npm test` fails when it disappears. Rename both together.

**Glossary**: one term per concept, in every message.

| Concept | en | fr | de | es | pt-BR | ja | zh-CN |
| --- | --- | --- | --- | --- | --- | --- | --- |
| hub | hub | hub | Hub | hub | hub | ハブ | Hub |
| agent | agent | agent | Agent | agente | agente | エージェント | Agent |
| server | server | serveur | Server | servidor | servidor | サーバー | 服务器 |
| project | project | projet | Projekt | proyecto | projeto | プロジェクト | 项目 |
| container | container | conteneur | Container | contenedor | contêiner | コンテナ | 容器 |
| domain | domain | domaine | Domain | dominio | domínio | ドメイン | 域名 |
| deployment, deploy | deployment, deploy | déploiement, déployer | Bereitstellung, bereitstellen | despliegue, desplegar | implantação, implantar | デプロイ | 部署 |
| backup, back up, restore | backup, back up, restore | sauvegarde, sauvegarder, restaurer | Backup, sichern, wiederherstellen | copia de seguridad, hacer una copia, restaurar | backup, fazer backup, restaurar | バックアップ, 復元 | 备份, 恢复 |
| logs | logs | logs | Logs | logs | logs | ログ | 日志 |
| token | token | jeton | Token | token | token | トークン | 令牌 |
| account | account | compte | Konto | cuenta | conta | アカウント | 账户 |
| administrator, member: the two account roles, never "member" for any account | administrator, member | administrateur, membre | Administrator, Mitglied | administrador, miembro | administrador, membro | 管理者, メンバー | 管理员, 成员 |
| sign in (verb), sign-in (noun) | sign in, sign-in | se connecter, connexion | anmelden, Anmeldung | iniciar sesión, inicio de sesión | entrar, login | サインイン | 登录 |
| sign-in protection | sign-in protection | protection par connexion | Anmeldeschutz | protección con inicio de sesión | proteção por login | サインインによる保護 | 登录保护 |
| two-factor authentication | two-factor authentication | authentification à deux facteurs | Zwei-Faktor-Authentifizierung | autenticación en dos pasos | autenticação em duas etapas | 2 段階認証 | 两步验证 |
| reverse proxy | reverse proxy | proxy inverse | Reverse-Proxy | proxy inverso | proxy reverso | リバースプロキシ | 反向代理 |
| VPN tunnel | tunnel | tunnel | Tunnel | túnel | túnel | トンネル | 隧道 |
| remove: out of hinoko, the thing itself stays | remove | retirer | entfernen | quitar | remover | hinoko から削除 | 移除 |
| delete: gone for good | delete | supprimer | löschen | eliminar | excluir | 削除 | 删除 |

**Before and after**, from the current UI:

- "Copy this now: it won’t be shown again, hinoko doesn’t keep the token." → "Copy this token now. It won’t be shown again."
- "hinoko will forget <b>{{name}}</b>, its metrics history and its projects. Its token is deleted and its agent disconnected." → "Removes <b>{{name}}</b> from hinoko with its metrics and projects, and disconnects its agent. Nothing changes on the server."
- "The hub can’t reach this server through the VPN tunnel: its protected domains stay closed to everyone, tunnel included." → "The hub can’t reach this server through the VPN tunnel. Its protected domains stay closed, even inside the tunnel."
- "The hub can’t connect to the origin server (refused or timed out), while the site answers through the CDN." → "The hub can’t connect to the origin server, but the site answers through the CDN."
- `proxy.accessLog.hint`, 316 characters listing every field of the log line and the redaction rules → "Logs one JSON line per request to a routed domain." and a "Learn more" link.
- "Wrong username or password ({{message}})." → "Wrong username or password."
- "Something went wrong ({{message}})." → "The request failed. Try again." and the message in the details.
- "…let the hub’s address in too (docs/production.md, Network and domains)." → "…let the hub’s address in too." and a "Learn more" link.
- "Good evening, {{name}}" → no greeting: the page title says where you are.
- "…with a free Let’s Encrypt certificate." → "…with a Let’s Encrypt certificate."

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
