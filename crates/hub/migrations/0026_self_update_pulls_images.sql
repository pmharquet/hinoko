-- hinoko now runs the release's images, pulled from GHCR: its own update pulls
-- them first, and no longer builds. Only the commands that still are the
-- default of migration 0010 are replaced; edited ones are left alone (same
-- commands as `SELF_UPDATE` in projects.rs).
UPDATE projects SET deploy_commands = ARRAY[
    'docker compose pull',
    'docker rm -f hinoko-self-update >/dev/null 2>&1 || true',
    'docker run -d --name hinoko-self-update -v /var/run/docker.sock:/var/run/docker.sock -v "$PWD:$PWD" -w "$PWD" docker:cli compose up -d --remove-orphans'
] WHERE builtin AND deploy_commands = ARRAY[
    'docker rm -f hinoko-self-update >/dev/null 2>&1 || true',
    'docker run -d --name hinoko-self-update -v /var/run/docker.sock:/var/run/docker.sock -v "$PWD:$PWD" -w "$PWD" docker:cli compose up -d --build --remove-orphans'
];
