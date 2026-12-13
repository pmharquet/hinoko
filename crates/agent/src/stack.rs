//! Guesses a project's main framework or language from its files.

use std::path::Path;

/// npm dependencies that name a framework, most specific first.
const NPM_FRAMEWORKS: &[(&str, &str)] = &[
    ("next", "Next.js"),
    ("nuxt", "Nuxt"),
    ("@sveltejs/kit", "SvelteKit"),
    ("astro", "Astro"),
    ("@remix-run/react", "Remix"),
    ("@angular/core", "Angular"),
    ("@nestjs/core", "NestJS"),
    ("vue", "Vue"),
    ("svelte", "Svelte"),
    ("react", "React"),
    ("express", "Express"),
    ("fastify", "Fastify"),
    ("vite", "Vite"),
];

/// Python packages that name a framework.
const PYTHON_FRAMEWORKS: &[(&str, &str)] = &[
    ("django", "Django"),
    ("fastapi", "FastAPI"),
    ("flask", "Flask"),
];

/// Files that name a language when nothing more specific is found, in order.
const MARKERS: &[(&str, &str)] = &[
    ("Cargo.toml", "Rust"),
    ("go.mod", "Go"),
    ("composer.json", "PHP"),
    ("Gemfile", "Ruby"),
    ("pom.xml", "Java"),
    ("build.gradle", "Java"),
    ("build.gradle.kts", "Kotlin"),
    ("mix.exs", "Elixir"),
    ("deno.json", "Deno"),
    ("compose.yaml", "Docker"),
    ("docker-compose.yml", "Docker"),
    ("Dockerfile", "Docker"),
];

pub fn detect(dir: &Path) -> Option<String> {
    if let Some(stack) = node(dir) {
        return Some(stack);
    }
    if let Some(stack) = python(dir) {
        return Some(stack);
    }
    if dir.join("artisan").is_file() {
        return Some("Laravel".into());
    }
    if dir.join("bin/rails").is_file() {
        return Some("Rails".into());
    }
    MARKERS
        .iter()
        .find(|(file, _)| dir.join(file).is_file())
        .map(|(_, stack)| (*stack).into())
}

fn node(dir: &Path) -> Option<String> {
    let text = std::fs::read_to_string(dir.join("package.json")).ok()?;
    let json: serde_json::Value = serde_json::from_str(&text).ok()?;
    let has = |name: &str| {
        ["dependencies", "devDependencies"]
            .iter()
            .any(|key| json.get(key).and_then(|d| d.get(name)).is_some())
    };
    let stack = NPM_FRAMEWORKS
        .iter()
        .find(|(dep, _)| has(dep))
        .map_or("Node.js", |(_, stack)| stack);
    Some(stack.into())
}

fn python(dir: &Path) -> Option<String> {
    let text = ["pyproject.toml", "requirements.txt", "Pipfile"]
        .iter()
        .filter_map(|file| std::fs::read_to_string(dir.join(file)).ok())
        .collect::<Vec<_>>();
    if text.is_empty() {
        return None;
    }
    let all = text.join("\n").to_lowercase();
    let stack = PYTHON_FRAMEWORKS
        .iter()
        .find(|(package, _)| all.contains(package))
        .map_or("Python", |(_, stack)| stack);
    Some(stack.into())
}
