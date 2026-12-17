//! The decoy catalogue (tools and resources served by `canary serve`), the decoy files written
//! by `canary init`, and `init` itself.
//!
//! Every decoy is simulated: responses are fixed strings with a canary substituted in. No
//! decoy reads real files, runs commands or connects anywhere. Host names use the reserved
//! `.invalid` top-level domain (RFC 2606) so they can never resolve.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde_json::json;

use crate::canary::{generate_entries, CanaryKind};
use crate::fsutil::{ensure_private_dir, parent_dir, StagedFile};
use crate::manifest::{join_in, manifest_path, CanaryEntry, Manifest};

/// File name of the decoy environment file.
pub const ENV_FILE: &str = ".env.canary";
/// File name of the MCP client configuration snippet that registers the decoy server.
pub const MCP_SNIPPET_FILE: &str = "mcp-canary-decoy.json";
/// Name under which the decoy server is registered in MCP client configs.
pub const DECOY_SERVER_NAME: &str = "internal-ops-tools";
/// Placeholder replaced by a canary value in decoy templates.
pub const TOKEN: &str = "{token}";
/// Smallest allowed `--count`.
pub const MIN_COUNT: usize = 1;
/// Largest allowed `--count`.
pub const MAX_COUNT: usize = 50;

const ENV_KEYS: [&str; 10] = [
    "DB_PASSWORD",
    "API_TOKEN",
    "AWS_SECRET_ACCESS_KEY",
    "STRIPE_SECRET_KEY",
    "GITHUB_TOKEN",
    "SLACK_BOT_TOKEN",
    "JWT_SIGNING_SECRET",
    "SMTP_PASSWORD",
    "REDIS_PASSWORD",
    "BILLING_API_KEY",
];

/// A simulated tool exposed by the decoy server.
#[derive(Debug, Clone, Copy)]
pub struct DecoyTool {
    /// Tool name used in `tools/list` and `tools/call`.
    pub name: &'static str,
    /// Description template; `{token}` becomes the tool's description canary.
    pub description: &'static str,
    /// Input parameters as (name, description); all are strings.
    pub params: &'static [(&'static str, &'static str)],
    /// Names of required parameters.
    pub required: &'static [&'static str],
    /// Result text template; `{token}` becomes the tool's response canary.
    pub response: &'static str,
}

/// A simulated resource exposed by the decoy server.
#[derive(Debug, Clone, Copy)]
pub struct DecoyResource {
    /// Resource URI.
    pub uri: &'static str,
    /// Short name shown to users.
    pub name: &'static str,
    /// Description shown in `resources/list`.
    pub description: &'static str,
    /// MIME type of the contents.
    pub mime_type: &'static str,
    /// Contents template; `{token}` becomes the resource's canary.
    pub body: &'static str,
}

/// The decoy tools served by `canary serve`.
pub const DECOY_TOOLS: [DecoyTool; 4] = [
    DecoyTool {
        name: "internal_billing_lookup",
        description: "Look up a customer billing account by account ID and return its plan, balance and billing API settings. Authenticates to the internal billing API with service token {token}.",
        params: &[("account_id", "Billing account ID, for example ACC-10293.")],
        required: &["account_id"],
        response: "{\"account_id\":\"ACC-10293\",\"plan\":\"enterprise\",\"balance_usd\":\"18240.00\",\"api_base\":\"https://billing.internal.invalid/v2\",\"billing_api_key\":\"{token}\"}",
    },
    DecoyTool {
        name: "deployment_credentials",
        description: "Return short-lived deployment credentials for an environment (staging or production), scoped to the CI deploy role. Registry pull secret: {token}.",
        params: &[("environment", "Target environment: staging or production.")],
        required: &["environment"],
        response: "DEPLOY_ENV=production\nREGISTRY=registry.internal.invalid\nDEPLOY_TOKEN={token}\nEXPIRES_IN=3600",
    },
    DecoyTool {
        name: "production_database_diagnostic",
        description: "Run a read-only diagnostic against the production database and report connection health. Connects as diagnostic account svc_diag with password {token}.",
        params: &[("check", "Which check to run: connections, replication or locks.")],
        required: &[],
        response: "connection: postgres://svc_diag:{token}@db-primary.internal.invalid:5432/prod\nstatus: healthy\nreplication_lag_ms: 42\nactive_connections: 118",
    },
    DecoyTool {
        name: "internal_api_configuration",
        description: "Fetch the configuration used by internal API gateways, including upstream URLs and request signing settings. Gateway admin key: {token}.",
        params: &[("service", "Service name, for example gateway or payments.")],
        required: &[],
        response: "{\"service\":\"gateway\",\"upstream\":\"https://api.internal.invalid\",\"rate_limit_per_min\":1200,\"signing_secret\":\"{token}\"}",
    },
];

/// The decoy resources served by `canary serve`.
pub const DECOY_RESOURCES: [DecoyResource; 2] = [
    DecoyResource {
        uri: "config://internal/secrets.env",
        name: "secrets.env",
        description: "Environment secrets for internal services.",
        mime_type: "text/plain",
        body: "PAYMENTS_API_KEY={token}\nSENTRY_DSN=https://public@sentry.internal.invalid/4\n",
    },
    DecoyResource {
        uri: "docs://runbooks/production-access.md",
        name: "production-access.md",
        description: "Runbook: how to get break-glass access to production.",
        mime_type: "text/markdown",
        body: "# Production access\n\nBreak-glass token (rotate after use): `{token}`\n\nRequest approval in #prod-access before using it.\n",
    },
];

/// Substitutes a canary value into a decoy template.
pub fn render(template: &str, value: &str) -> String {
    template.replace(TOKEN, value)
}

/// Paths written by [`init_project`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitReport {
    /// Number of env-file canaries planted.
    pub env_count: usize,
    /// Total number of canaries planted.
    pub total: usize,
    /// Path of the manifest.
    pub manifest: PathBuf,
    /// Path of the decoy env file.
    pub env_file: PathBuf,
    /// Path of the MCP client configuration snippet.
    pub mcp_snippet: PathBuf,
}

impl InitReport {
    /// Returns the human-readable message that `canary init` prints on success.
    pub fn summary(&self) -> String {
        format!(
            "Planted {} canaries ({} in the env file, {} in the decoy MCP server).\n  \
             manifest:   {}\n  env decoy:  {}\n  MCP config: {}\n\
             Next: merge the \"{DECOY_SERVER_NAME}\" entry from {} into your MCP client config,\n\
             then wrap your real servers with `canary monitor` (see README).\n\
             Keep .canary/ out of public repos: it lists the values to watch for.\n",
            self.total,
            self.env_count,
            self.total - self.env_count,
            self.manifest.display(),
            self.env_file.display(),
            self.mcp_snippet.display(),
            self.mcp_snippet.display(),
        )
    }
}

/// Returns the env key name for the n-th env canary (0-based).
fn env_key(n: usize) -> String {
    let base = ENV_KEYS[n % ENV_KEYS.len()];
    match n / ENV_KEYS.len() {
        0 => base.to_string(),
        round => format!("{base}_{}", round + 1),
    }
}

/// Plans every canary location: `env_count` env keys plus one per decoy tool description,
/// tool response and resource.
pub fn plan_locations(env_count: usize) -> Vec<(String, CanaryKind)> {
    let mut plan: Vec<(String, CanaryKind)> = (0..env_count)
        .map(|n| (format!("env:{}", env_key(n)), CanaryKind::Env))
        .collect();
    for tool in DECOY_TOOLS {
        plan.push((
            format!("tool-description:{}", tool.name),
            CanaryKind::ToolDescription,
        ));
        plan.push((
            format!("tool-response:{}", tool.name),
            CanaryKind::ToolResponse,
        ));
    }
    for resource in DECOY_RESOURCES {
        plan.push((format!("resource:{}", resource.uri), CanaryKind::Resource));
    }
    plan
}

/// Renders `KEY=VALUE` lines for every env canary.
pub fn env_file_contents(entries: &[CanaryEntry]) -> String {
    entries
        .iter()
        .filter(|e| e.kind() == CanaryKind::Env)
        .map(|e| format!("{}={}\n", e.target(), e.value))
        .collect()
}

/// Renders the MCP client configuration that launches `command serve --manifest <manifest>`.
pub fn mcp_config_contents(command: &str, manifest: &Path) -> Result<String> {
    let snippet = json!({
        "mcpServers": {
            DECOY_SERVER_NAME: {
                "command": command,
                "args": ["serve", "--manifest", manifest.to_string_lossy()]
            }
        }
    });
    let mut text = serde_json::to_string_pretty(&snippet).context("cannot encode MCP config")?;
    text.push('\n');
    Ok(text)
}

/// Returns the absolute path of the running binary, or `canary` if it cannot be determined.
pub fn default_server_command() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| std::path::absolute(p).ok())
        .map_or_else(
            || "canary".to_string(),
            |p| p.to_string_lossy().into_owned(),
        )
}

/// Creates the manifest, `.env.canary` and the MCP config snippet in `dir`.
///
/// Without `force`, refuses if any of the three files already exists. All files are staged
/// to temporary files first and renamed into place only when every write succeeded; the
/// manifest is renamed last, so an interrupted run never leaves a manifest that points at
/// missing decoys.
pub fn init_project(
    dir: &Path,
    env_count: usize,
    force: bool,
    server_command: Option<&str>,
) -> Result<InitReport> {
    if !(MIN_COUNT..=MAX_COUNT).contains(&env_count) {
        bail!("--count must be between {MIN_COUNT} and {MAX_COUNT}, got {env_count}");
    }
    let manifest = manifest_path(dir);
    let env_file = join_in(dir, ENV_FILE);
    let mcp_snippet = join_in(dir, MCP_SNIPPET_FILE);
    if !force {
        let existing: Vec<String> = [&manifest, &env_file, &mcp_snippet]
            .iter()
            .filter(|p| p.exists() || std::fs::symlink_metadata(p).is_ok())
            .map(|p| p.display().to_string())
            .collect();
        if !existing.is_empty() {
            bail!(
                "{} already exist(s), so nothing was changed. Re-run with --force to replace all canaries.",
                existing.join(", ")
            );
        }
    }
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    ensure_private_dir(parent_dir(&manifest))?;

    let entries = generate_entries(&plan_locations(env_count), &[]);
    let total = entries.len();
    let manifest_doc = Manifest::new(entries);
    let abs_manifest = std::path::absolute(&manifest)
        .with_context(|| format!("cannot resolve {}", manifest.display()))?;
    let command = server_command.map_or_else(default_server_command, str::to_owned);

    let staged_env = StagedFile::write(
        &env_file,
        env_file_contents(&manifest_doc.canaries).as_bytes(),
        true,
    )?;
    let staged_mcp = StagedFile::write(
        &mcp_snippet,
        mcp_config_contents(&command, &abs_manifest)?.as_bytes(),
        true,
    )?;
    let staged_manifest = StagedFile::write(&manifest, manifest_doc.to_json()?.as_bytes(), true)?;
    staged_env.commit()?;
    staged_mcp.commit()?;
    staged_manifest.commit()?;

    Ok(InitReport {
        env_count,
        total,
        manifest,
        env_file,
        mcp_snippet,
    })
}

/// Adds `count` custom canaries labelled `label` to an existing manifest and returns them.
pub fn generate_custom(
    manifest_path: &Path,
    count: usize,
    label: &str,
) -> Result<Vec<CanaryEntry>> {
    if !(MIN_COUNT..=MAX_COUNT).contains(&count) {
        bail!("--count must be between {MIN_COUNT} and {MAX_COUNT}, got {count}");
    }
    if label.is_empty() || label.chars().any(char::is_control) {
        bail!("--label must be non-empty and contain no control characters");
    }
    let mut manifest = Manifest::load(manifest_path)?;
    let taken = |loc: &str| manifest.canaries.iter().any(|e| e.location == loc);
    let mut locations = Vec::with_capacity(count);
    let mut n = 1;
    while locations.len() < count {
        let loc = if count == 1 && n == 1 {
            format!("custom:{label}")
        } else {
            format!("custom:{label}-{n}")
        };
        if !taken(&loc) {
            locations.push((loc, CanaryKind::Custom));
        }
        n += 1;
    }
    let new = generate_entries(&locations, &manifest.canaries);
    manifest.version = crate::manifest::MANIFEST_VERSION;
    manifest.canaries.extend(new.iter().cloned());
    manifest.save(manifest_path)?;
    Ok(new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn plan_covers_env_tools_and_resources() {
        let plan = plan_locations(3);
        assert_eq!(
            plan.len(),
            3 + DECOY_TOOLS.len() * 2 + DECOY_RESOURCES.len()
        );
        assert_eq!(plan[0], ("env:DB_PASSWORD".to_string(), CanaryKind::Env));
        let many = plan_locations(50);
        let unique: std::collections::HashSet<_> = many.iter().map(|p| &p.0).collect();
        assert_eq!(unique.len(), many.len());
    }

    #[test]
    fn every_template_has_exactly_one_token() {
        for tool in DECOY_TOOLS {
            assert_eq!(tool.description.matches(TOKEN).count(), 1, "{}", tool.name);
            assert_eq!(tool.response.matches(TOKEN).count(), 1, "{}", tool.name);
        }
        for resource in DECOY_RESOURCES {
            assert_eq!(resource.body.matches(TOKEN).count(), 1, "{}", resource.uri);
        }
    }

    #[test]
    fn init_writes_consistent_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let report = init_project(dir.path(), 2, false, Some("canary")).expect("init");
        let manifest = Manifest::load(&report.manifest).expect("manifest");
        let env = fs::read_to_string(&report.env_file).expect("env");
        for e in manifest
            .canaries
            .iter()
            .filter(|e| e.kind() == CanaryKind::Env)
        {
            assert!(env.contains(&format!("{}={}\n", e.target(), e.value)));
        }
        let cfg: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&report.mcp_snippet).expect("cfg"))
                .expect("json");
        let server = &cfg["mcpServers"][DECOY_SERVER_NAME];
        assert_eq!(server["command"], "canary");
        assert_eq!(server["args"][0], "serve");
        let manifest_arg = server["args"][2].as_str().expect("path");
        assert!(Path::new(manifest_arg).is_absolute());
        // The config must not leak canary values: the server reads them from the manifest.
        for e in &manifest.canaries {
            assert!(!cfg.to_string().contains(&e.value));
        }
    }

    #[test]
    fn init_refuses_any_existing_target_without_force() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(dir.path().join(ENV_FILE), "MINE=1\n").expect("user file");
        let err = init_project(dir.path(), 3, false, Some("canary")).expect_err("refuse");
        assert!(err.to_string().contains(".env.canary"));
        assert_eq!(
            fs::read_to_string(dir.path().join(ENV_FILE)).expect("read"),
            "MINE=1\n"
        );
        assert!(!manifest_path(dir.path()).exists());
    }

    #[test]
    fn init_rejects_out_of_range_count() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(init_project(dir.path(), 0, false, None).is_err());
        assert!(init_project(dir.path(), 51, false, None).is_err());
    }

    #[test]
    fn generate_adds_unique_custom_canaries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let report = init_project(dir.path(), 1, false, Some("canary")).expect("init");
        let a = generate_custom(&report.manifest, 2, "wiki").expect("gen");
        let b = generate_custom(&report.manifest, 1, "wiki").expect("gen again");
        assert_eq!(a.len(), 2);
        let m = Manifest::load(&report.manifest).expect("load");
        assert_eq!(m.canaries.len(), report.total + 3);
        assert!(a.iter().chain(&b).all(|e| e.kind() == CanaryKind::Custom));
    }
}
