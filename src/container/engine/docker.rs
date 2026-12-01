//! The Docker engine — the `docker` CLI resolved once to a trusted path.

use super::{
    BoxFuture, ContainerEngine, EngineError, bounded_cmd_output, bounded_driver_output,
    confirm_image_removed, run_cli_args, run_image_build, run_info, spawn_container_run,
};
use crate::trusted_path::BoundDriver;

pub struct DockerEngine {
    /// The driver bound at [`DockerEngine::resolve`] — the validated
    /// canonical path *plus* the pinned file identity. Every
    /// subprocess re-verifies that identity before spawning, so a
    /// binary replaced after resolution fails closed rather than
    /// running under the resolved name.
    exe: std::sync::Arc<BoundDriver>,
    #[cfg(windows)]
    daemon: Option<(String, String)>,
}

impl DockerEngine {
    /// Resolve `docker` to a bound executable — the one moment PATH is
    /// consulted, under the administrator provenance class: a hit in
    /// a caller-managed directory refuses rather than falling
    /// through (the same-name shadow is the substitution this
    /// resolution exists to close), and `MCP_WRIT_DOCKER_EXE` supplies
    /// an explicit path instead.
    pub fn resolve() -> Result<Self, EngineError> {
        let exe = crate::trusted_path::resolve_cli("docker").map_err(EngineError::NotAvailable)?;
        Ok(Self {
            exe: exe.into(),
            #[cfg(windows)]
            daemon: None,
        })
    }

    /// A test stand-in with a caller-chosen program spelling — never
    /// reachable from production resolution.
    #[cfg(test)]
    pub(crate) fn for_test(exe: &str) -> Self {
        Self {
            exe: BoundDriver::for_test(exe).into(),
            #[cfg(windows)]
            daemon: None,
        }
    }

    #[cfg(windows)]
    async fn docker_value(&self, args: &[&str]) -> Result<String, EngineError> {
        let mut command = self.driver_command()?;
        command.args(args);
        let output = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            bounded_cmd_output(&mut command, true),
        )
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
        if !output.status.success() {
            return Err(EngineError::CommandFailed {
                engine: "docker".into(),
                message: String::from_utf8_lossy(&output.stderr).into(),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }
}

impl ContainerEngine for DockerEngine {
    fn name(&self) -> &str {
        "docker"
    }

    fn program(&self) -> &str {
        self.exe.program()
    }

    fn driver_command(&self) -> std::io::Result<tokio::process::Command> {
        self.driver_std_command().map(Into::into)
    }

    fn driver_std_command(&self) -> std::io::Result<std::process::Command> {
        let command = self.exe.std_command()?;
        #[cfg(windows)]
        let command = {
            let mut command = command;
            if let Some((host, _)) = &self.daemon {
                command
                    .env_remove("DOCKER_CONTEXT")
                    .env("DOCKER_HOST", host);
            }
            command
        };
        Ok(command)
    }

    #[cfg(windows)]
    fn bind_hyperv_daemon(&self) -> BoxFuture<'_, Result<Box<dyn ContainerEngine>, EngineError>> {
        Box::pin(async move {
            // The CLI resolves the effective context, including DOCKER_HOST.
            // A Windows host-directory bind is supported on a local pipe.
            let host = self
                .docker_value(&[
                    "context",
                    "inspect",
                    "--format",
                    "{{.Endpoints.docker.Host}}",
                ])
                .await?;
            if !host.to_ascii_lowercase().starts_with("npipe:////./pipe/") {
                return Err(EngineError::Unsupported(
                    "guarded Hyper-V mounts require a local Docker named pipe".into(),
                ));
            }
            let mut engine = Self {
                exe: self.exe.clone(),
                daemon: Some((host.clone(), String::new())),
            };
            let identity = engine
                .docker_value(&["info", "--format", "{{.OSType}} {{.ID}}"])
                .await?;
            let id = identity
                .strip_prefix("windows ")
                .filter(|id| {
                    !id.is_empty()
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b':')
                })
                .ok_or_else(|| {
                    EngineError::NotAvailable("cannot identify the Windows Docker daemon".into())
                })?;
            engine.daemon = Some((host, id.to_owned()));
            Ok(Box::new(engine) as Box<dyn ContainerEngine>)
        })
    }

    #[cfg(windows)]
    fn guarded_daemon(&self) -> Option<(&str, &str)> {
        self.daemon
            .as_ref()
            .map(|(host, id)| (host.as_str(), id.as_str()))
    }

    fn build<'a>(
        &'a self,
        dockerfile_path: &'a str,
        tag: &'a str,
        context_dir: &'a str,
        no_cache: bool,
    ) -> BoxFuture<'a, Result<(), EngineError>> {
        Box::pin(async move {
            run_image_build(
                &self.exe,
                "docker",
                "build",
                dockerfile_path,
                tag,
                context_dir,
                no_cache,
            )
            .await
        })
    }

    fn inspect<'a>(&'a self, image: &'a str) -> BoxFuture<'a, Result<String, EngineError>> {
        Box::pin(async move {
            let mut cmd = self.driver_command()?;
            cmd.args(["image", "inspect", image]);
            // Bounded drains keep an engine flood from growing
            // memory; kill_on_drop rides inside the helper.
            let output = bounded_cmd_output(&mut cmd, true).await?;
            if !output.status.success() {
                return Err(EngineError::CommandFailed {
                    engine: "docker".into(),
                    message: String::from_utf8_lossy(&output.stderr).into_owned(),
                });
            }
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        })
    }

    fn tag<'a>(
        &'a self,
        source: &'a str,
        target: &'a str,
    ) -> BoxFuture<'a, Result<(), EngineError>> {
        Box::pin(async move {
            run_cli_args(&self.exe, "docker", &["image", "tag", source, target]).await
        })
    }

    fn remove_image<'a>(&'a self, image: &'a str) -> BoxFuture<'a, Result<(), EngineError>> {
        Box::pin(async move {
            run_cli_args(&self.exe, "docker", &["image", "rm", image]).await?;
            confirm_image_removed(self, image).await
        })
    }

    fn info<'a>(&'a self) -> BoxFuture<'a, Result<String, EngineError>> {
        #[cfg(windows)]
        if self.daemon.is_some() {
            return Box::pin(async move {
                self.docker_value(&["info", "--format", "{{json .}}"]).await
            });
        }
        Box::pin(async move { run_info(&self.exe, Some("{{json .}}")).await })
    }

    fn run<'a>(
        &'a self,
        image: &'a str,
        args: &'a [&'a str],
        stdin_pipe: bool,
    ) -> BoxFuture<'a, Result<tokio::process::Child, EngineError>> {
        spawn_container_run(self, image, args, stdin_pipe)
    }

    fn is_available(&self) -> bool {
        bounded_driver_output(&self.exe, &["--version"])
            .map(|o| o.status.success() && super::version_answers_as(&o, "docker"))
            .unwrap_or(false)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn guarded_info_and_image_inspection_use_the_launch_endpoint() {
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("docker.cmd");
        std::fs::write(&fake,concat!(
            "@echo off\r\n",
            "if \"%1\"==\"context\" (echo npipe:////./pipe/writ-endpoint-model& exit /b 0)\r\n",
            "if defined DOCKER_CONTEXT exit /b 2\r\n",
            "if not \"%DOCKER_HOST%\"==\"npipe:////./pipe/writ-endpoint-model\" exit /b 3\r\n",
            "if \"%1\"==\"image\" (echo [{\"Id\":\"owned-image\"}]& exit /b 0)\r\n",
            "if \"%~3\"==\"{{.OSType}} {{.ID}}\" (echo windows model-daemon& exit /b 0)\r\n",
            "if \"%1\"==\"info\" (echo {\"ID\":\"model-daemon\",\"OSType\":\"windows\"}& exit /b 0)\r\n",
            "exit /b 4\r\n",
        )).unwrap();
        let engine = DockerEngine::for_test(fake.to_str().unwrap())
            .bind_hyperv_daemon()
            .await
            .unwrap();
        assert_eq!(
            engine.guarded_daemon(),
            Some(("npipe:////./pipe/writ-endpoint-model", "model-daemon"))
        );
        assert!(engine.info().await.unwrap().contains("model-daemon"));
        assert!(
            engine
                .inspect("owned-image")
                .await
                .unwrap()
                .contains("owned-image")
        );
    }
}
