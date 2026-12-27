//! Independent owner for a Windows Docker launch. It acquires the original
//! handles before any request is submitted. Closing its private channel transfers cleanup
//! without requiring a functioning daemon, runtime, or new process at shutdown.

mod process;

use self::process::OwnerProcess;
use crate::container::backends::{BackendError, LaunchSpec};
use crate::container::engine::{ContainerEngine, container_run_args};
use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
use std::{
    fs::{File, OpenOptions},
    io,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::windows::named_pipe::{NamedPipeServer, ServerOptions},
};
use windows::Win32::{
    Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE},
    Storage::FileSystem::FILE_SHARE_READ,
    System::Threading::GetCurrentProcess,
};

pub(crate) struct GuardedOwner {
    child: OwnerProcess,
    channel: Option<BufReader<NamedPipeServer>>,
    request_released: bool,
}

#[derive(Clone, Copy)]
enum OwnerScope {
    Independent,
    // A modeled API has no daemon or guest. Its entire fixture, including the
    // owner, may remain inside Cargo's test Job for automatic teardown.
    #[cfg(test)]
    Model,
}

impl Drop for GuardedOwner {
    fn drop(&mut self) {
        // A stalled/denied PowerShell startup must give back the duplicated
        // locks. Once the request may have reached the owner, only its own
        // reconciliation may release them.
        if !self.request_released {
            self.child.cancel_before_create();
        }
    }
}

impl GuardedOwner {
    pub(crate) async fn prepare(
        engine: &dyn ContainerEngine,
        name: &str,
        token: &str,
        guards: &[File],
    ) -> io::Result<Self> {
        let (host, daemon) = engine
            .guarded_daemon()
            .ok_or_else(|| io::Error::other("unbound Windows Docker daemon"))?;
        let prefix = "npipe:////./pipe/";
        let pipe = host
            .get(prefix.len()..)
            .filter(|s| host[..prefix.len()].eq_ignore_ascii_case(prefix) && !s.is_empty())
            .ok_or_else(|| io::Error::other("not a local Docker pipe"))?;
        let driver = engine.driver_std_command()?;
        Self::start(
            driver.get_program(),
            (pipe, daemon),
            (name, token),
            guards,
            include_str!("guarded_docker_http.ps1"),
            OwnerScope::Independent,
        )
        .await
    }

    async fn start(
        driver: &std::ffi::OsStr,
        (pipe, daemon): (&str, &str),
        (name, token): (&str, &str),
        guards: &[File],
        transport: &str,
        scope: OwnerScope,
    ) -> io::Result<Self> {
        // The bound driver already holds the verified leaf against writers or
        // deletion across this second open. Keep that pin in the owner as well.
        let pin = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ.0)
            .open(driver)?;
        let channel_name = format!("mcp-writ-owner-{}", uuid::Uuid::new_v4());
        let channel = ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .max_instances(1)
            .create(format!(r"\\.\pipe\{channel_name}"))?;
        // The generated name is the only interpolated setup value. The client
        // connects to the first instance we already own, and is authenticated
        // before we transmit any launch data or duplicate a guard.
        let script = format!(
            "$ErrorActionPreference='Stop'\n$lease = [IO.Pipes.NamedPipeClientStream]::new('.', '{channel_name}', [IO.Pipes.PipeDirection]::InOut)\n$lease.Connect(10000)\n{transport}\n{}",
            include_str!("guarded_cleanup.ps1")
        );
        let child = OwnerProcess::launch(&script, matches!(scope, OwnerScope::Independent))?;
        let mut owner = Self {
            child,
            channel: None,
            request_released: false,
        };
        // PowerShell itself needs more than ten seconds to start on a busy
        // host; one that fails to start ends the wait at once.
        tokio::select! {
            result = tokio::time::timeout(Duration::from_secs(30), channel.connect()) => {
                result.map_err(|_| io::ErrorKind::TimedOut)??;
            }
            result = owner.child.wait() => {
                return Err(io::Error::other(format!("Docker cleanup owner exited before connecting: {}", result?)));
            }
        }
        owner.child.verify_peer(&channel)?;
        owner.channel = Some(BufReader::new(channel));
        let target = owner.child.raw();
        for file in guards.iter().chain([&pin]) {
            let mut duplicate = HANDLE::default();
            // SAFETY: both process and source handles are live. Windows closes
            // each non-inheritable duplicate when this specific owner exits.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                DuplicateHandle(
                    GetCurrentProcess(),
                    HANDLE(file.as_raw_handle()),
                    target,
                    &mut duplicate,
                    0,
                    false,
                    DUPLICATE_SAME_ACCESS,
                )
            }
            .map_err(io::Error::other)?;
        }
        let settings = nojson::object(|obj| {
            obj.member("pipe", pipe)?;
            obj.member("daemon", daemon)?;
            obj.member("name", name)?;
            obj.member("token", token)
        });
        tokio::time::timeout(
            Duration::from_secs(5),
            owner.write_line(&settings.to_string()),
        )
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
        if owner.reply(Duration::from_secs(10)).await? != "R" {
            return Err(io::Error::other(
                "Docker cleanup owner did not accept the locks",
            ));
        }
        Ok(owner)
    }

    async fn write_line(&mut self, text: &str) -> io::Result<()> {
        let input = self
            .channel
            .as_mut()
            .ok_or_else(|| io::Error::other("owner lease closed"))?
            .get_mut();
        input.write_all(text.as_bytes()).await?;
        input.write_all(b"\n").await?;
        input.flush().await
    }

    async fn reply(&mut self, duration: Duration) -> io::Result<String> {
        let mut line = String::new();
        let channel = self
            .channel
            .as_mut()
            .ok_or_else(|| io::Error::other("owner lease closed"))?;
        let n = tokio::time::timeout(duration, channel.read_line(&mut line))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        if n == 0 {
            return Err(io::Error::other(
                "Windows Docker owner closed its result pipe",
            ));
        }
        Ok(line.trim_end().to_owned())
    }

    pub(crate) async fn create(
        &mut self,
        spec: &LaunchSpec,
        token: &str,
    ) -> Result<String, BackendError> {
        let image = spec
            .image
            .as_deref()
            .ok_or_else(|| BackendError::LaunchFailed("missing Hyper-V image".into()))?;
        let version = spec
            .image_os_version
            .as_deref()
            .ok_or_else(|| BackendError::LaunchFailed("missing Windows image build".into()))?;
        let args = container_run_args(
            &crate::container::backends::hyperv::run_options(spec),
            image,
        );
        let values = |flag| {
            args.windows(2)
                .filter(|a| a[0] == flag)
                .map(|a| a[1].as_str())
                .collect::<Vec<_>>()
        };
        let config = nojson::object(|f| {
            f.member("Image", image)?;
            f.member("User", "ContainerAdministrator")?;
            f.member("Entrypoint", values("--entrypoint"))?;
            f.member("Env", values("-e"))?;
            f.member("OpenStdin", true)?;
            f.member("StdinOnce", true)?;
            f.member("AttachStdin", true)?;
            f.member("AttachStdout", true)?;
            f.member("AttachStderr", true)?;
            f.member(
                "Healthcheck",
                nojson::object(|v| v.member("Test", ["NONE"])),
            )?;
            f.member(
                "Labels",
                nojson::object(|v| v.member("org.mcp-writ.launch", token)),
            )?;
            f.member(
                "HostConfig",
                nojson::object(|h| {
                    h.member("Binds", values("-v"))?;
                    h.member("AutoRemove", true)?;
                    h.member("Isolation", "hyperv")
                }),
            )
        });
        let request = nojson::object(|f| {
            f.member("image", image)?;
            f.member("version", version)?;
            f.member("digest", spec.authorized_image_digest.as_deref())?;
            f.member("config", &config)
        })
        .to_string();
        self.request_released = true;
        tokio::time::timeout(Duration::from_secs(5), self.write_line(&request))
            .await
            .map_err(|e| self.unconfirmed(e))?
            .map_err(|e| self.unconfirmed(e))?;
        let reply = self
            .reply(Duration::from_secs(85))
            .await
            .map_err(|e| self.unconfirmed(e))?;
        if let Some((id, isolation)) = reply
            .strip_prefix("C ")
            .and_then(|s| s.split_once(' '))
            .filter(|(s, _)| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            if let Err(error) =
                crate::container::backends::hyperv::verify_recorded_isolation(isolation, id)
            {
                self.cleanup().await?;
                return Err(error);
            }
            return Ok(id.to_string());
        }
        if let Some(error) = reply.strip_prefix("F ") {
            return Err(BackendError::LaunchFailed(error.into()));
        }
        Err(self.unconfirmed(reply.strip_prefix("U ").unwrap_or(&reply)))
    }

    fn unconfirmed(&self, e: impl std::fmt::Display) -> BackendError {
        BackendError::CleanupFailed(format!(
            "Windows Docker owner {} retains cleanup: {e}",
            self.child.id
        ))
    }

    pub(crate) async fn cleanup(&mut self) -> Result<(), BackendError> {
        drop(self.channel.take());
        let result = tokio::time::timeout(Duration::from_secs(20), self.child.wait()).await;
        match result {
            Ok(Ok(0)) => Ok(()),
            Ok(Ok(status)) => Err(self.unconfirmed(status)),
            Ok(Err(e)) => Err(self.unconfirmed(e)),
            Err(e) => Err(self.unconfirmed(e)),
        }
    }
}
#[cfg(test)]
mod tests;
