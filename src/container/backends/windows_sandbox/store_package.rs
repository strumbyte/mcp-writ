//! Identify the signed Windows Sandbox package registered for the current user.
use std::path::PathBuf;
use std::time::Duration;

use windows::ApplicationModel::PackageSignatureKind;
use windows::Management::Deployment::{PackageManager, PackageTypes};
use windows::Win32::Foundation::{E_ACCESSDENIED, E_UNEXPECTED};
use windows::core::{Error, HSTRING};

const SANDBOX_FAMILY: &str = "MicrosoftWindows.WindowsSandbox_cw5n1h2txyewy";

/// Older package names can still be resolved through the ordinary driver ACL checks.
pub(super) async fn installed() -> Result<Option<(PathBuf, String)>, String> {
    query_with_deadline(
        crate::container::windows_probe::PROBE_TIMEOUT,
        registered_package,
    )
    .await
}

async fn query_with_deadline(
    deadline: Duration,
    query: impl FnOnce() -> windows::core::Result<Option<(PathBuf, String)>> + Send + 'static,
) -> Result<Option<(PathBuf, String)>, String> {
    // Deployment service calls are synchronous. A stalled, read-only lookup
    // must not delay a Tokio worker or hold the runtime open during shutdown.
    let (send, result) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("wsb-package-lookup".into())
        .spawn(move || {
            let _ = send.send(query());
        })
        .map_err(|error| format!("cannot start Windows Sandbox package lookup: {error}"))?;
    tokio::time::timeout(deadline, result)
        .await
        .map_err(|_| format!("Windows Sandbox package lookup timed out after {deadline:?}"))?
        .map_err(|_| "Windows Sandbox package lookup stopped without a result".to_owned())?
        .map_err(|error| format!("Windows Sandbox package registration: {error}"))
}

fn registered_package() -> windows::core::Result<Option<(PathBuf, String)>> {
    let manager = PackageManager::new()?;
    let packages = manager.FindPackagesByUserSecurityIdPackageFamilyNameWithPackageTypes(
        &HSTRING::new(),
        &HSTRING::from(SANDBOX_FAMILY),
        PackageTypes::Main,
    )?;
    // Use the fallible iterator methods. The Rust IntoIterator projection can
    // turn a failed query into an empty collection.
    let iter = packages.First()?;
    if !iter.HasCurrent()? {
        return Ok(None);
    }
    let package = iter.Current()?;
    if iter.MoveNext()? {
        return Err(Error::new(
            E_UNEXPECTED,
            "multiple main Windows Sandbox packages are registered",
        ));
    }
    let id = package.Id()?;
    let status = package.Status()?;
    if !trusted_registration(
        &id.FamilyName()?.to_string(),
        package.SignatureKind()?,
        package.IsDevelopmentMode()?,
        status.VerifyIsOK()?,
    ) || status.IsPartiallyStaged()?
        || package.IsStub()?
    {
        return Err(Error::new(
            E_ACCESSDENIED,
            "registration does not identify a healthy, installed, Microsoft-signed Windows Sandbox package",
        ));
    }
    // InstalledPath identifies the original deployment, even for packages
    // that also expose mutable or redirected content.
    Ok(Some((
        PathBuf::from(package.InstalledPath()?.to_os_string()),
        id.FullName()?.to_string(),
    )))
}

fn trusted_registration(
    family: &str,
    signature: PackageSignatureKind,
    development: bool,
    healthy: bool,
) -> bool {
    family == SANDBOX_FAMILY
        && matches!(
            signature,
            PackageSignatureKind::Store | PackageSignatureKind::System
        )
        && !development
        && healthy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stalled_query_releases_the_caller_before_the_service_answers() {
        let (release, wait) = std::sync::mpsc::channel();
        let (finished, observed) = tokio::sync::oneshot::channel();
        let result = query_with_deadline(Duration::from_millis(20), move || {
            wait.recv_timeout(Duration::from_secs(5)).unwrap();
            finished.send(()).unwrap();
            Ok(None)
        })
        .await;
        assert!(result.unwrap_err().contains("timed out"));
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), observed)
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn requires_the_exact_publisher_family_and_trusted_deployment() {
        use PackageSignatureKind as Kind;
        for kind in [Kind::System, Kind::Store] {
            assert!(trusted_registration(SANDBOX_FAMILY, kind, false, true));
        }
        assert!(!trusted_registration(
            "MicrosoftWindows.WindowsSandbox_8wekyb3d8bbwe",
            Kind::Store,
            false,
            true,
        ));
        for kind in [Kind::None, Kind::Developer, Kind::Enterprise] {
            assert!(!trusted_registration(SANDBOX_FAMILY, kind, false, true));
        }
        assert!(!trusted_registration(
            SANDBOX_FAMILY,
            Kind::Store,
            true,
            true
        ));
        assert!(!trusted_registration(
            SANDBOX_FAMILY,
            Kind::Store,
            false,
            false
        ));
    }
}
