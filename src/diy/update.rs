// 自建自动升级（仅 Windows 安装版，在服务的 --server 进程里运行，代替官方从 GitHub 升级）：
// 定期向 rdapi 查询发布清单，构建号更新时校验 ed25519 签名，再沿用官方的下载校验与 `--update` 安装流程静默升级；有远程会话时推迟。
// 签名内容必须与 rdapi internal/release 的 Message 逐字节一致；私钥只在编译机，服务器被攻破也推不了未签名的程序。
// Self-hosted automatic updates (Windows installs only, running in the service's --server process instead of the official
// GitHub updater): periodically ask rdapi for the release manifest and, when the build number is newer, verify its
// ed25519 signature, then reuse the official verified download and `--update` install to upgrade silently; postponed while
// remote sessions are active. The signed bytes must match Message in rdapi's internal/release byte for byte; the private
// key stays on the build machine, so even a compromised server cannot push unsigned programs.

use std::time::Duration;

use hbb_common::{
    anyhow::anyhow,
    base64::{engine::general_purpose::STANDARD, Engine as _},
    bail,
    config::Config,
    log,
    sodiumoxide::crypto::sign::{verify_detached, PublicKey, Signature},
    ResultType,
};
use serde_derive::Deserialize;

/// 构建号：编译脚本以环境变量注入（yyyyMMddHHmm）；没有时不启用升级，避免开发构建被覆盖。
/// Build number injected by the build script (yyyyMMddHHmm); without it updates stay off so development builds are kept.
const BUILD: Option<&str> = option_env!("DIY_BUILD");
/// 发版签名公钥（base64）；私钥只在编译机 secrets\update-signing.key。 / Release signing public key (base64); the private key is only on the build machine.
const UPDATE_PUBLIC_KEY: &str = "vkddJdt4CJ3466xX4rmSg5CogV1UtGXKSnCxJ38r9RQ=";
/// 签名内容前缀，与 rdapi 一致。 / Prefix of the signed bytes, same as rdapi.
const MESSAGE_PREFIX: &str = "rustdesk-diy-update";
/// 安装包大小上限，与 rdapi 一致。 / Installer size limit, same as rdapi.
const MAX_PACKAGE_SIZE: u64 = 300 << 20;
/// 启动后首次检查的等待，让服务先完成注册与心跳。 / Wait before the first check so the service registers and reports first.
const FIRST_CHECK_DELAY: Duration = Duration::from_secs(3 * 60);
/// 正常检查间隔。 / Regular check interval.
const CHECK_INTERVAL: Duration = Duration::from_secs(6 * 3600);
/// 失败或有会话时的重试间隔：断开后最多约 10 分钟即升级；查询很小，频率不成问题。
/// Retry interval after a failure or while sessions are active: an upgrade follows within about 10 minutes of the last
/// disconnect; the query is tiny, so the frequency is harmless.
const RETRY_INTERVAL: Duration = Duration::from_secs(10 * 60);

/// 发布清单，字段与 rdapi internal/release.Manifest 一致。 / The release manifest, matching rdapi's internal/release.Manifest.
#[derive(Debug, Clone, PartialEq, Deserialize)]
struct Manifest {
    build: u64,
    version: String,
    file: String,
    size: u64,
    sha256: String,
    sig: String,
}

/// 查询回复：{"update": 清单或 null}。 / The query reply: {"update": manifest or null}.
#[derive(Deserialize)]
struct Reply {
    update: Option<Manifest>,
}

/// 启动升级检查线程；由 rendezvous_mediator 在 Windows 安装版的服务进程里调用（代替官方 updater）。
/// Start the update-check thread; called by rendezvous_mediator in the service process of Windows installs (instead of the official updater).
pub fn start() {
    let Some(build) = parse_build(BUILD) else {
        log::info!("DIY update off: built without DIY_BUILD");
        return;
    };
    std::thread::spawn(move || {
        std::thread::sleep(FIRST_CHECK_DELAY);
        loop {
            // 服务以 SYSTEM 运行，安装包下在 C:\Windows\Temp；官方只在用户打开界面时清理用户自己的 Temp，这里每次检查前清理
            // 一小时前的旧包（官方函数，只删 rustdesk-*.exe/.msi）。
            // The service runs as SYSTEM and downloads into C:\Windows\Temp, which the official cleanup (run only when a user
            // opens the UI, on that user's Temp) never reaches; remove installers older than an hour before each check.
            crate::platform::try_remove_temp_update_files();
            let wait = match check_once(build) {
                Ok(()) => CHECK_INTERVAL,
                Err(e) => {
                    log::warn!("DIY update check: {e}");
                    RETRY_INTERVAL
                }
            };
            std::thread::sleep(wait);
        }
    });
}

/// 检查一次：有新构建且签名有效时下载、校验并启动安装；安装会结束并重启本服务。
/// Check once: when a newer build has a valid signature, download, verify and launch the install, which stops and restarts this service.
fn check_once(build: u64) -> ResultType<()> {
    if !crate::updater::has_no_active_conns() {
        bail!("remote sessions active, retry later");
    }
    let api = crate::ui_interface::get_api_server();
    if api.is_empty() {
        bail!("no API server configured");
    }
    let id = Config::get_id();
    let uuid = crate::encode64(hbb_common::get_uuid());
    let url = format!("{api}/api/client/update");
    let body = serde_json::json!({ "id": id, "uuid": uuid }).to_string();
    let response = crate::hbbs_http::create_http_client_with_url_strict(&url)?
        .post(&url)
        .header("Content-Type", "application/json")
        .body(body)
        .send()?;
    let status = response.status();
    let text = response.text()?;
    if !status.is_success() {
        bail!("update query failed: HTTP {status} {text}");
    }
    let Some(manifest) = serde_json::from_str::<Reply>(&text)?.update else {
        return Ok(());
    };
    if manifest.build <= build {
        return Ok(());
    }
    verify_manifest(&manifest, UPDATE_PUBLIC_KEY)?;
    log::info!(
        "DIY update: build {} ({}) available, current build {build}",
        manifest.build,
        manifest.version
    );
    let download_url = file_url(&api, &manifest.file, &id, &uuid);
    let path = std::env::temp_dir().join(&manifest.file);
    crate::updater::ensure_verified_update_artifact(&download_url, &path, manifest.size, &manifest.sha256)?;
    if !crate::updater::has_no_active_conns() {
        bail!("a remote session started during the download, retry later");
    }
    crate::updater::update_new_version(false, &manifest.version, &path, &manifest.sha256);
    Ok(())
}

/// 解析构建号（纯函数）。 / Parse the build number (pure).
fn parse_build(raw: Option<&str>) -> Option<u64> {
    raw.and_then(|s| s.trim().parse().ok()).filter(|b| *b > 0)
}

/// 签名内容：前缀与各字段按行拼接，与 rdapi 一致（纯函数）。 / The signed bytes: prefix and fields line by line, as rdapi does (pure).
fn signed_message(m: &Manifest) -> String {
    format!(
        "{MESSAGE_PREFIX}\n{}\n{}\n{}\n{}\n{}",
        m.build, m.version, m.file, m.size, m.sha256
    )
}

/// 校验字段与签名（纯函数）：文件名只能是普通 .exe 名、大小有上限、SHA-256 为小写十六进制，签名须由内置公钥验证通过。
/// Check the fields and signature (pure): a plain .exe file name, a bounded size, lower-case hex SHA-256, and a signature
/// that verifies with the built-in public key.
fn verify_manifest(m: &Manifest, public_key: &str) -> ResultType<()> {
    let plain_name = !m.file.is_empty()
        && m.file.len() <= 255
        && !m.file.starts_with('.')
        && m.file.to_ascii_lowercase().ends_with(".exe")
        && m.file.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    let plain_version = !m.version.is_empty()
        && m.version.len() <= 32
        && m.version.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'));
    let hex_sha = m.sha256.len() == 64 && m.sha256.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'));
    if !plain_name || !plain_version || !hex_sha || m.size == 0 || m.size > MAX_PACKAGE_SIZE {
        bail!("malformed update manifest");
    }
    let key: [u8; 32] = STANDARD
        .decode(public_key)?
        .try_into()
        .map_err(|_| anyhow!("bad update public key"))?;
    let sig: [u8; 64] = STANDARD
        .decode(&m.sig)?
        .try_into()
        .map_err(|_| anyhow!("bad update signature length"))?;
    let sig = Signature::from_bytes(&sig).map_err(|_| anyhow!("bad update signature"))?;
    if !verify_detached(&sig, signed_message(m).as_bytes(), &PublicKey(key)) {
        bail!("update signature does not verify");
    }
    Ok(())
}

/// 安装包下载地址：设备 ID 与 uuid 作为查询参数（纯函数）。 / The installer URL with the device ID and uuid as query parameters (pure).
fn file_url(api: &str, file: &str, id: &str, uuid: &str) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("id", id)
        .append_pair("uuid", uuid)
        .finish();
    format!("{api}/api/client/update/{file}?{query}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 与 rdapi internal/release 测试相同的固定向量（种子为字节 0～31）。 / The same fixed vector as rdapi's internal/release tests (seed bytes 0-31).
    const TEST_PUBLIC_KEY: &str = "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=";

    fn test_manifest() -> Manifest {
        Manifest {
            build: 202612021530,
            version: "1.5.3".into(),
            file: "rustdesk-diy-202612021530-install.exe".into(),
            size: 12345678,
            sha256: "ab".repeat(32),
            sig: "41jliFygjyYugfW8TW3FCw3WnlVdxNPL4Lt6R84xCP9VdwjQOU3ZO8RD6JbhfKk1OJCCq0Gn+iIaozg14vOSDA==".into(),
        }
    }

    #[test]
    fn verifies_rdapi_signature() {
        verify_manifest(&test_manifest(), TEST_PUBLIC_KEY).unwrap();
        assert!(verify_manifest(&test_manifest(), UPDATE_PUBLIC_KEY).is_err());
    }

    #[test]
    fn rejects_tampered_manifests() {
        let changes: [fn(&mut Manifest); 7] = [
            |m| m.build += 1,
            |m| m.version = "1.5.4".into(),
            |m| m.size += 1,
            |m| m.sha256 = "cd".repeat(32),
            |m| m.file = "..\\evil.exe".into(),
            |m| m.file = "setup.msi".into(),
            |m| m.sig = "AAAA".into(),
        ];
        for change in changes {
            let mut m = test_manifest();
            change(&mut m);
            assert!(verify_manifest(&m, TEST_PUBLIC_KEY).is_err(), "{m:?}");
        }
    }

    #[test]
    fn parses_build_and_url() {
        assert_eq!(parse_build(Some("202612021530")), Some(202612021530));
        assert_eq!(parse_build(Some("0")), None);
        assert_eq!(parse_build(Some("x")), None);
        assert_eq!(parse_build(None), None);
        assert_eq!(
            file_url("https://h:21114", "a.exe", "123", "dTU+/w=="),
            "https://h:21114/api/client/update/a.exe?id=123&uuid=dTU%2B%2Fw%3D%3D"
        );
        let reply: Reply = serde_json::from_str(r#"{"update":null}"#).unwrap();
        assert!(reply.update.is_none());
    }
}
