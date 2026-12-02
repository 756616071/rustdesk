// 定制改动集中在本目录；官方文件里只留调用本模块的几行，均带 `// DIY` 标记（grep DIY 可找全）。
// 同步官方新版时只需处理这几行调用，逻辑都在这里。
// All customisations live in this directory; official files only keep a few calls into this module, each marked with
// `// DIY` (grep DIY finds them all). When syncing with an upstream release only those calls need attention.

use std::{collections::HashMap, sync::RwLock};

// 自建自动升级（update.rs）：仅 Windows 安装版，代替官方从 GitHub 升级。
// Self-hosted automatic updates (update.rs): Windows installs only, replacing the official GitHub updater.
#[cfg(target_os = "windows")]
mod update;
#[cfg(target_os = "windows")]
pub use update::start as start_auto_update;

use base::config::keys;
use hbb_common::config;

// 内置自建服务器：ID/中继服务器、公钥、API 地址。中继服务器留空时客户端自动使用 ID 服务器的 21117 端口。
// Built-in self-hosted servers: ID/relay server, public key and API address. With no relay server set, the client uses
// port 21117 on the ID server.
const RENDEZVOUS_SERVER: &str = "data.108816.xyz";
const SERVER_KEY: &str = "bvq2SVcZ9bH7VnXsIiy352iuj1KM2Q48Pr2xef7fOXI=";
const API_SERVER: &str = "https://data.108816.xyz:21114";

// 服务设置的默认值（用户仍可在设置中修改）。 / Defaults of service settings (users can still change them).
// - 内置服务器地址、公钥、API 地址；custom.txt 若存在会在其后加载并可覆盖。
//   Built-in server address, key and API; a custom.txt, if present, is loaded afterwards and may override them.
// - 被控时去除桌面壁纸：减少画面变化、省带宽，断开后自动恢复。
//   Remove the wallpaper while being controlled: fewer screen changes, less bandwidth, restored on disconnect.
const DEFAULT_SETTINGS: [(&str, &str); 4] = [
    (keys::OPTION_CUSTOM_RENDEZVOUS_SERVER, RENDEZVOUS_SERVER),
    (keys::OPTION_KEY, SERVER_KEY),
    (keys::OPTION_API_SERVER, API_SERVER),
    (keys::OPTION_ALLOW_REMOVE_WALLPAPER, "Y"),
];

// 本机设置的默认值（用户仍可在设置中修改）。 / Defaults of local settings (users can still change them).
// - UDP 打洞默认开：自建 hbbs 已打补丁支持，自建服务器下客户端原本强制关闭。
//   UDP hole punching on: our hbbs supports it, while the client otherwise forces it off for self-hosted servers.
// - 启动时检查更新默认关：官方新版会覆盖定制改动，升级由我们自己编译发布。
//   Update check on start off: an official release would replace our changes; we build and ship upgrades ourselves.
const DEFAULT_LOCAL_SETTINGS: [(&str, &str); 2] = [
    (keys::OPTION_ENABLE_UDP_PUNCH, "Y"),
    (keys::OPTION_ENABLE_CHECK_UPDATE, "N"),
];

// 内置且不可修改的设置：rdapi 直接在 21114 端口提供 HTTPS，https 地址须保留 :21114。
// Built-in settings that cannot be changed: rdapi serves HTTPS directly on port 21114, so https addresses keep :21114.
const BUILTIN_SETTINGS: [(&str, &str); 1] = [(keys::OPTION_ALLOW_HTTPS_21114, "Y")];

// 预置固定密码：只在本机从未设置固定密码时生效，用户改过即以本机为准。只含加盐 SHA-256 哈希（"00"+base64）与盐，
// 由构建脚本从编译机本地文件以环境变量注入，仓库里没有密码也没有哈希；未注入时不预置。
// Preset permanent password: only applies while the device has never set one; a password set locally wins. Only a
// salted SHA-256 hash ("00"+base64) and its salt, injected by the build script from a local file on the build machine
// as environment variables, so the repository holds neither the password nor the hash; nothing is preset without them.
const PRESET_PASSWORD_HASH: Option<&str> = option_env!("DIY_PRESET_PASSWORD_HASH");
const PRESET_PASSWORD_SALT: Option<&str> = option_env!("DIY_PRESET_PASSWORD_SALT");

/// 启动时写入定制默认值，由 common::load_custom_client 最先调用。
/// Write the custom defaults at start-up; called first by common::load_custom_client.
pub fn apply_settings() {
    insert_all(&config::DEFAULT_SETTINGS, &DEFAULT_SETTINGS);
    insert_all(&config::DEFAULT_LOCAL_SETTINGS, &DEFAULT_LOCAL_SETTINGS);
    insert_all(&config::BUILTIN_SETTINGS, &BUILTIN_SETTINGS);
    insert_all(
        &config::HARD_SETTINGS,
        &preset_password(PRESET_PASSWORD_HASH, PRESET_PASSWORD_SALT),
    );
}

/// 预置密码对应的 HARD_SETTINGS 键值；哈希或盐缺一则不预置（纯函数）。
/// HARD_SETTINGS pairs for the preset password; nothing when the hash or salt is missing (pure).
fn preset_password(
    hash: Option<&'static str>,
    salt: Option<&'static str>,
) -> Vec<(&'static str, &'static str)> {
    match (hash, salt) {
        (Some(h), Some(s)) if h.starts_with("00") && !s.is_empty() => vec![("password", h), ("salt", s)],
        _ => Vec::new(),
    }
}

/// 把一组键值写入某个全局设置表。 / Insert key-value pairs into one global settings table.
fn insert_all(table: &RwLock<HashMap<String, String>>, pairs: &[(&str, &str)]) {
    let mut map = table.write().unwrap();
    for (key, value) in pairs {
        map.insert((*key).to_owned(), (*value).to_owned());
    }
}

/// 发给 hbbs 的打洞/中继请求里携带的令牌：一律为空（纯函数）。
/// 开源 hbbs 不实现 TCP 密钥交换，也不使用请求里的令牌；带上令牌时客户端会先等待服务器的密钥交换，开源 hbbs 永远不发，
/// 18 秒后报 "Failed to secure tcp: deadline has elapsed"，表现为登录账号后无法连接任何设备，而且令牌会明文发给 hbbs。
/// The token carried in punch/relay requests to hbbs: always empty (pure). OSS hbbs implements no TCP key exchange and
/// ignores the token; with a token the client first waits for the server's key exchange, which OSS hbbs never sends,
/// failing after 18 s with "Failed to secure tcp: deadline has elapsed" (no connection works once logged in), and the
/// token would reach hbbs in the clear.
pub fn punch_token(_login_token: &str) -> &'static str {
    ""
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_sends_login_token_to_hbbs() {
        assert_eq!(punch_token("secret-token"), "");
    }

    #[test]
    fn preset_password_needs_hash_and_salt() {
        assert!(preset_password(None, Some("salt")).is_empty());
        assert!(preset_password(Some("00abc"), None).is_empty());
        assert!(preset_password(Some("plaintext"), Some("salt")).is_empty());
        assert_eq!(
            preset_password(Some("00abc"), Some("salt")),
            vec![("password", "00abc"), ("salt", "salt")]
        );
    }

    #[test]
    fn https_api_keeps_its_port() {
        assert!(API_SERVER.starts_with("https://") && API_SERVER.ends_with(":21114"));
        assert!(BUILTIN_SETTINGS.contains(&(keys::OPTION_ALLOW_HTTPS_21114, "Y")));
    }
}
