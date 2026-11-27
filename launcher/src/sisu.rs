//! Xbox Live (Sisu) sign-in.
//!
//! Microsoft refuses `authentication/login_with_xbox` for every Azure app Mojang has not
//! approved (`docs/microsoft-account.md`), which is why the official app registration used by the
//! launcher's device-code flow has to be approved before anyone can sign in.
//!
//! The official Minecraft launcher does not use that endpoint. It signs in through Xbox Live's
//! `sisu` service with Microsoft's public Xbox Live client id and Minecraft's title id, and then
//! exchanges the XSTS token that carries the title for a Minecraft token at `launcher/login`.
//! `launcher/login` accepts those tokens, so no app registration and no Mojang approval is needed.
//! This module takes the same route — the one Modrinth App and Prism take — so a build without
//! `HORIZON_MSA_CLIENT_ID` can still sign a player in to online-mode servers.
//!
//! Requests to Xbox Live are signed with a per-device P-256 key (proof of possession), so the
//! signing key and the device token are kept beside the account's tokens: renewing a sign-in
//! reuses them instead of asking the player to sign in again.

use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD};
use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Read;

/// Microsoft's public Xbox Live client id: the one the official launcher and every third-party
/// launcher use. It is not an app registration of ours and needs no Mojang approval.
const CLIENT_ID: &str = "00000000402b5328";
/// Where Microsoft sends the browser back after sign-in. Fixed by the client id above.
const REPLY_URL: &str = "https://login.live.com/oauth20_desktop.srf";
/// The Xbox Live offer this needs (the "MBI_SSL" scope of the Xbox Live relying party).
const SCOPE: &str = "service::user.auth.xboxlive.com::MBI_SSL";
/// Minecraft: Java Edition's Xbox Live title id. Carrying it is what makes `launcher/login`
/// accept the XSTS token.
const TITLE_ID: &str = "1794566092";
/// Xbox Live's endpoints answer a bare ureq user agent with a non-JSON 400.
const USER_AGENT: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36";

const SIGN_IN_AGAIN: &str = "Sign in to Microsoft again.";

/// The per-device credentials Xbox Live hands out, kept with the account so a renewal needs no
/// new sign-in.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Device {
    /// The signing key, PKCS#8 DER in base64. Secret: it is stored beside the refresh token.
    key_der: String,
    /// The device token from `device.auth.xboxlive.com`.
    device_token: String,
    /// The session id `sisu/authenticate` answered with; `sisu/authorize` needs it.
    session_id: String,
}

impl std::fmt::Debug for Device {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Device(<hidden>)")
    }
}

/// A sign-in that is waiting for the player in the browser.
pub struct Started {
    pub device: Device,
    /// The Microsoft sign-in page to show.
    pub url: String,
    verifier: String,
}

/// The Microsoft tokens: `access` is only good for the Xbox steps, `refresh` renews both.
pub struct Tokens {
    pub access: String,
    pub refresh: String,
}

struct Key {
    signing: SigningKey,
    x: String,
    y: String,
}

impl Key {
    fn generate() -> Self {
        let signing = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
        Self::from_signing(signing)
    }

    fn from_signing(signing: SigningKey) -> Self {
        let public = VerifyingKey::from(&signing);
        let point = public.to_encoded_point(false);
        Self {
            x: BASE64_URL_SAFE_NO_PAD.encode(point.x().expect("P-256 point has an x")),
            y: BASE64_URL_SAFE_NO_PAD.encode(point.y().expect("P-256 point has a y")),
            signing,
        }
    }

    fn from_der(der: &str) -> Result<Self, String> {
        let bytes = BASE64_STANDARD.decode(der).map_err(|e| e.to_string())?;
        let signing = SigningKey::from_pkcs8_der(&bytes).map_err(|e| e.to_string())?;
        Ok(Self::from_signing(signing))
    }

    fn to_der(&self) -> String {
        BASE64_STANDARD.encode(self.signing.to_pkcs8_der().expect("key exports").as_bytes())
    }

    fn proof_key(&self) -> Value {
        json!({
            "kty": "EC", "x": self.x, "y": self.y,
            "crv": "P-256", "alg": "ES256", "use": "sig",
        })
    }

    /// The `Signature` header Xbox Live wants: the request's parts signed with the device key.
    fn header(&self, method: &str, path: &str, body: &[u8], unix: u64) -> String {
        // Windows FILETIME: 100 ns units since 1601-01-01.
        let time = (unix + 11_644_473_600) * 10_000_000;
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&1u32.to_be_bytes());
        buffer.push(0);
        buffer.extend_from_slice(&time.to_be_bytes());
        buffer.push(0);
        buffer.extend_from_slice(method.as_bytes());
        buffer.push(0);
        buffer.extend_from_slice(path.as_bytes());
        buffer.push(0); // Authorization: none of these requests carry one.
        buffer.push(0);
        buffer.extend_from_slice(body);
        buffer.push(0);

        let signature: Signature = self.signing.sign(&buffer);
        let mut out = Vec::new();
        out.extend_from_slice(&1i32.to_be_bytes());
        out.extend_from_slice(&time.to_be_bytes());
        out.extend_from_slice(&signature.to_bytes());
        BASE64_STANDARD.encode(&out)
    }
}

fn random_hex(bytes: usize) -> String {
    use std::io::Read as _;
    let mut buffer = vec![0u8; bytes];
    let filled = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buffer))
        .is_ok();
    if !filled {
        // No /dev/urandom (never on the platforms this ships to): fall back to the clock.
        let seed = format!("{:?}{:?}", std::time::SystemTime::now(), std::process::id());
        let digest = Sha256::digest(seed.as_bytes());
        for (slot, byte) in buffer.iter_mut().zip(digest.iter().cycle()) {
            *slot = *byte;
        }
    }
    buffer.iter().map(|b| format!("{b:02x}")).collect()
}

/// One signed POST to Xbox Live; the JSON answer and its headers.
struct Reply {
    body: Value,
    headers: Vec<(String, String)>,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn signed_post(key: &Key, url: &str, path: &str, body: Value) -> Result<Reply, String> {
    let raw = body.to_string();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let signature = key.header("POST", path, raw.as_bytes(), now);

    let mut request = ureq::post(url)
        .set("Content-Type", "application/json; charset=utf-8")
        .set("Accept", "application/json")
        .set("Signature", &signature)
        .set("User-Agent", USER_AGENT);
    // `sisu/authorize` is the one endpoint that refuses this header.
    if url != "https://sisu.xboxlive.com/authorize" {
        request = request.set("x-xbl-contract-version", "1");
    }

    let response = match request.send_string(&raw) {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(e) => return Err(format!("Could not reach Xbox Live: {e}")),
    };
    let status = response.status();
    // `sisu/authenticate` answers the session id in a header, so keep them all.
    let headers: Vec<(String, String)> = response
        .headers_names()
        .into_iter()
        .filter_map(|n| response.header(&n).map(|v| (n, v.to_string())))
        .collect();
    let text = response.into_string().unwrap_or_default();
    let body: Value = serde_json::from_str(&text).map_err(|_| {
        let preview: String = text.chars().take(200).collect();
        format!("Xbox Live answered {status} with something that is not JSON: {preview}")
    })?;
    if !(200..300).contains(&status) {
        if let Some(code) = body.get("XErr").and_then(Value::as_u64) {
            return Err(xsts_error(code));
        }
        return Err(format!("Xbox Live refused the sign-in ({status})."));
    }
    Ok(Reply { body, headers })
}

fn xsts_error(code: u64) -> String {
    match code {
        2148916233 => "This Microsoft account has no Xbox Live profile. Sign in once at xbox.com first."
            .into(),
        2148916235 => "Xbox Live is not available where this account is registered.".into(),
        2148916236 | 2148916237 => "This account needs an adult to verify it at xbox.com.".into(),
        2148916238 => "A child account has to be added to a family group first.".into(),
        other => format!("Xbox Live refused the sign-in (error {other})."),
    }
}

fn field<'a>(v: &'a Value, path: &[&str]) -> Option<&'a Value> {
    let mut cur = v;
    for key in path {
        cur = cur.get(*key)?;
    }
    Some(cur)
}

fn text(v: &Value, path: &[&str]) -> Option<String> {
    field(v, path).and_then(Value::as_str).map(str::to_string)
}

/// Step 1: ask Xbox Live for a device token and for the sign-in page to show the player.
pub fn begin() -> Result<Started, String> {
    let key = Key::generate();
    // A GUID in the form Xbox Live expects: 8-4-4-4-12, upper case, in braces.
    let hex = random_hex(16).to_uppercase();
    let grouped = format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    );
    let device_id = format!("{{{grouped}}}");

    let device = signed_post(
        &key,
        "https://device.auth.xboxlive.com/device/authenticate",
        "/device/authenticate",
        json!({
            "Properties": {
                "AuthMethod": "ProofOfPossession",
                "Id": device_id,
                "DeviceType": "Win32",
                "Version": "10.16.0",
                "ProofKey": key.proof_key(),
            },
            "RelyingParty": "http://auth.xboxlive.com",
            "TokenType": "JWT",
        }),
    )?;
    let device_token = text(&device.body, &["Token"]).ok_or("Xbox Live gave no device token.")?;

    let verifier = random_hex(64);
    let challenge = BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

    let sisu = signed_post(
        &key,
        "https://sisu.xboxlive.com/authenticate",
        "/authenticate",
        json!({
            "AppId": CLIENT_ID,
            "DeviceToken": device_token,
            "Offers": [SCOPE],
            "Query": {
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": verifier,
                "prompt": "select_account",
            },
            "RedirectUri": REPLY_URL,
            "Sandbox": "RETAIL",
            "TokenType": "code",
            "TitleId": TITLE_ID,
        }),
    )?;

    // The session id is how the second half knows which sign-in this is.
    let session_id = sisu
        .header("X-SessionId")
        .ok_or("Xbox Live gave no session id for the sign-in.")?
        .to_string();
    // Microsoft spells this one "MsaOauthRedirect" (lower-case a), not "MsaOAuthRedirect".
    let url = text(&sisu.body, &["MsaOauthRedirect"])
        .ok_or("Xbox Live gave no sign-in page to open.")?;

    Ok(Started {
        device: Device {
            key_der: key.to_der(),
            device_token,
            session_id,
        },
        url,
        verifier,
    })
}

/// Step 2: exchange the code the browser came back with for Microsoft tokens.
pub fn complete(started: &Started, code: &str) -> Result<Tokens, String> {
    let key = Key::from_der(&started.device.key_der)?;
    let _ = &key;
    let response = ureq::post("https://login.live.com/oauth20_token.srf")
        .set("Accept", "application/json")
        .send_form(&[
            ("client_id", CLIENT_ID),
            ("code", code),
            ("code_verifier", &started.verifier),
            ("grant_type", "authorization_code"),
            ("redirect_uri", REPLY_URL),
            ("scope", SCOPE),
        ]);
    let response = match response {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(e) => return Err(format!("Could not reach Microsoft: {e}")),
    };
    let status = response.status();
    let body: Value = response
        .into_json()
        .map_err(|e| format!("Microsoft answered {status} with something that is not JSON: {e}"))?;
    if status != 200 {
        return Err(match body.get("error").and_then(Value::as_str) {
            Some("invalid_grant") => SIGN_IN_AGAIN.into(),
            _ => "Microsoft refused the sign-in. Start again.".into(),
        });
    }
    tokens(&body)
}

fn tokens(v: &Value) -> Result<Tokens, String> {
    Ok(Tokens {
        access: text(v, &["access_token"]).ok_or("Microsoft gave no access token.")?,
        refresh: text(v, &["refresh_token"]).ok_or("Microsoft gave no refresh token.")?,
    })
}

/// Renew the Microsoft tokens without the player: the stored refresh token is enough.
pub fn renew(device: &Device, refresh_token: &str) -> Result<Tokens, String> {
    let response = ureq::post("https://login.live.com/oauth20_token.srf")
        .set("Accept", "application/json")
        .send_form(&[
            ("client_id", CLIENT_ID),
            ("refresh_token", refresh_token),
            ("grant_type", "refresh_token"),
            ("redirect_uri", REPLY_URL),
            ("scope", SCOPE),
        ]);
    let response = match response {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(e) => return Err(format!("Could not reach Microsoft: {e}")),
    };
    let _ = device;
    let status = response.status();
    let body: Value = response
        .into_json()
        .map_err(|e| format!("Microsoft answered {status} with something that is not JSON: {e}"))?;
    if status != 200 {
        return Err(match body.get("error").and_then(Value::as_str) {
            Some("invalid_grant") => SIGN_IN_AGAIN.into(),
            _ => "Could not renew the Microsoft sign-in.".into(),
        });
    }
    tokens(&body)
}

/// The `XBL3.0 x=<uhs>;<token>` string `launcher/login` takes, from the Microsoft access token.
pub fn xtoken(device: &Device, access: &str) -> Result<String, String> {
    let key = Key::from_der(&device.key_der)?;

    // Sisu trades the Microsoft token for Xbox Live user and title tokens.
    let authorize = signed_post(
        &key,
        "https://sisu.xboxlive.com/authorize",
        "/authorize",
        json!({
            "AccessToken": format!("t={access}"),
            "AppId": CLIENT_ID,
            "DeviceToken": device.device_token,
            "ProofKey": key.proof_key(),
            "Sandbox": "RETAIL",
            "SessionId": device.session_id,
            "SiteName": "user.auth.xboxlive.com",
            "RelyingParty": "http://xboxlive.com",
            "UseModernGamertag": true,
        }),
    )?;
    let user_token = text(&authorize.body, &["UserToken", "Token"])
        .ok_or("Xbox Live gave no user token.")?;
    let title_token = text(&authorize.body, &["TitleToken", "Token"])
        .ok_or("Xbox Live gave no title token.")?;

    // XSTS, now carrying the title token: that is what `launcher/login` accepts.
    let xsts = signed_post(
        &key,
        "https://xsts.auth.xboxlive.com/xsts/authorize",
        "/xsts/authorize",
        json!({
            "RelyingParty": "rp://api.minecraftservices.com/",
            "TokenType": "JWT",
            "Properties": {
                "SandboxId": "RETAIL",
                "UserTokens": [user_token],
                "DeviceToken": device.device_token,
                "TitleToken": title_token,
            },
        }),
    )?;
    let token = text(&xsts.body, &["Token"]).ok_or("Xbox Live refused the sign-in.")?;
    let uhs = field(&xsts.body, &["DisplayClaims", "xui"])
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(|e| text(e, &["uhs"]))
        .ok_or("Xbox Live refused the sign-in.")?;
    Ok(format!("XBL3.0 x={uhs};{token}"))
}

/// Show the Microsoft sign-in page in a webview and return the code it comes back with.
///
/// The page is shown by this same executable (`sisu-login <url>`), in a child process: GTK wants
/// the main thread of the process it runs in, and the launcher's main thread belongs to the game
/// window. Intercepting the redirect before the page loads is also what keeps the code
/// recoverable — Microsoft rewrites the address bar to `removed=true` once the page renders.
pub fn ask_browser(url: &str) -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| format!("Could not find the launcher: {e}"))?;
    let mut child = std::process::Command::new(exe)
        .arg("sisu-login")
        .arg(url)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("Could not open the sign-in window: {e}"))?;

    let mut code = String::new();
    if let Some(mut out) = child.stdout.take() {
        out.read_to_string(&mut code)
            .map_err(|e| format!("Could not read the sign-in answer: {e}"))?;
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    let code = code.trim().to_string();
    if !status.success() || code.is_empty() {
        return Err("Sign-in cancelled.".into());
    }
    Ok(code)
}

/// The whole sign-in: page, code, tokens, and the `XBL3.0` string for `launcher/login`.
pub fn sign_in() -> Result<(Tokens, Device, String), String> {
    let started = begin()?;
    let page = started.url.clone();
    let code = ask_browser(&page)?;
    let tokens = complete(&started, &code)?;
    let xtoken = xtoken(&started.device, &tokens.access)?;
    Ok((tokens, started.device, xtoken))
}

/// The device credentials of a signed-in account, for the launcher to keep with its tokens.
pub fn device_of(started: &Started) -> Device {
    started.device.clone()
}
