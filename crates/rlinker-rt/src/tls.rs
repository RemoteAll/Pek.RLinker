//! 信令通道 TLS 承载（对齐 C# `MessengerResolver` 的 `SslStream`）。
//!
//! C# 现状（`linker.messenger\MessengerResolver.cs`）：
//! - 服务端 `SslStream.AuthenticateAsServerAsync(ServerCertificate = messengerStore.Certificate,
//!   EnabledSslProtocols = Tls13 | Tls12, ClientCertificateRequired = OperatingSystem.IsAndroid())`；
//! - 客户端 `SslStream.AuthenticateAsClientAsync(EnabledSslProtocols = Tls13 | Tls12,
//!   ClientCertificates = { messengerStore.Certificate })`，**握手前先发 1 字节** `ResolverType`（Messenger = 1）；
//! - 两边都 `ValidateServerCertificate => true`（**不校验证书链**）；C# 证书是随程序集内嵌的固定自签 RSA 证书。
//!
//! Rust 侧同语义：两边都接受任意证书（与 C# 回调恒返回 true 一致）；
//! 服务端证书在进程启动时用 `rcgen` 自签生成（C# 是内嵌固定 PEM —— 因为两边都不校验链，
//! 且服务端只在 Android 上要求客户端证书，换一份自签证书不影响互认）。

use std::io;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, ServerConfig, SignatureScheme};
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn io_err(what: &str, e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::Other, format!("{what}: {e}"))
}

/// rustls 的 ring 提供者（不用 aws-lc，也不需要 post-quantum）。
#[allow(deprecated)]
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// 自签证书 + 私钥（进程内自用，CN/SAN = `linker`，与 C# 证书主题无关——两边都不校链）。
fn self_signed() -> io::Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let cert = rcgen::generate_simple_self_signed(vec!["linker".to_string()])
        .map_err(|e| io_err("生成自签证书失败", e))?;
    let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into();
    Ok((cert.cert.der().clone(), key))
}

/// 服务端 TLS 配置（不要求客户端证书，对齐 C# 非 Android 行为）。
pub fn server_config() -> io::Result<Arc<ServerConfig>> {
    let (cert, key) = self_signed()?;
    let provider = ring_provider();
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| io_err("TLS 版本配置失败", e))?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(|e| io_err("TLS 服务端证书配置失败", e))?;
    Ok(Arc::new(cfg))
}

/// 用**外部 PEM**（证书链 + 私钥）构建服务端 TLS 配置 —— 面板 HTTPS 用。
///
/// 与隧道内部自签证书（[`server_config`]，进程内 rcgen 现造）互不相干：面板证书是要给浏览器看的，
/// 走生态公共库 `dhrust::net::panel_cert`（`{base}/Config/keys/panel.pem` + `panel.key`，
/// 自签叶子 `CA:FALSE`、SAN 含 localhost/回环 + 本机全部网卡 IPv4、10 年、不自动续签）。
pub fn server_config_from_pem(cert_pem: &[u8], key_pem: &[u8]) -> io::Result<Arc<ServerConfig>> {
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut &cert_pem[..])
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| io_err("解析面板证书 PEM 失败", e))?;
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "面板证书 PEM 里没有 CERTIFICATE 块",
        ));
    }
    let key = rustls_pemfile::private_key(&mut &key_pem[..])
        .map_err(|e| io_err("解析面板私钥 PEM 失败", e))?
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "面板私钥 PEM 里没有 PRIVATE KEY 块")
        })?;
    let provider = ring_provider();
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| io_err("TLS 版本配置失败", e))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| io_err("面板证书/私钥装载失败", e))?;
    // 面板只有 HTTP/1.1（同生态 `HttpServer` 也不谈 h2）
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// 面板 HTTPS 的 acceptor（PEM 版）；同 [`acceptor`] 只是证书来源不同。
pub fn acceptor_from_pem(cert_pem: &[u8], key_pem: &[u8]) -> io::Result<TlsAcceptor> {
    Ok(TlsAcceptor::from(server_config_from_pem(cert_pem, key_pem)?))
}

/// 接受任意服务端证书（对齐 C# `ValidateServerCertificate` 恒 true）。
#[derive(Debug)]
struct AcceptAnyServerCert(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// 客户端 TLS 配置（不校验服务端证书；不携带客户端证书——C# 服务端仅 Android 要求）。
pub fn client_config() -> io::Result<Arc<ClientConfig>> {
    let provider = ring_provider();
    let cfg = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| io_err("TLS 版本配置失败", e))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert(provider)))
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// 服务端 acceptor（每个服务进程建一次即可，复用同一张证书）。
pub fn acceptor() -> io::Result<TlsAcceptor> {
    Ok(TlsAcceptor::from(server_config()?))
}

/// 客户端 connector。
pub fn connector() -> io::Result<TlsConnector> {
    Ok(TlsConnector::from(client_config()?))
}

/// 客户端握手的 SNI 名（服务端不校链，名字无实际校验作用）。
pub fn server_name() -> ServerName<'static> {
    ServerName::try_from("linker").expect("固定域名解析失败")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 第 109 步：面板 HTTPS 用**外部 PEM**（`dhrust::net::panel_cert` 生成的 rcgen 自签证书）建 acceptor。
    /// 这里用同源 PEM 验证「正常 PEM 能装载、垃圾 PEM 明确报错（不 panic）」。
    #[test]
    fn server_config_from_pem_accepts_rcgen_pem_and_rejects_garbage() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = cert.cert.pem().into_bytes();
        let key_pem = cert.key_pair.serialize_pem().into_bytes();

        assert!(
            server_config_from_pem(&cert_pem, &key_pem).is_ok(),
            "rcgen 自签 PEM 应能装载"
        );
        assert!(
            acceptor_from_pem(&cert_pem, &key_pem).is_ok(),
            "应能建出 acceptor"
        );
        assert!(
            server_config_from_pem(b"not a pem", &key_pem).is_err(),
            "垃圾证书应失败"
        );
        assert!(
            server_config_from_pem(&cert_pem, b"not a pem").is_err(),
            "垃圾私钥应失败"
        );
    }
}
