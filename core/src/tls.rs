use std::fmt::Debug;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde::Serialize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::config::ClientConfig as VpnConfig;
use crate::crypto::sha256_hex;
use crate::error::{Result, SecoError};
use crate::frame::MAGIC_V1;

pub type RawTlsStream = tokio_rustls::client::TlsStream<TcpStream>;

#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn load_roots(ca_file: Option<&str>) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    if let Some(path) = ca_file.map(str::trim).filter(|s| !s.is_empty()) {
        let pem = std::fs::read(path)
            .map_err(|e| SecoError::Config(format!("读取 CA 文件 {path} 失败: {e}")))?;
        let mut slice = &pem[..];
        let certs: Vec<_> = rustls_pemfile::certs(&mut slice)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| SecoError::Config(format!("解析 CA PEM 失败: {e}")))?;
        if certs.is_empty() {
            return Err(SecoError::Config(format!("CA 文件 {path} 中没有 PEM 证书")));
        }
        for c in certs {
            roots
                .add(c)
                .map_err(|e| SecoError::Config(format!("CA 证书无效: {e}")))?;
        }
    }
    Ok(roots)
}

#[derive(Debug)]
struct PinVerifier {
    pin: [u8; 32],
    inner: Arc<WebPkiServerVerifier>,
}

impl PinVerifier {
    fn pin_hex_str(&self) -> String {
        self.pin.iter().map(|b| format!("{b:02x}")).collect()
    }
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let digest = sha256_hex(end_entity.as_ref());
        if !bool::from(self.pin_hex_str().as_bytes().ct_eq(digest.as_bytes())) {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        let (_, cert) = x509_parser::parse_x509_certificate(end_entity.as_ref())
            .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        let secs = now.as_secs() as i64;
        if secs < cert.validity().not_before.timestamp() || secs > cert.validity().not_after.timestamp() {
            return Err(rustls::Error::InvalidCertificate(rustls::CertificateError::Expired));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

use subtle::ConstantTimeEq;

/// 仅用于用户主动触发的“探测证书”功能：抓取证书元信息与 TLS 版本，不做信任链拦截，绝不用于隧道传输。
#[derive(Debug)]
struct CaptureVerifier {
    inner: Arc<WebPkiServerVerifier>,
}

impl ServerCertVerifier for CaptureVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

pub fn build_client_config(vpn: &VpnConfig) -> Result<Arc<ClientConfig>> {
    let prov = provider();
    let pin = vpn.pin_hex().map_err(SecoError::Config)?;
    let versions: &[&'static rustls::SupportedProtocolVersion] =
        &[&rustls::version::TLS13, &rustls::version::TLS12];

    let config = if let Some(hex_pin) = pin {
        let mut pin_arr = [0u8; 32];
        for (i, chunk) in hex_pin.as_bytes().chunks(2).enumerate() {
            pin_arr[i] = u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16)
                .map_err(|_| SecoError::Config("pin_sha256 非十六进制".into()))?;
        }
        let inner = WebPkiServerVerifier::builder_with_provider(load_roots(None)?.into(), prov.clone())
            .build()
            .map_err(|e| SecoError::Tls(format!("构建签名验证器失败: {e}")))?;
        ClientConfig::builder_with_provider(prov)
            .with_protocol_versions(versions)
            .map_err(|e| SecoError::Tls(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinVerifier {
                pin: pin_arr,
                inner,
            }))
            .with_no_client_auth()
    } else {
        let roots = load_roots(vpn.ca_file.as_deref())?;
        ClientConfig::builder_with_provider(prov)
            .with_protocol_versions(versions)
            .map_err(|e| SecoError::Tls(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    Ok(Arc::new(config))
}

pub fn build_capture_config() -> Arc<ClientConfig> {
    let prov = provider();
    let inner = WebPkiServerVerifier::builder_with_provider(load_roots(None).unwrap_or_else(|_| RootCertStore::empty()).into(), prov.clone())
        .build()
        .expect("webpki verifier");
    let mut cfg = ClientConfig::builder_with_provider(prov)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("tls versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CaptureVerifier {
            inner,
        }))
        .with_no_client_auth();
    cfg.alpn_protocols.clear();
    Arc::new(cfg)
}

async fn connect_tcp(target: &str, timeout_dur: Duration) -> Result<TcpStream> {
    let stream = tokio::time::timeout(timeout_dur, TcpStream::connect(target))
        .await
        .map_err(|_| SecoError::Timeout(format!("连接 {target} 超时")))?
        .map_err(|e| SecoError::Io(std::io::Error::new(e.kind(), format!("连接 {target} 失败: {e}"))))?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn connect_outer_tcp(vpn: &VpnConfig, timeout_dur: Duration) -> Result<TcpStream> {
    if let Some(proxy) = vpn.outer_proxy.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let proxy_addr = proxy
            .strip_prefix("http://")
            .unwrap_or(proxy)
            .trim_end_matches('/');
        let target = vpn.authority();
        let mut tcp = connect_tcp(proxy_addr, timeout_dur).await?;
        let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        tcp.write_all(req.as_bytes()).await?;
        let mut reader = BufReader::new(tcp);
        let mut status = String::new();
        tokio::time::timeout(timeout_dur, reader.read_line(&mut status))
            .await
            .map_err(|_| SecoError::Timeout("外层代理 CONNECT 响应超时".into()))??;
        if !status.contains(" 200") {
            return Err(SecoError::Tls(format!("外层 HTTP 代理拒绝 CONNECT: {}", status.trim())));
        }
        loop {
            let mut line = String::new();
            tokio::time::timeout(timeout_dur, reader.read_line(&mut line))
                .await
                .map_err(|_| SecoError::Timeout("外层代理响应头超时".into()))??;
            if line == "\r\n" || line == "\n" || line.is_empty() {
                break;
            }
        }
        // 外层 CONNECT 不带额外预读字节（服务端不会在客户端请求前发送隧道数据）。
        return Ok(reader.into_inner());
    }
    connect_tcp(&vpn.authority(), timeout_dur).await
}

pub async fn dial_tls(vpn: &VpnConfig) -> Result<RawTlsStream> {
    let config = build_client_config(vpn)?;
    let connector = TlsConnector::from(config);
    let sni = vpn.server_name();
    let server_name = ServerName::try_from(sni.clone())
        .map_err(|_| SecoError::Config(format!("无效 SNI/域名: {sni}")))?;
    let tcp = connect_outer_tcp(vpn, vpn.timeout()).await?;
    let tls = tokio::time::timeout(vpn.timeout(), connector.connect(server_name, tcp))
        .await
        .map_err(|_| SecoError::Timeout(format!("与 {} 的 TLS 握手超时", vpn.authority())))?
        .map_err(|e| SecoError::Tls(format!("TLS 握手失败（如证书不受信任请配置 ca_file 或 pin_sha256）: {e}")))?;
    Ok(tls)
}

#[derive(Debug, Clone, Serialize)]
pub struct TlsProbeInfo {
    pub tls_version: String,
    pub cipher_suite: String,
    pub peer_certificates: usize,
    pub leaf_sha256: String,
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub system_ca_trusted: bool,
    pub system_ca_error: Option<String>,
    pub detected_protocol: String,
}

pub async fn probe_gateway(gateway_host_port: &str) -> Result<TlsProbeInfo> {
    let mut cfg = VpnConfig::default();
    cfg.gateway = gateway_host_port.to_string();
    let host = cfg.host();
    let timeout_dur = Duration::from_secs(12);

    // 1) 正常信任链测试一次，判断系统 CA 是否直接信任（若失败则再用捕获模式读证书信息）。
    let sys_trust_result = dial_tls(&cfg).await;
    let (system_ca_trusted, system_ca_error) = match &sys_trust_result {
        Ok(_) => (true, None),
        Err(e) => (false, Some(e.to_string())),
    };
    drop(sys_trust_result);

    // 2) 捕获模式读取证书与协议版本信息（不发送任何凭据）。
    let connector = TlsConnector::from(build_capture_config());
    let sni = cfg.server_name();
    let sn = ServerName::try_from(sni.clone())
        .map_err(|_| SecoError::Config(format!("无效服务器名: {sni}")))?;
    let tcp = connect_tcp(&cfg.authority(), timeout_dur).await?;
    let tls = tokio::time::timeout(timeout_dur, connector.connect(sn, tcp))
        .await
        .map_err(|_| SecoError::Timeout("TLS 握手超时".into()))?
        .map_err(|e| SecoError::Tls(format!("TLS 握手失败: {e}")))?;

    let (_, conn) = tls.get_ref();
    let proto = conn.protocol_version();
    let tls_version = match proto {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLS 1.3".to_string(),
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLS 1.2".to_string(),
        Some(other) => format!("{other:?}"),
        None => "unknown".into(),
    };
    let cipher_suite = conn
        .negotiated_cipher_suite()
        .map(|c| format!("{:?}", c.suite()))
        .unwrap_or_else(|| "unknown".into());

    let certs = conn.peer_certificates().unwrap_or_default();
    let leaf = certs.first().map(|c| c.as_ref()).unwrap_or(&[]);
    let (subject, issuer, nb, na) = if !leaf.is_empty() {
        match x509_parser::parse_x509_certificate(leaf) {
            Ok((_, c)) => (
                c.subject().to_string(),
                c.issuer().to_string(),
                c.validity().not_before.to_string(),
                c.validity().not_after.to_string(),
            ),
            Err(_) => ("(无法解析)".into(), "(无法解析)".into(), "-".into(), "-".into()),
        }
    } else {
        ("(未收到证书)".into(), "-".into(), "-".into(), "-".into())
    };

    // 3) 发送 FirstConnect 探测网关代际（不带账号密码），使用验证后的 TLS 优先，自签环境回退捕获 TLS。
    let mut detected = "unknown".to_string();
    for allow_untrusted in [false, true] {
        let conn_res = if !allow_untrusted && system_ca_trusted {
            dial_tls(&cfg).await
        } else if allow_untrusted {
            let c2 = TlsConnector::from(build_capture_config());
            let sn2 = ServerName::try_from(sni.clone())
                .map_err(|_| SecoError::Config(format!("无效服务器名: {sni}")))?;
            let tcp2 = connect_tcp(&cfg.authority(), timeout_dur).await?;
            match tokio::time::timeout(timeout_dur, c2.connect(sn2, tcp2)).await {
                Ok(Ok(t)) => Ok(t),
                Ok(Err(e)) => Err(SecoError::Tls(e.to_string())),
                Err(_) => Err(SecoError::Timeout("TLS 超时".into())),
            }
        } else {
            continue;
        };
        if let Ok(mut c) = conn_res {
            let mut fc = vec![0u8; 340];
            fc[0..4].copy_from_slice(&0xFEFC_EFBEu32.to_be_bytes());
            fc[4..8].copy_from_slice(&MAGIC_V1.to_be_bytes());
            fc[12..14].copy_from_slice(&0x001Du16.to_be_bytes());
            fc[14..16].copy_from_slice(&0x0144u16.to_be_bytes());
            let dom = cfg.domain();
            let bytes = dom.as_bytes();
            let n = bytes.len().min(256);
            fc[80..80 + n].copy_from_slice(&bytes[..n]);
            fc[337] = 1;
            if tokio::time::timeout(Duration::from_secs(5), c.write_all(&fc))
                .await
                .map(|r| r.is_ok())
                .unwrap_or(false)
            {
                let mut magic = [0u8; 4];
                let read_res = tokio::time::timeout(Duration::from_secs(5), c.read_exact(&mut magic)).await;
                if let Ok(Ok(_)) = read_res {
                    let m = u32::from_be_bytes(magic);
                    detected = if m == MAGIC_V1 {
                        "v1".into()
                    } else if m == 0xFEFC_EFBE {
                        "legacy".into()
                    } else {
                        format!("unknown(0x{:08x})", m)
                    };
                    break;
                }
            }
        }
    }

    let _ = host;
    Ok(TlsProbeInfo {
        tls_version,
        cipher_suite,
        peer_certificates: certs.len(),
        leaf_sha256: if leaf.is_empty() { String::new() } else { sha256_hex(leaf) },
        subject,
        issuer,
        not_before: nb,
        not_after: na,
        system_ca_trusted,
        system_ca_error,
        detected_protocol: detected,
    })
}
